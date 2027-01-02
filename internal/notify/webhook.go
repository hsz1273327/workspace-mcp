package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

const (
	maxWebhookOutputTailBytes = 4096
	maxWebhookErrBodyBytes    = 256
)

// WebhookPayload is the JSON request body posted to the configured webhook endpoint
// when a background task finishes.
type WebhookPayload struct {
	Event            string `json:"event"`
	TaskID           string `json:"task_id"`
	Kind             string `json:"kind,omitempty"`
	Project          string `json:"project,omitempty"`
	WorkDir          string `json:"work_dir"`
	Command          string `json:"command"`
	Status           string `json:"status"`
	ExitCode         int    `json:"exit_code"`
	HeadSHA          string `json:"head_sha,omitempty"`
	StartedAt        string `json:"started_at"`
	FinishedAt       string `json:"finished_at"`
	DurationMs       int64  `json:"duration_ms"`
	LogPath          string `json:"log_path,omitempty"`
	OutputTail       string `json:"output_tail,omitempty"`
	WorkflowGuidance string `json:"workflow_guidance,omitempty"`
}

// WebhookNotifier delivers structured JSON task completion notifications via HTTP POST.
type WebhookNotifier struct {
	targetURL   string
	bearerToken string
	hmacSecret  []byte
	statuses    map[string]struct{}
	timeout     time.Duration
	client      *http.Client
}

// NewWebhookNotifier creates a WebhookNotifier from externalized configuration.
// Fails closed if bearer_token_env or secret_env is configured but unset/empty in the environment.
func NewWebhookNotifier(cfg config.WebhookNotificationConfig) (*WebhookNotifier, error) {
	if !cfg.Enabled {
		return nil, errors.New("webhook notifications are disabled")
	}
	targetURL := strings.TrimSpace(cfg.URL)
	if targetURL == "" {
		return nil, errors.New("webhook url is required")
	}
	u, err := url.Parse(targetURL)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return nil, errors.New("webhook url must be a valid http:// or https:// URL")
	}
	if u.User != nil {
		return nil, errors.New("webhook url must not contain embedded credentials")
	}

	var bearerToken string
	if envName := strings.TrimSpace(cfg.BearerTokenEnv); envName != "" {
		bearerToken = strings.TrimSpace(os.Getenv(envName))
		if bearerToken == "" {
			return nil, fmt.Errorf("webhook bearer_token_env %q is not set or empty", envName)
		}
	}

	var hmacSecret []byte
	if envName := strings.TrimSpace(cfg.SecretEnv); envName != "" {
		rawSecret := strings.TrimSpace(os.Getenv(envName))
		if rawSecret == "" {
			return nil, fmt.Errorf("webhook secret_env %q is not set or empty", envName)
		}
		hmacSecret = []byte(rawSecret)
	}

	timeout := cfg.Timeout.Duration
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	statuses := make(map[string]struct{}, len(cfg.OnStatuses))
	for _, s := range cfg.OnStatuses {
		normalized := strings.ToLower(strings.TrimSpace(s))
		if normalized == "" {
			return nil, errors.New("webhook on_statuses entries must not be empty")
		}
		//Why: Config validation accepts case-insensitive on_statuses values, so normalize
		// to lowercase here to match lowercase runtime task statuses.
		statuses[normalized] = struct{}{}
	}

	return &WebhookNotifier{
		targetURL:   targetURL,
		bearerToken: bearerToken,
		hmacSecret:  hmacSecret,
		statuses:    statuses,
		timeout:     timeout,
		client: &http.Client{
			Timeout: timeout,
			// Never follow redirects so Authorization / HMAC headers are never forwarded to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// RedactedTarget returns a query-redacted representation of the webhook target
// (scheme + host + path, no query string). Path segments are retained for endpoint
// identification, so avoid placing secrets in webhook URL paths.
func (n *WebhookNotifier) RedactedTarget() string {
	u, err := url.Parse(n.targetURL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// NotifyTaskCompleted posts a structured JSON payload if event.Status matches configured statuses.
func (n *WebhookNotifier) NotifyTaskCompleted(ctx context.Context, event TaskCompletionEvent) error {
	if len(n.statuses) > 0 {
		if _, ok := n.statuses[strings.ToLower(strings.TrimSpace(event.Status))]; !ok {
			return nil
		}
	}

	cmdPreview := truncateUTF8Prefix(strings.TrimSpace(event.Command), maxCommandPreviewChars)

	tail := truncateWebhookUTF8(event.OutputTail, maxWebhookOutputTailBytes)
	durationMs := event.FinishedAt.Sub(event.StartedAt).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}

	payload := WebhookPayload{
		Event:            "task.completed",
		TaskID:           event.TaskID,
		Kind:             event.Kind,
		Project:          event.Project,
		WorkDir:          event.WorkDir,
		Command:          cmdPreview,
		Status:           event.Status,
		ExitCode:         event.ExitCode,
		HeadSHA:          event.HeadSHA,
		StartedAt:        event.StartedAt.UTC().Format(time.RFC3339),
		FinishedAt:       event.FinishedAt.UTC().Format(time.RFC3339),
		DurationMs:       durationMs,
		LogPath:          event.LogPath,
		OutputTail:       tail,
		WorkflowGuidance: event.WorkflowGuidance,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, n.targetURL, bytes.NewReader(body))
	if err != nil {
		return redactWebhookURLError("build webhook request", n.RedactedTarget(), err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "workspace-mcp-webhook")
	req.Header.Set("X-Workspace-MCP-Event", payload.Event)
	req.Header.Set("X-Workspace-MCP-Task-ID", sanitizeHeader(event.TaskID))
	if n.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+n.bearerToken)
	}
	if len(n.hmacSecret) > 0 {
		mac := hmac.New(sha256.New, n.hmacSecret)
		_, _ = mac.Write(body)
		req.Header.Set("X-Workspace-MCP-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := n.client.Do(req)
	if err != nil {
		return redactWebhookURLError("webhook POST failed", n.RedactedTarget(), err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}

	extraSecrets := make([]string, 0, 2)
	if n.bearerToken != "" {
		extraSecrets = append(extraSecrets, n.bearerToken)
	}
	if len(n.hmacSecret) > 0 {
		extraSecrets = append(extraSecrets, string(n.hmacSecret))
	}
	//Why: Read enough bytes to cover the snippet plus the longest redaction pattern so a
	// query secret straddling the 256-byte boundary is redacted before truncation.
	maxPatternLen := maxWebhookRedactionPatternLen(n.targetURL, extraSecrets...)
	readLimit := int64(maxWebhookErrBodyBytes + maxPatternLen)
	errSnippet, _ := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	safePrefixBytes := len(errSnippet)
	if int64(len(errSnippet)) == readLimit {
		//Why: When LimitReader hits readLimit, a secret starting in the trailing
		// maxPatternLen window may be truncated before matching. Bound redaction output
		// by raw byte offset maxWebhookErrBodyBytes so neither trimming nor expanding
		// [REDACTED] substitutions can pull a partial tail secret into the snippet.
		safePrefixBytes = maxWebhookErrBodyBytes
	}
	snippet := strings.TrimSpace(redactWebhookSnippetPrefix(string(errSnippet), n.targetURL, safePrefixBytes, extraSecrets...))
	if len(snippet) > maxWebhookErrBodyBytes {
		snippet = truncateWebhookUTF8(snippet, maxWebhookErrBodyBytes)
	}
	if snippet != "" {
		return fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, snippet)
	}
	return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
}

// Why: http.Client.Do and URL request builders return *url.Error containing the full
// request URL (including query-string credentials such as ?token=...). Unwrap *url.Error
// and emit only the query-redacted target plus the underlying cause.
func redactWebhookURLError(prefix, target string, err error) error {
	unwrapped := err
	for {
		var ue *url.Error
		if !errors.As(unwrapped, &ue) {
			break
		}
		if ue.Err == nil {
			unwrapped = errors.New("request error")
			break
		}
		unwrapped = ue.Err
	}
	if target != "" {
		return fmt.Errorf("%s (%s): %w", prefix, target, unwrapped)
	}
	return fmt.Errorf("%s: %w", prefix, unwrapped)
}

// Why: Proxies or webhook endpoints sometimes echo the request URI/query string in 4xx/5xx
// response bodies. Scrub the configured URL, raw query, and query secret values using raw
// input byte offsets so the safePrefixBytes cutoff is invariant to length changes from
// [REDACTED] expansions/contractions or later trimming.
func redactWebhookSnippetPrefix(raw, targetURL string, safePrefixBytes int, extraSecrets ...string) string {
	if raw == "" || safePrefixBytes <= 0 {
		return ""
	}
	cut := safePrefixBytes
	if cut > len(raw) {
		cut = len(raw)
	}
	masked := make([]bool, len(raw))
	if targetURL != "" {
		markPatternBytes(masked, raw, targetURL, 0)
		if u, err := url.Parse(targetURL); err == nil && u.RawQuery != "" {
			markPatternBytes(masked, raw, u.RawQuery, 0)
			for k, vals := range u.Query() {
				for _, v := range vals {
					if v == "" {
						continue
					}
					variants := webhookQueryValueVariants(v)
					//Why: Redact short values in k=v form to avoid mangling unrelated short tokens
					// (e.g. digits) in error bodies, while scrubbing longer values unconditionally.
					for _, variant := range variants {
						markPatternBytes(masked, raw, k+"="+variant, len(k)+1)
					}
					if len(v) >= 6 {
						for _, variant := range variants {
							markPatternBytes(masked, raw, variant, 0)
						}
					}
				}
			}
		}
	}
	for _, secret := range extraSecrets {
		if secret != "" {
			markPatternBytes(masked, raw, secret, 0)
		}
	}
	if cut < len(raw) && !masked[cut] {
		//Why: Never split an unmasked multi-byte UTF-8 rune at the raw cutoff boundary.
		for cut > 0 && !masked[cut-1] && !utf8.RuneStart(raw[cut]) {
			cut--
		}
	}
	var b strings.Builder
	b.Grow(cut)
	for i := 0; i < cut; {
		if masked[i] {
			b.WriteString("[REDACTED]")
			for i < len(raw) && masked[i] {
				i++
			}
			continue
		}
		start := i
		for i < cut && !masked[i] {
			i++
		}
		b.WriteString(raw[start:i])
	}
	return b.String()
}

func markPatternBytes(masked []bool, raw, pattern string, prefixSkip int) {
	if pattern == "" || len(pattern) > len(raw) {
		return
	}
	for start := 0; start <= len(raw)-len(pattern); {
		idx := strings.Index(raw[start:], pattern)
		if idx < 0 {
			return
		}
		abs := start + idx
		for i := abs + prefixSkip; i < abs+len(pattern); i++ {
			masked[i] = true
		}
		start = abs + 1
	}
}

// Why: url.QueryEscape can expand unescaped query characters (e.g. '/', ':', non-ASCII)
// up to 3x raw length, so compute the exact maximum replacement pattern length rather
// than assuming len(targetURL) is an upper bound.
func maxWebhookRedactionPatternLen(targetURL string, extraSecrets ...string) int {
	maxLen := len(targetURL)
	for _, secret := range extraSecrets {
		if len(secret) > maxLen {
			maxLen = len(secret)
		}
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.RawQuery == "" {
		return maxLen
	}
	if len(u.RawQuery) > maxLen {
		maxLen = len(u.RawQuery)
	}
	for k, vals := range u.Query() {
		for _, v := range vals {
			if v == "" {
				continue
			}
			for _, variant := range webhookQueryValueVariants(v) {
				if l := len(k) + 1 + len(variant); l > maxLen {
					maxLen = l
				}
			}
		}
	}
	return maxLen
}

func webhookQueryValueVariants(v string) []string {
	variants := []string{v}
	add := func(s string) {
		for _, existing := range variants {
			if existing == s {
				return
			}
		}
		variants = append(variants, s)
	}
	esc := url.QueryEscape(v)
	add(esc)
	if strings.ContainsRune(esc, '+') {
		pct20 := strings.ReplaceAll(esc, "+", "%20")
		add(pct20)
		add(lowerPercentHex(pct20))
	}
	add(lowerPercentHex(esc))
	return variants
}

func lowerPercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	buf := []byte(s)
	changed := false
	for i := 0; i+2 < len(buf); i++ {
		if buf[i] != '%' {
			continue
		}
		for j := i + 1; j <= i+2; j++ {
			if buf[j] >= 'A' && buf[j] <= 'F' {
				buf[j] += 'a' - 'A'
				changed = true
			}
		}
		i += 2
	}
	if !changed {
		return s
	}
	return string(buf)
}

func truncateWebhookUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "\n... [truncated]"
	limit := maxBytes - len(suffix)
	if limit <= 0 {
		//Why: Walk back to a valid UTF-8 rune boundary even when maxBytes is smaller
		// than the truncation suffix so multi-byte characters are never split.
		cut := 0
		for i := range s {
			if i > maxBytes {
				break
			}
			cut = i
		}
		return s[:cut]
	}
	cut := 0
	for i := range s {
		if i > limit {
			break
		}
		cut = i
	}
	if cut == 0 {
		return suffix
	}
	return strings.TrimRight(s[:cut], " \t\r\n") + suffix
}
