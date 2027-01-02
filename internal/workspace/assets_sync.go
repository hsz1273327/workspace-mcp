package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

// SyncInbox triggers an administrator-configured internal HTTP POST endpoint (such as rclone rcd)
// to synchronize remote storage into the shared inbox directory immediately, or queries the status
// of an asynchronous sync job when opts.JobID is provided.
func SyncInbox(ctx context.Context, opts SyncInboxOptions) (*SyncInboxResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	jobID, hasJobID, err := normalizeSyncJobID(opts.JobID)
	if err != nil {
		return nil, err
	}

	targetURL, err := resolveSyncTargetURL(opts, hasJobID)
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultSyncTimeout
	}
	if timeout > maxSyncTimeout {
		timeout = maxSyncTimeout
	}
	// Preserve a shorter caller-configured HTTPClient timeout while still bounding
	// both the request context and client to <= maxSyncTimeout.
	var client http.Client
	if opts.HTTPClient != nil {
		client = *opts.HTTPClient
		if client.Timeout > 0 && client.Timeout < timeout {
			timeout = client.Timeout
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload := strings.TrimSpace(opts.Payload)
	if payload == "" {
		payload = "{}"
	}
	if hasJobID {
		b, marshalErr := json.Marshal(map[string]any{"jobid": jobID})
		if marshalErr != nil {
			return nil, fmt.Errorf("marshal job status payload: %w", marshalErr)
		}
		payload = string(b)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewBufferString(payload))
	if err != nil {
		return nil, fmt.Errorf("build sync request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	if user := strings.TrimSpace(opts.BasicAuthUser); user != "" {
		passEnv := strings.TrimSpace(opts.BasicAuthPassEnv)
		if passEnv == "" {
			return nil, errors.New("sync basic auth password_env is required when basic_auth_user is set")
		}
		pass := os.Getenv(passEnv)
		if pass == "" {
			return nil, fmt.Errorf("sync basic auth password env var %q is empty", passEnv)
		}
		req.SetBasicAuth(user, pass)
	} else if tokEnv := strings.TrimSpace(opts.BearerTokenEnv); tokEnv != "" {
		tok := strings.TrimSpace(os.Getenv(tokEnv))
		if tok == "" {
			return nil, fmt.Errorf("sync bearer token env var %q is empty", tokEnv)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// Always enforce bounded timeout and disable redirects (even for caller-supplied clients)
	// so credentials are never forwarded to a redirected host.
	client.Timeout = timeout
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute inbox sync request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	//Why: Read limit+1 bytes so oversized job-status responses fail loudly instead of silently
	// failing JSON unmarshal and stalling polling forever on finished=false.
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSyncRespBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("read inbox sync response: %w", readErr)
	}
	if len(bodyBytes) > maxSyncRespBytes {
		return nil, fmt.Errorf("inbox sync failed with HTTP %d: response exceeded %d byte limit", resp.StatusCode, maxSyncRespBytes)
	}
	preview := strings.TrimSpace(truncateUTF8Bytes(bodyBytes, maxSyncRespPreview))
	durationMs := time.Since(start).Milliseconds()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if detail := extractJSONErrorMessage(bodyBytes); detail != "" {
			return nil, fmt.Errorf("inbox sync failed with HTTP %d: %s", resp.StatusCode, detail)
		}
		return nil, fmt.Errorf("inbox sync failed with HTTP %d: %s", resp.StatusCode, preview)
	}

	res := &SyncInboxResult{
		StatusCode:      resp.StatusCode,
		DurationMs:      durationMs,
		ResponsePreview: preview,
	}

	if hasJobID {
		if len(bytes.TrimSpace(bodyBytes)) == 0 {
			return nil, fmt.Errorf("inbox sync job status response is empty (HTTP %d)", resp.StatusCode)
		}
		var parsed struct {
			Finished *bool    `json:"finished"`
			Success  *bool    `json:"success"`
			Error    string   `json:"error"`
			Duration *float64 `json:"duration"`
		}
		finished := false
		success := false
		res.JobID = jobID
		res.Finished = &finished
		res.Success = &success
		if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
			return nil, fmt.Errorf("decode inbox sync job status response: %w", err)
		}
		if parsed.Finished != nil {
			res.Finished = parsed.Finished
		}
		if parsed.Success != nil {
			res.Success = parsed.Success
		}
		res.Error = strings.TrimSpace(parsed.Error)
		if parsed.Duration != nil {
			sec := *parsed.Duration
			res.DurationSec = &sec
		}
		return res, nil
	}

	if asyncJobID, ok := extractAsyncJobID(bodyBytes); ok {
		res.Async = true
		res.JobID = asyncJobID
	}

	return res, nil
}

func validateEndpointURL(rawURL, label string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("assets inbox %s is not configured", label)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f {
			return nil, fmt.Errorf("%s contains invalid control or whitespace characters", label)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s", label)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s must not contain embedded credentials; configure env-based auth instead", label)
	}
	if (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("invalid %s %q (must be http:// or https://)", label, u.Redacted())
	}
	return u, nil
}

func resolveSyncTargetURL(opts SyncInboxOptions, hasJobID bool) (string, error) {
	syncURL, err := validateEndpointURL(opts.URL, "sync_url")
	if err != nil {
		return "", err
	}
	if !hasJobID {
		return syncURL.String(), nil
	}

	if strings.TrimSpace(opts.StatusURL) != "" {
		statusURL, err := validateEndpointURL(opts.StatusURL, "sync_status_url")
		if err != nil {
			return "", err
		}
		return statusURL.String(), nil
	}

	cleanPath := strings.TrimRight(syncURL.Path, "/")
	for _, suffix := range []string{"/sync/copy", "/sync/sync"} {
		if strings.HasSuffix(cleanPath, suffix) {
			derived := *syncURL
			derived.Path = strings.TrimSuffix(cleanPath, suffix) + "/job/status"
			return derived.String(), nil
		}
	}

	return "", fmt.Errorf("assets.sync_status_url is not configured and cannot be derived from sync_url %q (expected path ending in /sync/copy or /sync/sync)", syncURL.Redacted())
}

func normalizeSyncJobID(raw any) (any, bool, error) {
	if raw == nil {
		return nil, false, nil
	}
	switch v := raw.(type) {
	case int:
		if v <= 0 {
			return nil, false, fmt.Errorf("invalid job_id %d: must be a positive integer", v)
		}
		return int64(v), true, nil
	case int64:
		if v <= 0 {
			return nil, false, fmt.Errorf("invalid job_id %d: must be a positive integer", v)
		}
		return v, true, nil
	case uint:
		if v == 0 {
			return nil, false, errors.New("invalid job_id 0: must be a positive integer")
		}
		if uint64(v) > math.MaxInt64 {
			return nil, false, fmt.Errorf("invalid job_id %d: exceeds maximum int64 value", v)
		}
		return int64(v), true, nil
	case uint64:
		if v == 0 {
			return nil, false, errors.New("invalid job_id 0: must be a positive integer")
		}
		if v > math.MaxInt64 {
			return nil, false, fmt.Errorf("invalid job_id %d: exceeds maximum int64 value", v)
		}
		return int64(v), true, nil
	case float64:
		if v <= 0 || float64(int64(v)) != v {
			return nil, false, fmt.Errorf("invalid job_id %v: must be a positive integer", v)
		}
		return int64(v), true, nil
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return nil, false, fmt.Errorf("invalid job_id %s: must be a positive integer", v.String())
		}
		if n <= 0 {
			return nil, false, fmt.Errorf("invalid job_id %d: must be a positive integer", n)
		}
		return n, true, nil
	case string:
		return normalizeStringJobID(v)
	default:
		return nil, false, fmt.Errorf("invalid job_id type %T", raw)
	}
}

func normalizeStringJobID(s string) (any, bool, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, false, nil
	}
	if len(trimmed) > 128 {
		return nil, false, errors.New("invalid job_id: exceeds maximum length of 128")
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f || strings.ContainsRune("/\\?#&=", rune(c)) {
			return nil, false, fmt.Errorf("invalid job_id %q: contains disallowed characters", trimmed)
		}
	}
	allDigits := true
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		var n int64
		for i := 0; i < len(trimmed); i++ {
			digit := int64(trimmed[i] - '0')
			if n > (1<<63-1-digit)/10 {
				return trimmed, true, nil
			}
			n = n*10 + digit
		}
		if n <= 0 {
			return nil, false, errors.New("invalid job_id 0: must be a positive integer")
		}
		return n, true, nil
	}
	return trimmed, true, nil
}

func extractAsyncJobID(body []byte) (any, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, false
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	raw, exists := obj["jobid"]
	if !exists || raw == nil {
		return nil, false
	}
	normalized, ok, err := normalizeSyncJobID(raw)
	if err != nil || !ok {
		return nil, false
	}
	return normalized, true
}

func truncateUTF8Bytes(b []byte, maxBytes int) string {
	if len(b) <= maxBytes {
		return string(b)
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return string(b[:cut])
}

func extractJSONErrorMessage(body []byte) string {
	var obj map[string]any
	if len(body) == 0 || json.Unmarshal(body, &obj) != nil || obj == nil {
		return ""
	}
	if errVal, ok := obj["error"].(string); ok {
		return strings.TrimSpace(errVal)
	}
	return ""
}
