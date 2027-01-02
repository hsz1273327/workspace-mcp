package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

const (
	maxEmailOutputTailBytes = 4096
	maxCommandPreviewChars  = 240
	//Why: RFC 5321 §4.5.3.1.6 caps physical SMTP lines at 998 octets (excluding CRLF).
	// Folding headers at RFC 5322's 78-octet target and chunking oversized uninterrupted
	// tokens keeps every header line strictly below 998 octets.
	maxSMTPHeaderLineOctets     = 78
	maxSMTPHeaderTokenOctets    = 900
	maxEncodedWordRawChunkBytes = 45
)

// TaskCompletionEvent carries structured metadata for a finished background task.
type TaskCompletionEvent struct {
	TaskID           string
	Kind             string
	Project          string
	WorkDir          string
	Command          string
	Status           string
	ExitCode         int
	HeadSHA          string
	StartedAt        time.Time
	FinishedAt       time.Time
	LogPath          string
	WorkflowGuidance string
	OutputTail       string
}

// Notifier delivers background task completion notifications.
type Notifier interface {
	NotifyTaskCompleted(ctx context.Context, event TaskCompletionEvent) error
}

type smtpSendFunc func(ctx context.Context, addr string, host string, auth smtp.Auth, from string, to []string, msg []byte, implicitTLS bool) error

// EmailNotifier sends plain-text task completion summaries via SMTP.
type EmailNotifier struct {
	cfg      config.EmailNotificationConfig
	fromAddr string
	toAddrs  []string
	statuses map[string]struct{}
	sendFn   smtpSendFunc
}

// NewEmailNotifier creates an EmailNotifier from externalized configuration.
func NewEmailNotifier(cfg config.EmailNotificationConfig) (*EmailNotifier, error) {
	if !cfg.Enabled {
		return nil, errors.New("email notifications are disabled")
	}
	//Why: Reject CR/LF and control characters before TrimSpace so trailing control bytes
	// are not silently masked.
	for i := 0; i < len(cfg.SMTPHost); i++ {
		if cfg.SMTPHost[i] < 0x20 || cfg.SMTPHost[i] == 0x7f {
			return nil, errors.New("smtp_host contains invalid control or whitespace characters")
		}
	}
	for i := 0; i < len(cfg.Username); i++ {
		if cfg.Username[i] < 0x20 || cfg.Username[i] == 0x7f {
			return nil, errors.New("smtp username contains invalid control characters")
		}
	}
	cfg.SMTPHost = strings.TrimSpace(cfg.SMTPHost)
	cfg.From = strings.TrimSpace(sanitizeHeader(cfg.From))
	cfg.To = sanitizeRecipients(cfg.To)
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.PasswordEnv = strings.TrimSpace(cfg.PasswordEnv)

	if cfg.SMTPHost == "" || cfg.From == "" || len(cfg.To) == 0 {
		return nil, errors.New("smtp_host, from, and at least one valid recipient in to are required for email notifications")
	}
	//Why: Validate RFC 5322 addresses at construction and extract bare envelope addresses
	// so display-name headers (e.g. "Bot <bot@example.com>") work without producing invalid
	// MAIL FROM / RCPT TO commands at runtime.
	parsedFrom, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("invalid email from address %q: %w", cfg.From, err)
	}
	fromEnvelope := canonicalEnvelopeAddr(parsedFrom.Address)
	if len(fromEnvelope) > 254 {
		return nil, fmt.Errorf("email from address %q exceeds RFC 5321 254-octet limit", fromEnvelope)
	}
	toAddrs := make([]string, 0, len(cfg.To))
	for _, rcpt := range cfg.To {
		parsedRcpt, err := mail.ParseAddress(rcpt)
		if err != nil {
			return nil, fmt.Errorf("invalid email recipient address %q: %w", rcpt, err)
		}
		rcptEnvelope := canonicalEnvelopeAddr(parsedRcpt.Address)
		if len(rcptEnvelope) > 254 {
			return nil, fmt.Errorf("email recipient address %q exceeds RFC 5321 254-octet limit", rcptEnvelope)
		}
		toAddrs = append(toAddrs, rcptEnvelope)
	}
	for i := 0; i < len(cfg.SMTPHost); i++ {
		if cfg.SMTPHost[i] <= 0x20 || cfg.SMTPHost[i] == 0x7f {
			return nil, errors.New("smtp_host contains invalid control or whitespace characters")
		}
	}
	//Why: Reject bracketed IPv6 literals (e.g. "[::1]") because net.JoinHostPort wraps IPv6
	// addresses itself and would otherwise produce invalid dial targets like "[[::1]]:587".
	if strings.HasPrefix(cfg.SMTPHost, "[") || strings.HasSuffix(cfg.SMTPHost, "]") {
		return nil, errors.New("smtp_host must use a bare IPv6 literal without brackets")
	}
	//Why: Reject embedded ":port" in smtp_host (while allowing bare IPv6 literals) so
	// net.JoinHostPort(smtp_host, smtp_port) fails fast at construction instead of at dial time.
	if net.ParseIP(cfg.SMTPHost) == nil {
		if _, _, err := net.SplitHostPort(cfg.SMTPHost); err == nil {
			return nil, errors.New("smtp_host must not include an embedded port; configure smtp_port separately")
		}
	}
	if cfg.Username != "" {
		if cfg.PasswordEnv == "" {
			return nil, errors.New("password_env is required when smtp username is set")
		}
		//Why: Fail fast at startup when smtp_username is configured but password_env is
		// unset or empty, matching webhook/OAuth/preview startup validation instead of
		// silently dropping completion notifications at runtime.
		if os.Getenv(cfg.PasswordEnv) == "" {
			return nil, fmt.Errorf("smtp password env var %q is empty", cfg.PasswordEnv)
		}
	}
	if cfg.SMTPPort <= 0 {
		cfg.SMTPPort = 587
	} else if cfg.SMTPPort > 65535 {
		return nil, fmt.Errorf("smtp_port %d exceeds maximum 65535", cfg.SMTPPort)
	}
	if cfg.SendTimeout.Duration <= 0 {
		cfg.SendTimeout.Duration = 15 * time.Second
	}

	statuses := make(map[string]struct{}, len(cfg.OnStatuses))
	for _, s := range cfg.OnStatuses {
		normalized := strings.ToLower(strings.TrimSpace(s))
		if normalized == "" {
			return nil, errors.New("email on_statuses entries must not be empty")
		}
		//Why: Config validation accepts case-insensitive on_statuses values, so normalize
		// to lowercase here to match lowercase runtime task statuses.
		statuses[normalized] = struct{}{}
	}

	return &EmailNotifier{
		cfg:      cfg,
		fromAddr: fromEnvelope,
		toAddrs:  toAddrs,
		statuses: statuses,
		sendFn:   sendSMTPMessage,
	}, nil
}

// NotifyTaskCompleted sends an SMTP email if event.Status matches the configured statuses.
func (n *EmailNotifier) NotifyTaskCompleted(ctx context.Context, event TaskCompletionEvent) error {
	if len(n.statuses) > 0 {
		if _, ok := n.statuses[strings.ToLower(strings.TrimSpace(event.Status))]; !ok {
			return nil
		}
	}

	var auth smtp.Auth
	if n.cfg.Username != "" {
		pass := os.Getenv(n.cfg.PasswordEnv)
		if pass == "" {
			return fmt.Errorf("smtp password env var %q is empty", n.cfg.PasswordEnv)
		}
		auth = smtp.PlainAuth("", n.cfg.Username, pass, n.cfg.SMTPHost)
	}

	subject := n.formatSubject(event)
	body := formatBody(event)
	rawMsg := buildRFC822Message(n.cfg.From, n.cfg.To, subject, body)

	sendCtx, cancel := context.WithTimeout(ctx, n.cfg.SendTimeout.Duration)
	defer cancel()

	addr := net.JoinHostPort(n.cfg.SMTPHost, strconv.Itoa(n.cfg.SMTPPort))
	return n.sendFn(sendCtx, addr, n.cfg.SMTPHost, auth, n.fromAddr, n.toAddrs, rawMsg, n.cfg.UseImplicitTLS)
}

func shortHeadSHA(sha string) string {
	trimmed := strings.TrimSpace(sha)
	if trimmed == "" {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return ""
		}
	}
	if len(trimmed) <= 7 {
		return trimmed
	}
	return trimmed[:7]
}

func (n *EmailNotifier) formatSubject(event TaskCompletionEvent) string {
	prefix := sanitizeHeader(strings.TrimSpace(n.cfg.SubjectPrefix))
	target := sanitizeHeader(strings.TrimSpace(event.Project))
	if target == "" {
		target = sanitizeHeader(event.WorkDir)
	}
	status := sanitizeHeader(event.Status)
	taskID := sanitizeHeader(event.TaskID)
	label := taskID
	if headSHA := shortHeadSHA(sanitizeHeader(event.HeadSHA)); headSHA != "" && taskID != "" {
		label = fmt.Sprintf("%s @ %s", taskID, headSHA)
	}
	if prefix == "" {
		return fmt.Sprintf("[%s] %s (%s)", status, target, label)
	}
	return fmt.Sprintf("%s [%s] %s (%s)", prefix, status, target, label)
}

func formatBody(event TaskCompletionEvent) string {
	duration := event.FinishedAt.Sub(event.StartedAt).Round(time.Millisecond)
	if duration < 0 {
		duration = 0
	}
	cmdPreview := truncateUTF8Prefix(strings.TrimSpace(event.Command), maxCommandPreviewChars)
	tail := truncateUTF8Suffix(event.OutputTail, maxEmailOutputTailBytes)

	var b strings.Builder
	fmt.Fprintf(&b, "Task ID:   %s\n", event.TaskID)
	if headSHA := strings.TrimSpace(event.HeadSHA); headSHA != "" {
		fmt.Fprintf(&b, "Head SHA:  %s\n", headSHA)
	}
	if event.Project != "" {
		fmt.Fprintf(&b, "Project:   %s\n", event.Project)
	}
	fmt.Fprintf(&b, "WorkDir:   %s\n", event.WorkDir)
	fmt.Fprintf(&b, "Status:    %s\n", event.Status)
	fmt.Fprintf(&b, "Exit Code: %d\n", event.ExitCode)
	fmt.Fprintf(&b, "Duration:  %s\n", duration)
	fmt.Fprintf(&b, "Command:   %s\n", cmdPreview)
	if event.LogPath != "" {
		fmt.Fprintf(&b, "Log Path:  %s\n", event.LogPath)
	}
	//Why: Render opt-in workflow_guidance in its own read-only block separate from
	// Output Tail so reviewer findings remain unmodified and independently parseable.
	if guidance := strings.TrimSpace(event.WorkflowGuidance); guidance != "" {
		b.WriteString("\n--- Workflow Guidance ---\n")
		b.WriteString(guidance)
		if !strings.HasSuffix(guidance, "\n") {
			b.WriteByte('\n')
		}
	}
	if strings.TrimSpace(tail) != "" {
		b.WriteString("\n--- Output Tail ---\n")
		b.WriteString(tail)
		if !strings.HasSuffix(tail, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func buildRFC822Message(from string, to []string, subject, body string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", formatAndFoldAddress(from))
	fmt.Fprintf(&b, "To: %s\r\n", foldHeaderAddresses(sanitizeRecipients(to)))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", randomMessageIDLocal(), extractEmailDomain(from))
	fmt.Fprintf(&b, "Subject: %s\r\n", encodeAndFoldSubject(subject))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("\r\n")

	//Why: RFC 5321 §4.5.3.1.6 forbids SMTP lines longer than 998 octets; raw background
	// task output (such as minified JSON/JSONL logs) routinely exceeds this limit and fails
	// with 500 "Line too long". Encoding with stdlib mime/quotedprintable enforces <=76-octet
	// soft-wrapped lines and canonical CRLF endings while preserving exact content on decode.
	var encodedBody strings.Builder
	qpw := quotedprintable.NewWriter(&encodedBody)
	_, _ = qpw.Write([]byte(body))
	_ = qpw.Close()
	b.WriteString(encodedBody.String())
	return []byte(b.String())
}

func foldHeaderAddresses(recipients []string) string {
	if len(recipients) == 0 {
		return ""
	}
	formatted := make([]string, len(recipients))
	for i, rcpt := range recipients {
		formatted[i] = formatAndFoldAddress(rcpt)
	}
	if len(formatted) == 1 {
		return formatted[0]
	}
	var b strings.Builder
	lineLen := len("To: ")
	for i, rcpt := range formatted {
		firstSegLen := len(rcpt)
		if idx := strings.Index(rcpt, "\r\n"); idx >= 0 {
			firstSegLen = idx
		}
		if i > 0 {
			if lineLen+2+firstSegLen > maxSMTPHeaderLineOctets {
				b.WriteString(",\r\n ")
				lineLen = 1
			} else {
				b.WriteString(", ")
				lineLen += 2
			}
		}
		b.WriteString(rcpt)
		if lastNL := strings.LastIndex(rcpt, "\r\n"); lastNL >= 0 {
			lineLen = len(rcpt) - (lastNL + 2)
		} else {
			lineLen += len(rcpt)
		}
	}
	return b.String()
}

func formatAndFoldAddress(raw string) string {
	cleaned := strings.TrimSpace(sanitizeHeader(raw))
	if cleaned == "" {
		return ""
	}
	addr, err := mail.ParseAddress(cleaned)
	if err != nil {
		return cleaned
	}
	//Why: mail.ParseAddress unquotes quoted local-parts and tolerates arbitrary
	// CFWS after '@'; always canonicalize the addr-spec via mail.Address.String()
	// so quoted local-parts stay RFC-valid and display-name-less headers cannot
	// exceed RFC 5321's 998-octet line limit via padded CFWS.
	canonicalAngle := (&mail.Address{Address: addr.Address}).String()
	if addr.Name == "" {
		return strings.TrimSuffix(strings.TrimPrefix(canonicalAngle, "<"), ">")
	}
	//Why: Keep short printable-ASCII display names verbatim (e.g. "Workspace Bot" <bot@example.com>),
	// while encoding and folding long or non-ASCII display names into RFC 2047 words so From/To
	// header lines never exceed RFC 5321's 998-octet physical line limit.
	if len(cleaned) <= maxSMTPHeaderLineOctets && isPrintableASCII(cleaned) {
		return cleaned
	}
	return encodeOversizedTokenRFC2047(addr.Name) + "\r\n " + canonicalAngle
}

// canonicalEnvelopeAddr re-formats an unquoted mail.Address.Address via
// mail.Address.String() and strips outer angle brackets so quoted local-parts
// (e.g. `"a b"@example.com`) remain validly quoted in SMTP MAIL FROM/RCPT TO.
func canonicalEnvelopeAddr(address string) string {
	formatted := (&mail.Address{Address: address}).String()
	return strings.TrimSuffix(strings.TrimPrefix(formatted, "<"), ">")
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func encodeAndFoldSubject(subject string) string {
	clean := sanitizeHeader(subject)
	if clean == "" {
		return ""
	}
	encoded := mime.QEncoding.Encode("UTF-8", clean)
	if len("Subject: ")+len(encoded) <= maxSMTPHeaderLineOctets {
		return encoded
	}
	words := strings.Split(encoded, " ")
	for _, word := range words {
		if len(word) > maxSMTPHeaderTokenOctets {
			//Why: A whitespace-free ASCII token exceeding 900 octets cannot be folded with raw
			// FWS without injecting spaces into the decoded value, and encoding only isolated
			// tokens would lose separating whitespace between adjacent encoded-words (RFC 2047 §6.2).
			// Encoding the whole subject as chunked UTF-8 Base64 encoded-words preserves spaces verbatim.
			return encodeOversizedTokenRFC2047(clean)
		}
	}
	var b strings.Builder
	lineLen := len("Subject: ")
	for i, word := range words {
		if i > 0 {
			if lineLen+1+len(word) > maxSMTPHeaderLineOctets {
				b.WriteString("\r\n ")
				lineLen = 1
			} else {
				b.WriteByte(' ')
				lineLen++
			}
		}
		b.WriteString(word)
		lineLen += len(word)
	}
	return b.String()
}

func encodeOversizedTokenRFC2047(token string) string {
	var parts []string
	for len(token) > 0 {
		n := maxEncodedWordRawChunkBytes
		if n >= len(token) {
			n = len(token)
		} else {
			for n > 0 && !utf8.RuneStart(token[n]) {
				n--
			}
			if n == 0 {
				_, size := utf8.DecodeRuneInString(token)
				n = size
			}
		}
		parts = append(parts, "=?UTF-8?b?"+base64.StdEncoding.EncodeToString([]byte(token[:n]))+"?=")
		token = token[n:]
	}
	return strings.Join(parts, "\r\n ")
}

func randomMessageIDLocal() string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("ws-%d", time.Now().UTC().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

func extractEmailDomain(from string) string {
	cleaned := strings.TrimSpace(sanitizeHeader(from))
	if cleaned == "" {
		return "workspace-mcp.local"
	}
	addr, err := mail.ParseAddress(cleaned)
	if err != nil {
		return "workspace-mcp.local"
	}
	atIdx := strings.LastIndexByte(addr.Address, '@')
	if atIdx < 0 || atIdx+1 >= len(addr.Address) {
		return "workspace-mcp.local"
	}
	domain := strings.TrimSpace(addr.Address[atIdx+1:])
	if domain == "" ||
		strings.ContainsAny(domain, " \t<>\"'@\\") ||
		strings.HasPrefix(domain, ".") ||
		strings.HasSuffix(domain, ".") ||
		strings.Contains(domain, "..") {
		return "workspace-mcp.local"
	}
	return domain
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return s
}

func sanitizeRecipients(to []string) []string {
	out := make([]string, 0, len(to))
	for _, rcpt := range to {
		if cleaned := strings.TrimSpace(sanitizeHeader(rcpt)); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}

func sendSMTPMessage(ctx context.Context, addr, host string, auth smtp.Auth, from string, to []string, msg []byte, implicitTLS bool) error {
	dialer := &net.Dialer{}
	var conn net.Conn
	var err error

	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	if implicitTLS {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dial smtp %s: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	//Why: Propagate ctx.Done() cancellation onto the active SMTP socket so shutdown/Drain
	// aborts in-flight SMTP I/O immediately instead of waiting for the full send_timeout.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	wrapErr := func(prefix string, opErr error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("%s: %w", prefix, ctxErr)
		}
		return fmt.Errorf("%s: %w", prefix, opErr)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return wrapErr("create smtp client", err)
	}
	defer func() { _ = client.Close() }()

	if !implicitTLS {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
		//Why: Surface EHLO failures (including context cancellation/timeout) before calling
		// Extension("STARTTLS"), which otherwise discards helloErr and misreports them as missing STARTTLS.
		if err := client.Hello("localhost"); err != nil {
			return wrapErr("smtp EHLO", err)
		}
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			return errors.New("smtp server does not advertise STARTTLS; refusing plaintext delivery")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return wrapErr("smtp starttls", err)
		}
	}

	if auth != nil {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
		if err := client.Auth(auth); err != nil {
			return wrapErr("smtp auth", err)
		}
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := client.Mail(from); err != nil {
		return wrapErr("smtp MAIL FROM", err)
	}
	for _, rcpt := range to {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("smtp RCPT TO %q: %w", rcpt, err)
		}
		if err := client.Rcpt(rcpt); err != nil {
			return wrapErr(fmt.Sprintf("smtp RCPT TO %q", rcpt), err)
		}
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return wrapErr("smtp DATA", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return wrapErr("smtp write body", err)
	}
	if err := w.Close(); err != nil {
		return wrapErr("smtp close data", err)
	}

	_ = client.Quit()
	return nil
}

func truncateUTF8Prefix(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func truncateUTF8Suffix(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}
