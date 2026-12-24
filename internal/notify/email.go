package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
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
)

// TaskCompletionEvent carries structured metadata for a finished background task.
type TaskCompletionEvent struct {
	TaskID     string
	Kind       string
	Project    string
	WorkDir    string
	Command    string
	Status     string
	ExitCode   int
	StartedAt  time.Time
	FinishedAt time.Time
	LogPath    string
	OutputTail string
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
	toAddrs := make([]string, 0, len(cfg.To))
	for _, rcpt := range cfg.To {
		parsedRcpt, err := mail.ParseAddress(rcpt)
		if err != nil {
			return nil, fmt.Errorf("invalid email recipient address %q: %w", rcpt, err)
		}
		toAddrs = append(toAddrs, parsedRcpt.Address)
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
	}
	if cfg.SendTimeout.Duration <= 0 {
		cfg.SendTimeout.Duration = 15 * time.Second
	}

	statuses := make(map[string]struct{}, len(cfg.OnStatuses))
	for _, s := range cfg.OnStatuses {
		//Why: Config validation accepts case-insensitive on_statuses values, so normalize
		// to lowercase here to match lowercase runtime task statuses.
		if normalized := strings.ToLower(strings.TrimSpace(s)); normalized != "" {
			statuses[normalized] = struct{}{}
		}
	}

	return &EmailNotifier{
		cfg:      cfg,
		fromAddr: parsedFrom.Address,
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

func (n *EmailNotifier) formatSubject(event TaskCompletionEvent) string {
	prefix := sanitizeHeader(strings.TrimSpace(n.cfg.SubjectPrefix))
	target := sanitizeHeader(strings.TrimSpace(event.Project))
	if target == "" {
		target = sanitizeHeader(event.WorkDir)
	}
	status := sanitizeHeader(event.Status)
	taskID := sanitizeHeader(event.TaskID)
	if prefix == "" {
		return fmt.Sprintf("[%s] %s (%s)", status, target, taskID)
	}
	return fmt.Sprintf("%s [%s] %s (%s)", prefix, status, target, taskID)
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
	fmt.Fprintf(&b, "From: %s\r\n", sanitizeHeader(from))
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(sanitizeRecipients(to), ", "))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", randomMessageIDLocal(), extractEmailDomain(from))
	fmt.Fprintf(&b, "Subject: %s\r\n", sanitizeHeader(subject))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return []byte(b.String())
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
