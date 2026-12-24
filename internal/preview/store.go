package preview

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultKeyPrefix   = "workspace-mcp:preview:"
	defaultDialTimeout = 5 * time.Second
	defaultIOTimeout   = 30 * time.Second
	maxMetaHeaderBytes = 64 * 1024
	maxRESPLineBytes   = 64 * 1024
	maxBulkReplyBytes  = 256 * 1024 * 1024
)

// Artifact holds the metadata and raw bytes of an ephemeral previewable file.
type Artifact struct {
	ID        string    `json:"id"`
	Filename  string    `json:"filename"`
	MIMEType  string    `json:"mime_type"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Data      []byte    `json:"-"`
}

// Store persists ephemeral preview artifacts with automatic TTL expiration.
type Store interface {
	Ping(ctx context.Context) error
	Put(ctx context.Context, art Artifact, ttl time.Duration) error
	Get(ctx context.Context, id string) (Artifact, bool, error)
	Delete(ctx context.Context, id string) error
}

// RedisOptions configures a zero-dependency RESP2 Redis/Valkey store.
type RedisOptions struct {
	URL               string
	Password          string
	KeyPrefix         string
	DialTimeout       time.Duration
	IOTimeout         time.Duration
	MaxBulkReplyBytes int64
}

// RedisStore implements Store over raw TCP/TLS using the standard RESP2 protocol,
// compatible with Redis, Valkey, Dragonfly, and KeyDB without external dependencies.
type RedisStore struct {
	addr         string
	useTLS       bool
	serverName   string
	username     string
	password     string
	db           int
	keyPrefix    string
	dialTimeout  time.Duration
	ioTimeout    time.Duration
	maxBulkBytes int64
}

// NewRedisStore parses opts.URL (redis:// or rediss://) and returns a ready-to-use RedisStore.
func NewRedisStore(opts RedisOptions) (*RedisStore, error) {
	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		return nil, errors.New("redis url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse redis url: %w", err)
	}

	var useTLS bool
	switch strings.ToLower(u.Scheme) {
	case "redis":
		useTLS = false
	case "rediss":
		useTLS = true
	default:
		return nil, fmt.Errorf("unsupported redis url scheme %q (must be redis or rediss)", u.Scheme)
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("redis url host is required")
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		port = "6379"
	}

	var username string
	password := opts.Password
	if u.User != nil {
		username = u.User.Username()
		if embeddedPass, ok := u.User.Password(); ok && embeddedPass != "" && password == "" {
			password = embeddedPass
		}
	}

	db := 0
	trimmedPath := strings.TrimPrefix(strings.TrimSpace(u.Path), "/")
	if trimmedPath != "" {
		parsedDB, convErr := strconv.Atoi(trimmedPath)
		if convErr != nil || parsedDB < 0 {
			return nil, fmt.Errorf("invalid redis db index %q", trimmedPath)
		}
		db = parsedDB
	}

	prefix := strings.TrimSpace(opts.KeyPrefix)
	if prefix == "" {
		prefix = defaultKeyPrefix
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	ioTimeout := opts.IOTimeout
	if ioTimeout <= 0 {
		ioTimeout = defaultIOTimeout
	}
	maxBulk := opts.MaxBulkReplyBytes
	if maxBulk <= 0 || maxBulk > maxBulkReplyBytes {
		maxBulk = maxBulkReplyBytes
	}

	return &RedisStore{
		addr:         net.JoinHostPort(host, port),
		useTLS:       useTLS,
		serverName:   host,
		username:     username,
		password:     password,
		db:           db,
		keyPrefix:    prefix,
		dialTimeout:  dialTimeout,
		ioTimeout:    ioTimeout,
		maxBulkBytes: maxBulk,
	}, nil
}

// Ping verifies connectivity and authentication against the configured Redis/Valkey server.
func (s *RedisStore) Ping(ctx context.Context) error {
	conn, r, stopCancel, err := s.openConn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		stopCancel()
		_ = conn.Close()
	}()

	val, _, err := s.execCommand(conn, r, "PING")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("redis PING failed: %w", ctxErr)
		}
		return fmt.Errorf("redis PING failed: %w", err)
	}
	if !strings.EqualFold(string(val), "PONG") {
		return fmt.Errorf("unexpected redis PING reply %q", string(val))
	}
	return nil
}

// Put stores art atomically under <keyPrefix><id> with TTL expiration (SET ... EX).
func (s *RedisStore) Put(ctx context.Context, art Artifact, ttl time.Duration) error {
	if strings.TrimSpace(art.ID) == "" {
		return errors.New("artifact id is required")
	}
	//Why: Round TTL up to avoid truncating fractional seconds below the signed exp timestamp.
	ttlSec := ceilTTLSeconds(ttl)

	header, err := encodeArtifactHeader(art)
	if err != nil {
		return err
	}

	conn, r, stopCancel, err := s.openConn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		stopCancel()
		_ = conn.Close()
	}()

	//Why: Stream the framed header and raw data directly into the RESP writer to avoid
	// allocating a second full-size copy of the artifact payload in memory.
	_, _, err = s.execCommandParts(conn, r,
		[][]byte{[]byte("SET")},
		[][]byte{[]byte(s.keyPrefix + art.ID)},
		[][]byte{header, art.Data},
		[][]byte{[]byte("EX")},
		[][]byte{[]byte(strconv.FormatInt(ttlSec, 10))},
	)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("redis SET failed: %w", ctxErr)
		}
		return fmt.Errorf("redis SET failed: %w", err)
	}
	return nil
}

// Get retrieves the preview artifact by ID, returning (zero, false, nil) if expired or missing.
func (s *RedisStore) Get(ctx context.Context, id string) (Artifact, bool, error) {
	if strings.TrimSpace(id) == "" {
		return Artifact{}, false, nil
	}

	conn, r, stopCancel, err := s.openConn(ctx)
	if err != nil {
		return Artifact{}, false, err
	}
	defer func() {
		stopCancel()
		_ = conn.Close()
	}()

	raw, found, err := s.execCommand(conn, r, "GET", s.keyPrefix+id)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Artifact{}, false, fmt.Errorf("redis GET failed: %w", ctxErr)
		}
		return Artifact{}, false, fmt.Errorf("redis GET failed: %w", err)
	}
	if !found {
		return Artifact{}, false, nil
	}

	art, err := decodeArtifact(raw)
	if err != nil {
		return Artifact{}, false, fmt.Errorf("decode preview artifact %q: %w", id, err)
	}
	return art, true, nil
}

// Delete removes the preview artifact by ID (idempotent no-op if already missing/expired).
func (s *RedisStore) Delete(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}

	conn, r, stopCancel, err := s.openConn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		stopCancel()
		_ = conn.Close()
	}()

	if _, _, err := s.execCommand(conn, r, "DEL", s.keyPrefix+id); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("redis DEL failed: %w", ctxErr)
		}
		return fmt.Errorf("redis DEL failed: %w", err)
	}
	return nil
}

func (s *RedisStore) openConn(ctx context.Context) (net.Conn, *bufio.Reader, func(), error) {
	dialer := &net.Dialer{Timeout: s.dialTimeout}
	var conn net.Conn
	var err error
	if s.useTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				ServerName: s.serverName,
				MinVersion: tls.VersionTLS12,
			},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", s.addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", s.addr)
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("dial redis %s: %w", s.addr, err)
	}

	deadline := time.Now().Add(s.ioTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	//Why: Propagate ctx.Done() cancellation onto the active socket after dial so
	// canceled requests or server shutdowns abort immediately instead of blocking
	// up to preview.io_timeout.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})

	r := bufio.NewReaderSize(conn, 32*1024)

	if s.password != "" {
		var authErr error
		if s.username != "" {
			_, _, authErr = s.execCommand(conn, r, "AUTH", s.username, s.password)
		} else {
			_, _, authErr = s.execCommand(conn, r, "AUTH", s.password)
		}
		if authErr != nil {
			stopCancel()
			_ = conn.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, nil, nil, fmt.Errorf("redis AUTH failed: %w", ctxErr)
			}
			return nil, nil, nil, fmt.Errorf("redis AUTH failed: %w", authErr)
		}
	}

	if s.db != 0 {
		if _, _, selErr := s.execCommand(conn, r, "SELECT", strconv.Itoa(s.db)); selErr != nil {
			stopCancel()
			_ = conn.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, nil, nil, fmt.Errorf("redis SELECT %d failed: %w", s.db, ctxErr)
			}
			return nil, nil, nil, fmt.Errorf("redis SELECT %d failed: %w", s.db, selErr)
		}
	}

	return conn, r, func() { stopCancel() }, nil
}

func (s *RedisStore) execCommand(conn net.Conn, r *bufio.Reader, args ...string) ([]byte, bool, error) {
	bargs := make([][]byte, len(args))
	for i, a := range args {
		bargs[i] = []byte(a)
	}
	return s.execCommandBytes(conn, r, bargs...)
}

func (s *RedisStore) execCommandBytes(conn net.Conn, r *bufio.Reader, args ...[]byte) ([]byte, bool, error) {
	parts := make([][][]byte, len(args))
	for i, a := range args {
		parts[i] = [][]byte{a}
	}
	return s.execCommandParts(conn, r, parts...)
}

func (s *RedisStore) execCommandParts(conn net.Conn, r *bufio.Reader, args ...[][]byte) ([]byte, bool, error) {
	if err := writeRESPCommandParts(conn, args...); err != nil {
		return nil, false, err
	}
	return readRESPReplyWithCap(r, s.maxBulkBytes)
}

func writeRESPCommandParts(w io.Writer, args ...[][]byte) error {
	bw := bufio.NewWriterSize(w, 32*1024)
	if _, err := fmt.Fprintf(bw, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, argParts := range args {
		totalLen := 0
		for _, p := range argParts {
			totalLen += len(p)
		}
		if _, err := fmt.Fprintf(bw, "$%d\r\n", totalLen); err != nil {
			return err
		}
		for _, p := range argParts {
			if len(p) == 0 {
				continue
			}
			if _, err := bw.Write(p); err != nil {
				return err
			}
		}
		if _, err := bw.WriteString("\r\n"); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func readRESPReplyWithCap(r *bufio.Reader, maxBulk int64) ([]byte, bool, error) {
	if maxBulk <= 0 {
		maxBulk = maxBulkReplyBytes
	}

	line, err := readRESPLine(r)
	if err != nil {
		return nil, false, err
	}
	if len(line) == 0 {
		return nil, false, errors.New("empty RESP reply")
	}

	switch line[0] {
	case '+':
		return []byte(line[1:]), true, nil
	case '-':
		return nil, false, errors.New(strings.TrimSpace(line[1:]))
	case ':':
		return []byte(line[1:]), true, nil
	case '$':
		length, convErr := strconv.Atoi(line[1:])
		if convErr != nil {
			return nil, false, fmt.Errorf("invalid RESP bulk length %q: %w", line[1:], convErr)
		}
		if length < 0 {
			return nil, false, nil
		}
		if int64(length) > maxBulk {
			return nil, false, fmt.Errorf("RESP bulk reply length %d exceeds safety cap %d", length, maxBulk)
		}
		buf := make([]byte, length+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, false, err
		}
		if buf[length] != '\r' || buf[length+1] != '\n' {
			return nil, false, errors.New("malformed RESP bulk terminator")
		}
		return buf[:length], true, nil
	default:
		return nil, false, fmt.Errorf("unsupported RESP reply prefix %q", line[0])
	}
}

// Why: bufio.Reader.ReadString('\n') allocates without bound on a newline-free stream;
// bounding RESP header lines via ReadSlice prevents memory exhaustion from a corrupt peer.
func readRESPLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxRESPLineBytes {
			return "", fmt.Errorf("RESP line exceeds safety cap of %d bytes", maxRESPLineBytes)
		}
		buf = append(buf, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", err
	}
	line := string(buf)
	if !strings.HasSuffix(line, "\r\n") {
		return "", errors.New("malformed RESP line ending")
	}
	return line[:len(line)-2], nil
}

func ceilTTLSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 1
	}
	sec := d / time.Second
	if d%time.Second != 0 {
		sec++
	}
	if sec <= 0 {
		return 1
	}
	return int64(sec)
}

// Binary framing for atomic single-key storage:
// [4-byte big-endian uint32 metaJSON length][metaJSON bytes][raw file bytes]
func encodeArtifactHeader(art Artifact) ([]byte, error) {
	metaBytes, err := json.Marshal(art)
	if err != nil {
		return nil, fmt.Errorf("marshal artifact metadata: %w", err)
	}
	if len(metaBytes) > maxMetaHeaderBytes {
		return nil, errors.New("artifact metadata exceeds maximum header size")
	}
	header := make([]byte, 4+len(metaBytes))
	binary.BigEndian.PutUint32(header[:4], uint32(len(metaBytes)))
	copy(header[4:], metaBytes)
	return header, nil
}

func decodeArtifact(raw []byte) (Artifact, error) {
	if len(raw) < 4 {
		return Artifact{}, errors.New("corrupt artifact payload: header truncated")
	}
	metaLen := int(binary.BigEndian.Uint32(raw[:4]))
	if metaLen <= 0 || metaLen > maxMetaHeaderBytes || 4+metaLen > len(raw) {
		return Artifact{}, errors.New("corrupt artifact payload: invalid metadata length")
	}
	var art Artifact
	if err := json.Unmarshal(raw[4:4+metaLen], &art); err != nil {
		return Artifact{}, fmt.Errorf("unmarshal artifact metadata: %w", err)
	}
	art.Data = raw[4+metaLen:]
	return art, nil
}
