package preview

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultKeyPrefix   = "workspace-mcp:preview:"
	defaultDialTimeout = 5 * time.Second
	defaultIOTimeout   = 30 * time.Second
	maxMetaHeaderBytes = 64 * 1024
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

// RedisOptions configures a go-redis/v9 backed Redis/Valkey preview store.
type RedisOptions struct {
	URL               string
	Password          string
	KeyPrefix         string
	DialTimeout       time.Duration
	IOTimeout         time.Duration
	MaxBulkReplyBytes int64
}

// RedisStore implements Store using github.com/redis/go-redis/v9 (RESP2 mode)
// for compatibility with Redis, Valkey, Dragonfly, and KeyDB.
type RedisStore struct {
	client       *redis.Client
	keyPrefix    string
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

	//Why: Build redis.Options explicitly instead of calling redis.ParseURL so
	// unix:// schemes and arbitrary query parameters (e.g. skip_verify=true)
	// remain rejected fail-closed. Protocol 2 and DisableIdentity preserve
	// compatibility with RESP2-only Valkey/Dragonfly/KeyDB servers and proxies.
	rdbOpts := &redis.Options{
		Addr:                  net.JoinHostPort(host, port),
		Username:              username,
		Password:              password,
		DB:                    db,
		Protocol:              2,
		DisableIdentity:       true,
		DialTimeout:           dialTimeout,
		ReadTimeout:           ioTimeout,
		WriteTimeout:          ioTimeout,
		ContextTimeoutEnabled: true,
		MaxRetries:            -1,
	}
	if useTLS {
		rdbOpts.TLSConfig = &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}
	}

	return &RedisStore{
		client:       redis.NewClient(rdbOpts),
		keyPrefix:    prefix,
		maxBulkBytes: maxBulk,
	}, nil
}

// Close releases underlying pooled Redis connections.
func (s *RedisStore) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}

// runWithContextCancel returns ctx.Err() immediately when ctx is canceled
// without a deadline, because go-redis/v9 ContextTimeoutEnabled only sets
// socket deadlines from ctx.Deadline() rather than monitoring ctx.Done().
func runWithContextCancel[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	if ctx.Done() == nil {
		return fn()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return fn()
	}
	type result struct {
		val T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := fn()
		ch <- result{val: v, err: err}
	}()
	select {
	case r := <-ch:
		return r.val, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// Ping verifies connectivity and authentication against the configured Redis/Valkey server.
func (s *RedisStore) Ping(ctx context.Context) error {
	val, err := runWithContextCancel(ctx, func() (string, error) {
		return s.client.Ping(ctx).Result()
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("redis PING failed: %w", ctxErr)
		}
		return fmt.Errorf("redis PING failed: %w", err)
	}
	if !strings.EqualFold(val, "PONG") {
		return fmt.Errorf("unexpected redis PING reply %q", val)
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
	payload := make([]byte, len(header)+len(art.Data))
	copy(payload, header)
	copy(payload[len(header):], art.Data)

	_, err = runWithContextCancel(ctx, func() (struct{}, error) {
		return struct{}{}, s.client.Set(ctx, s.keyPrefix+art.ID, payload, time.Duration(ttlSec)*time.Second).Err()
	})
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

	raw, err := runWithContextCancel(ctx, func() ([]byte, error) {
		return s.client.Get(ctx, s.keyPrefix+id).Bytes()
	})
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return Artifact{}, false, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Artifact{}, false, fmt.Errorf("redis GET failed: %w", ctxErr)
		}
		return Artifact{}, false, fmt.Errorf("redis GET failed: %w", err)
	}
	//Why: Enforce MaxBulkReplyBytes on retrieved payloads before decoding; relying
	// on go-redis/v9 avoids maintaining a custom RESP2 parser in exchange for checking
	// the safety cap on the returned slice.
	if int64(len(raw)) > s.maxBulkBytes {
		return Artifact{}, false, fmt.Errorf("redis GET reply length %d exceeds safety cap %d", len(raw), s.maxBulkBytes)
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

	_, err := runWithContextCancel(ctx, func() (struct{}, error) {
		return struct{}{}, s.client.Del(ctx, s.keyPrefix+id).Err()
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("redis DEL failed: %w", ctxErr)
		}
		return fmt.Errorf("redis DEL failed: %w", err)
	}
	return nil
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
