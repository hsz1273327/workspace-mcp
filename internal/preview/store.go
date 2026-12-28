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
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultKeyPrefix   = "workspace-mcp:preview:"
	defaultDialTimeout = 5 * time.Second
	defaultIOTimeout   = 30 * time.Second
	defaultMaxConns    = 16
	maxMetaHeaderBytes = 64 * 1024
	maxBulkReplyBytes  = 256 * 1024 * 1024
	maxRESPLineBytes   = 64 * 1024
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

// redisSlot pairs a single-connection go-redis/v9 client with a pointer to its
// active boundedRedisConn so context cancellation can immediately deadline the
// exact in-flight socket without affecting other concurrent requests.
type redisSlot struct {
	client *redis.Client
	conn   atomic.Pointer[boundedRedisConn]
}

func (rs *redisSlot) abortActiveConn() {
	if c := rs.conn.Load(); c != nil {
		//Why: Close (rather than only SetDeadline) so both the in-flight syscall
		// unblocks immediately and go-redis discards the potentially desynchronized
		// socket instead of returning it to the pool.
		_ = c.Close()
	}
}

// RedisStore implements Store using github.com/redis/go-redis/v9 (RESP2 mode)
// for compatibility with Redis, Valkey, Dragonfly, and KeyDB.
type RedisStore struct {
	baseOpts     redis.Options
	useTLS       bool
	serverName   string
	keyPrefix    string
	maxBulkBytes int64

	slotSem   chan struct{}
	poolMu    sync.Mutex
	idleSlots []*redisSlot
	allSlots  []*redisSlot
	closed    bool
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
	baseOpts := redis.Options{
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
		PoolSize:              1,
		MaxRetries:            -1,
	}

	return &RedisStore{
		baseOpts:     baseOpts,
		useTLS:       useTLS,
		serverName:   host,
		keyPrefix:    prefix,
		maxBulkBytes: maxBulk,
		slotSem:      make(chan struct{}, defaultMaxConns),
	}, nil
}

// Close releases all pooled Redis connections.
func (s *RedisStore) Close() error {
	if s == nil {
		return nil
	}
	s.poolMu.Lock()
	if s.closed {
		s.poolMu.Unlock()
		return nil
	}
	s.closed = true
	slots := append([]*redisSlot(nil), s.allSlots...)
	s.idleSlots = nil
	s.allSlots = nil
	s.poolMu.Unlock()

	var firstErr error
	for _, slot := range slots {
		slot.abortActiveConn()
		if err := slot.client.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *RedisStore) newSlot() *redisSlot {
	slot := &redisSlot{}
	opts := s.baseOpts
	dialer := &net.Dialer{Timeout: opts.DialTimeout}
	//Why: Wrap each dialed net.Conn in boundedRedisConn so oversized RESP bulk
	// length headers are rejected before go-redis allocates, and slot.conn allows
	// context.AfterFunc to abort this exact socket immediately on ctx.Done().
	opts.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var rawConn net.Conn
		var err error
		if s.useTLS {
			tlsDialer := &tls.Dialer{
				NetDialer: dialer,
				Config: &tls.Config{
					ServerName: s.serverName,
					MinVersion: tls.VersionTLS12,
				},
			}
			rawConn, err = tlsDialer.DialContext(ctx, network, addr)
		} else {
			rawConn, err = dialer.DialContext(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		bc := newBoundedRedisConn(rawConn, s.maxBulkBytes, func(closed *boundedRedisConn) {
			slot.conn.CompareAndSwap(closed, nil)
		})
		slot.conn.Store(bc)
		if err := ctx.Err(); err != nil {
			_ = bc.Close()
			return nil, err
		}
		return bc, nil
	}
	slot.client = redis.NewClient(&opts)
	return slot
}

func (s *RedisStore) acquireSlot(ctx context.Context) (*redisSlot, error) {
	select {
	case s.slotSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	s.poolMu.Lock()
	if s.closed {
		s.poolMu.Unlock()
		<-s.slotSem
		return nil, errors.New("redis store is closed")
	}
	if n := len(s.idleSlots); n > 0 {
		slot := s.idleSlots[n-1]
		s.idleSlots = s.idleSlots[:n-1]
		s.poolMu.Unlock()
		return slot, nil
	}
	slot := s.newSlot()
	s.allSlots = append(s.allSlots, slot)
	s.poolMu.Unlock()
	return slot, nil
}

func (s *RedisStore) releaseSlot(slot *redisSlot) {
	s.poolMu.Lock()
	closed := s.closed
	if !closed {
		s.idleSlots = append(s.idleSlots, slot)
	}
	s.poolMu.Unlock()
	<-s.slotSem
	if closed {
		_ = slot.client.Close()
	}
}

// withSlot executes fn synchronously against a dedicated pooled go-redis/v9 slot
// while wiring context.AfterFunc to deadline the active socket immediately when
// ctx.Done() fires (for both deadline and cancel-only contexts) without spawning
// per-call goroutines.
func (s *RedisStore) withSlot(ctx context.Context, fn func(*redis.Client) error) error {
	slot, err := s.acquireSlot(ctx)
	if err != nil {
		return err
	}
	defer s.releaseSlot(slot)

	stopCancel := context.AfterFunc(ctx, func() {
		slot.abortActiveConn()
	})
	defer stopCancel()

	return fn(slot.client)
}

// Ping verifies connectivity and authentication against the configured Redis/Valkey server.
func (s *RedisStore) Ping(ctx context.Context) error {
	var val string
	err := s.withSlot(ctx, func(client *redis.Client) error {
		var pingErr error
		val, pingErr = client.Ping(ctx).Result()
		return pingErr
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

	key := s.keyPrefix + art.ID
	err = s.withSlot(ctx, func(client *redis.Client) error {
		if len(art.Data) == 0 {
			return client.Set(ctx, key, header, time.Duration(ttlSec)*time.Second).Err()
		}
		//Why: Write header and raw bytes atomically via MULTI/EXEC (SET + APPEND) so
		// large preview payloads (up to 256 MiB) are not duplicated into a second
		// contiguous buffer in Go heap while preserving the single-key binary format.
		pipe := client.TxPipeline()
		pipe.Do(ctx, "SET", key, header, "EX", ttlSec)
		pipe.Do(ctx, "APPEND", key, art.Data)
		_, execErr := pipe.Exec(ctx)
		return execErr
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

	var raw []byte
	err := s.withSlot(ctx, func(client *redis.Client) error {
		var getErr error
		raw, getErr = client.Get(ctx, s.keyPrefix+id).Bytes()
		return getErr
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

	err := s.withSlot(ctx, func(client *redis.Client) error {
		return client.Del(ctx, s.keyPrefix+id).Err()
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("redis DEL failed: %w", ctxErr)
		}
		return fmt.Errorf("redis DEL failed: %w", err)
	}
	return nil
}

// boundedRedisConn wraps a net.Conn to enforce MaxBulkReplyBytes and header-line
// bounds on incoming RESP2 replies BEFORE go-redis allocates the bulk buffer.
type boundedRedisConn struct {
	net.Conn
	maxBulkBytes int64
	onClose      func(*boundedRedisConn)
	closeOnce    sync.Once

	mu           sync.Mutex
	readBytes    int64
	atReplyStart bool
	headerBuf    []byte
}

func newBoundedRedisConn(conn net.Conn, maxBulk int64, onClose func(*boundedRedisConn)) *boundedRedisConn {
	return &boundedRedisConn{
		Conn:         conn,
		maxBulkBytes: maxBulk,
		onClose:      onClose,
		atReplyStart: true,
	}
}

func (c *boundedRedisConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose(c)
		}
	})
	return err
}

func (c *boundedRedisConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.readBytes = 0
	c.atReplyStart = true
	c.headerBuf = c.headerBuf[:0]
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *boundedRedisConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if capErr := c.observeReplyBytes(p[:n]); capErr != nil {
			_ = c.Close()
			return 0, capErr
		}
	}
	return n, err
}

func (c *boundedRedisConn) observeReplyBytes(chunk []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.readBytes += int64(len(chunk))
	if c.readBytes > c.maxBulkBytes+128 {
		return fmt.Errorf("RESP reply length exceeds safety cap %d", c.maxBulkBytes)
	}
	if !c.atReplyStart {
		return nil
	}

	// Inspect the leading RESP header line up to \r\n so an oversized bulk length
	// declaration (e.g. $999999999999\r\n) fails closed before go-redis allocates.
	for _, b := range chunk {
		c.headerBuf = append(c.headerBuf, b)
		if len(c.headerBuf) > maxRESPLineBytes {
			return fmt.Errorf("RESP header line exceeds safety cap of %d bytes", maxRESPLineBytes)
		}
		if b == '\n' {
			c.atReplyStart = false
			if len(c.headerBuf) >= 3 && c.headerBuf[0] == '$' && c.headerBuf[len(c.headerBuf)-2] == '\r' {
				lenStr := string(c.headerBuf[1 : len(c.headerBuf)-2])
				declared, convErr := strconv.ParseInt(lenStr, 10, 64)
				if convErr != nil {
					return fmt.Errorf("invalid RESP bulk length %q: %w", lenStr, convErr)
				}
				if declared > c.maxBulkBytes {
					return fmt.Errorf("RESP bulk reply length %d exceeds safety cap %d", declared, c.maxBulkBytes)
				}
			}
			break
		}
		// Guard against an attacker streaming endless digits after '$' without \n.
		if c.headerBuf[0] == '$' && len(c.headerBuf) > 24 {
			return fmt.Errorf("RESP bulk length header exceeds safety cap %d", c.maxBulkBytes)
		}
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
