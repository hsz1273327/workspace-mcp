package preview

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
)

const (
	maxRESPLineBytes  = 64 * 1024
	maxRESPArrayElems = 1024
	maxRESPArrayDepth = 8
)

type respReadState uint8

const (
	respStateHeader respReadState = iota
	respStateBulkBody
)

// boundedRedisConn wraps a net.Conn to incrementally frame and validate every
// incoming RESP2 reply (bulk lengths, array counts, depth, and header lines)
// BEFORE go-redis allocates reply buffers.
type boundedRedisConn struct {
	net.Conn
	maxBulkBytes int64
	onClose      func(*boundedRedisConn)
	closeOnce    sync.Once

	mu            sync.Mutex
	state         respReadState
	headerBuf     []byte
	bulkRemaining int64
	arrayStack    []int64
	replyBytes    int64
}

func newBoundedRedisConn(conn net.Conn, maxBulk int64, onClose func(*boundedRedisConn)) *boundedRedisConn {
	return &boundedRedisConn{
		Conn:         conn,
		maxBulkBytes: maxBulk,
		onClose:      onClose,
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

	maxTopLevelBytes := c.maxBulkBytes + maxRESPLineBytes + 128
	for i := 0; i < len(chunk); {
		if c.state == respStateBulkBody {
			take := int64(len(chunk) - i)
			if take > c.bulkRemaining {
				take = c.bulkRemaining
			}
			c.replyBytes += take
			if c.replyBytes > maxTopLevelBytes {
				return fmt.Errorf("RESP reply length exceeds safety cap %d", c.maxBulkBytes)
			}
			c.bulkRemaining -= take
			i += int(take)
			if c.bulkRemaining == 0 {
				c.state = respStateHeader
				c.finishElement()
			}
			continue
		}

		b := chunk[i]
		i++
		c.replyBytes++
		if c.replyBytes > maxTopLevelBytes {
			return fmt.Errorf("RESP reply length exceeds safety cap %d", c.maxBulkBytes)
		}
		c.headerBuf = append(c.headerBuf, b)
		if len(c.headerBuf) > maxRESPLineBytes {
			return fmt.Errorf("RESP header line exceeds safety cap of %d bytes", maxRESPLineBytes)
		}
		if (c.headerBuf[0] == '$' || c.headerBuf[0] == '*' || c.headerBuf[0] == ':') && len(c.headerBuf) > 24 {
			return fmt.Errorf("RESP header line exceeds safety cap %d", c.maxBulkBytes)
		}
		if b != '\n' {
			continue
		}
		if len(c.headerBuf) < 3 || c.headerBuf[len(c.headerBuf)-2] != '\r' {
			return errors.New("malformed RESP header line")
		}
		prefix := c.headerBuf[0]
		payload := string(c.headerBuf[1 : len(c.headerBuf)-2])
		c.headerBuf = c.headerBuf[:0]
		switch prefix {
		case '+', '-', ':':
			c.finishElement()
		case '$':
			declared, convErr := strconv.ParseInt(payload, 10, 64)
			if convErr != nil || declared < -1 {
				return fmt.Errorf("invalid RESP bulk length %q", payload)
			}
			if declared > c.maxBulkBytes {
				return fmt.Errorf("RESP bulk reply length %d exceeds safety cap %d", declared, c.maxBulkBytes)
			}
			if declared == -1 {
				c.finishElement()
			} else {
				if declared+2 > maxTopLevelBytes-c.replyBytes {
					return fmt.Errorf("RESP cumulative reply length exceeds safety cap %d", c.maxBulkBytes)
				}
				c.bulkRemaining = declared + 2
				c.state = respStateBulkBody
			}
		case '*':
			count, convErr := strconv.ParseInt(payload, 10, 64)
			if convErr != nil || count < -1 {
				return fmt.Errorf("invalid RESP array count %q", payload)
			}
			if count > maxRESPArrayElems {
				return fmt.Errorf("RESP array count %d exceeds safety cap %d", count, maxRESPArrayElems)
			}
			if count <= 0 {
				c.finishElement()
			} else {
				if len(c.arrayStack) >= maxRESPArrayDepth {
					return fmt.Errorf("RESP array nesting depth exceeds safety cap %d", maxRESPArrayDepth)
				}
				c.arrayStack = append(c.arrayStack, count)
			}
		default:
			return fmt.Errorf("unsupported RESP2 reply prefix %q", prefix)
		}
	}
	return nil
}

func (c *boundedRedisConn) finishElement() {
	for len(c.arrayStack) > 0 {
		top := len(c.arrayStack) - 1
		c.arrayStack[top]--
		if c.arrayStack[top] > 0 {
			return
		}
		c.arrayStack = c.arrayStack[:top]
	}
	c.replyBytes = 0
}
