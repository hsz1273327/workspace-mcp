package httpx

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"math"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

const compressedOverheadFloor = 64 * 1024

// readBoundedResponse reads and optionally decompresses body up to maxBytes.
// Exceeding maxBytes returns errcode.ResponseTooLarge instead of truncating.
func readBoundedResponse(body io.Reader, contentEncoding string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	switch enc {
	case "", "identity":
		return readUpTo(body, maxBytes, errcode.UpstreamUnreachable)
	case "gzip":
		wireCap := maxCompressedWireBytes(maxBytes)
		cb := &cappedReader{r: body, remaining: wireCap}
		gz, err := gzip.NewReader(cb)
		if err != nil {
			if cb.exceeded {
				return nil, errcode.Newf(errcode.ResponseTooLarge, "compressed upstream response exceeds limit")
			}
			return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "invalid gzip response stream", err)
		}
		defer func() { _ = gz.Close() }()
		return readDecompressedUpTo(gz, cb, maxBytes)
	case "deflate":
		return readDeflateBounded(body, maxBytes)
	default:
		return nil, errcode.Newf(errcode.UnsupportedContentEncoding, "unsupported Content-Encoding %q", contentEncoding)
	}
}

// readDeflateBounded handles RFC 9110 zlib-wrapped deflate (RFC 1950) and
// raw deflate (RFC 1951), including raw deflate streams whose first two bytes
// incidentally satisfy the RFC 1950 zlib header checksum.
func readDeflateBounded(body io.Reader, maxBytes int64) ([]byte, error) {
	wireCap := maxCompressedWireBytes(maxBytes)
	//Why: Buffering the bounded compressed wire payload lets us attempt full RFC 1950
	// zlib decoding (including Adler-32 verification) and cleanly retry raw RFC 1951
	// deflate from byte 0 if zlib fails—handling raw streams whose leading bytes
	// accidentally look like a valid zlib header without losing stream bytes.
	compressed, err := readUpTo(body, wireCap, errcode.UpstreamUnreachable)
	if err != nil {
		return nil, err
	}
	if zr, zerr := zlib.NewReader(bytes.NewReader(compressed)); zerr == nil {
		out, derr := readDecompressedUpTo(zr, nil, maxBytes)
		closeErr := zr.Close()
		if derr == nil && closeErr == nil {
			return out, nil
		}
		if code, ok := errcode.CodeOf(derr); ok && code == errcode.ResponseTooLarge {
			return nil, derr
		}
	}
	fl := flate.NewReader(bytes.NewReader(compressed))
	out, ferr := readDecompressedUpTo(fl, nil, maxBytes)
	closeErr := fl.Close()
	if ferr != nil {
		return nil, ferr
	}
	if closeErr != nil {
		return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "failed closing raw deflate stream", closeErr)
	}
	return out, nil
}

func maxCompressedWireBytes(maxBytes int64) int64 {
	//Why: Allow generous overhead above maxBytes so incompressible payloads near
	// maxBytes never fail due to compression framing, while still bounding malicious
	// zero-output header/comment floods.
	if maxBytes > (1<<62)-compressedOverheadFloor {
		return maxBytes
	}
	doubled := maxBytes * 2
	if doubled < maxBytes+compressedOverheadFloor {
		return maxBytes + compressedOverheadFloor
	}
	return doubled
}

type cappedReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 {
			c.exceeded = true
			return 0, io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	return n, err
}

func saturatingLimitPlusOne(maxBytes int64) int64 {
	//Why: Guard against int64 overflow when maxBytes == math.MaxInt64, which
	// would otherwise pass a negative limit to io.LimitReader and yield empty EOF.
	if maxBytes == math.MaxInt64 {
		return math.MaxInt64
	}
	return maxBytes + 1
}

func readDecompressedUpTo(r io.Reader, cb *cappedReader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, saturatingLimitPlusOne(maxBytes)))
	if err != nil {
		if cb != nil && cb.exceeded {
			return nil, errcode.Newf(errcode.ResponseTooLarge, "compressed upstream response exceeds limit")
		}
		return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "failed decompressing upstream response", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, errcode.Newf(errcode.ResponseTooLarge, "upstream response exceeds max_response_bytes limit of %d bytes", maxBytes)
	}
	return data, nil
}

func readUpTo(r io.Reader, maxBytes int64, readErrCode errcode.Code) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, saturatingLimitPlusOne(maxBytes)))
	if err != nil {
		return nil, errcode.Wrap(readErrCode, "failed reading upstream response body", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, errcode.Newf(errcode.ResponseTooLarge, "upstream response exceeds max_response_bytes limit of %d bytes", maxBytes)
	}
	return data, nil
}
