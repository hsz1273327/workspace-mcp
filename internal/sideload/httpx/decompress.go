package httpx

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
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

// readDeflateBounded handles RFC 9110 zlib-wrapped deflate (RFC 1950) first and
// falls back to raw deflate (RFC 1951) for legacy servers.
func readDeflateBounded(body io.Reader, maxBytes int64) ([]byte, error) {
	wireCap := maxCompressedWireBytes(maxBytes)
	cb := &cappedReader{r: body, remaining: wireCap}
	//Why: Peeking 2 bytes lets us attempt RFC 1950 zlib first without consuming
	// the stream if a legacy server sent raw RFC 1951 deflate.
	hdr := make([]byte, 2)
	n, err := io.ReadFull(cb, hdr)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "failed reading deflate header", err)
	}
	prefix := hdr[:n]
	if zr, zerr := zlib.NewReader(io.MultiReader(bytes.NewReader(prefix), cb)); zerr == nil {
		defer func() { _ = zr.Close() }()
		return readDecompressedUpTo(zr, cb, maxBytes)
	}
	fl := flate.NewReader(io.MultiReader(bytes.NewReader(prefix), cb))
	defer func() { _ = fl.Close() }()
	return readDecompressedUpTo(fl, cb, maxBytes)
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

func readDecompressedUpTo(r io.Reader, cb *cappedReader, maxBytes int64) ([]byte, error) {
	data, err := readUpTo(r, maxBytes, errcode.UpstreamDecompressionFailed)
	if err != nil && cb != nil && cb.exceeded {
		return nil, errcode.Newf(errcode.ResponseTooLarge, "compressed upstream response exceeds limit")
	}
	return data, err
}

func readUpTo(r io.Reader, maxBytes int64, readErrCode errcode.Code) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, errcode.Wrap(readErrCode, "failed reading upstream response body", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, errcode.Newf(errcode.ResponseTooLarge, "upstream response exceeds limit of %d bytes", maxBytes)
	}
	return data, nil
}
