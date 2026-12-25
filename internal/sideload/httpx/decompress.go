package httpx

import (
	"compress/flate"
	"compress/gzip"
	"io"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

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
		//Why: Bound compressed stream reads as well to prevent decompression bombs.
		limitedRaw := io.LimitReader(body, maxBytes+1)
		gz, err := gzip.NewReader(limitedRaw)
		if err != nil {
			return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "invalid gzip response stream", err)
		}
		defer func() { _ = gz.Close() }()
		return readUpTo(gz, maxBytes, errcode.UpstreamDecompressionFailed)
	case "deflate":
		limitedRaw := io.LimitReader(body, maxBytes+1)
		fl := flate.NewReader(limitedRaw)
		defer func() { _ = fl.Close() }()
		return readUpTo(fl, maxBytes, errcode.UpstreamDecompressionFailed)
	default:
		return nil, errcode.Newf(errcode.UnsupportedContentEncoding, "unsupported Content-Encoding %q", contentEncoding)
	}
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
