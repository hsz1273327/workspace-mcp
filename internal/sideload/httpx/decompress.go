package httpx

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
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
		return readGzipBounded(body, maxBytes)
	case "deflate":
		return readDeflateBounded(body, maxBytes)
	default:
		return nil, errcode.Newf(errcode.UnsupportedContentEncoding, "unsupported Content-Encoding %q", contentEncoding)
	}
}

// readGzipBounded buffers the bounded compressed wire payload before decoding
// gzip so transport failures remain upstream_unreachable instead of being
// misclassified as upstream_decompression_failed.
func readGzipBounded(body io.Reader, maxBytes int64) ([]byte, error) {
	wireCap := maxCompressedWireBytes(maxBytes)
	//Why: Separating bounded wire reads from gzip decoding ensures mid-stream
	// transport errors (connection reset, truncated HTTP stream) return
	// upstream_unreachable, while corrupt gzip framing or checksum mismatches
	// return upstream_decompression_failed.
	compressed, err := readUpTo(body, wireCap, errcode.UpstreamUnreachable)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "invalid gzip response stream", err)
	}
	out, derr := readDecompressedUpTo(gz, maxBytes)
	closeErr := gz.Close()
	if derr != nil {
		return nil, derr
	}
	if closeErr != nil {
		return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "failed closing gzip response stream", closeErr)
	}
	return out, nil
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
	zr, zerr := zlib.NewReader(bytes.NewReader(compressed))
	if zerr == nil {
		out, derr := readDecompressedUpTo(zr, maxBytes)
		closeErr := zr.Close()
		if derr == nil && closeErr == nil {
			return out, nil
		}
		if code, ok := errcode.CodeOf(derr); ok && code == errcode.ResponseTooLarge {
			return nil, derr
		}
		//Why: A zlib checksum or dictionary failure proves the stream carried a
		// zlib wrapper with corrupted payload/trailer; falling back to raw DEFLATE
		// could misparse corrupted bytes as a valid raw stream instead of failing closed.
		if errors.Is(derr, zlib.ErrChecksum) || errors.Is(derr, zlib.ErrDictionary) ||
			errors.Is(closeErr, zlib.ErrChecksum) || errors.Is(closeErr, zlib.ErrDictionary) {
			failErr := derr
			if failErr == nil {
				failErr = closeErr
			}
			return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "invalid zlib response stream", failErr)
		}
	}
	//Why: Raw RFC 1951 deflate streams can start with two bytes that satisfy
	// the RFC 1950 header checksum with FDICT set (producing zlib.ErrDictionary);
	// always try raw flate fallback before failing on header-stage zlib errors.
	fl := flate.NewReader(bytes.NewReader(compressed))
	out, ferr := readDecompressedUpTo(fl, maxBytes)
	closeErr := fl.Close()
	if ferr != nil {
		if code, ok := errcode.CodeOf(ferr); (!ok || code != errcode.ResponseTooLarge) && errors.Is(zerr, zlib.ErrDictionary) {
			return nil, errcode.Wrap(errcode.UpstreamDecompressionFailed, "unsupported preset zlib dictionary", zerr)
		}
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

func saturatingLimitPlusOne(maxBytes int64) int64 {
	//Why: Guard against int64 overflow when maxBytes == math.MaxInt64, which
	// would otherwise pass a negative limit to io.LimitReader and yield empty EOF.
	if maxBytes == math.MaxInt64 {
		return math.MaxInt64
	}
	return maxBytes + 1
}

func readDecompressedUpTo(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, saturatingLimitPlusOne(maxBytes)))
	if err != nil {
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
