package httpx

import (
	"context"
	"sync/atomic"
)

// CancelSource identifies why a merged request context was cancelled.
type CancelSource int32

const (
	CancelNone CancelSource = iota
	CancelClient
	CancelShutdown
)

// MergeCancelContext derives a context cancelled when either reqCtx (client)
// or moduleCtx (server shutdown) is cancelled, while preserving exact
// cancellation attribution.
// Why: Distinguishing moduleCtx shutdown from reqCtx client cancellation lets
// callers map shutdowns to errcode.ServerShuttingDown without misclassifying
// normal client disconnects.
func MergeCancelContext(reqCtx, moduleCtx context.Context) (context.Context, context.CancelFunc, func() CancelSource) {
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	var src atomic.Int32
	if moduleCtx != nil && moduleCtx.Err() != nil {
		ctx, cancel := context.WithCancel(reqCtx)
		src.Store(int32(CancelShutdown))
		cancel()
		return ctx, cancel, func() CancelSource { return CancelSource(src.Load()) }
	}
	ctx, cancel := context.WithCancel(reqCtx)
	var stopModule func() bool
	if moduleCtx != nil {
		stopModule = context.AfterFunc(moduleCtx, func() {
			//Why: Shutdown takes precedence over client cancellation if both race.
			src.Store(int32(CancelShutdown))
			cancel()
		})
	}
	stopReq := context.AfterFunc(reqCtx, func() {
		src.CompareAndSwap(int32(CancelNone), int32(CancelClient))
		cancel()
	})
	cleanup := func() {
		if stopModule != nil {
			stopModule()
		}
		stopReq()
		cancel()
	}
	sourceFn := func() CancelSource {
		//Why: Always check moduleCtx shutdown before returning CancelClient so a
		// concurrent reqCtx cancellation can never mask a server shutdown.
		if moduleCtx != nil && moduleCtx.Err() != nil {
			return CancelShutdown
		}
		if cur := CancelSource(src.Load()); cur != CancelNone {
			return cur
		}
		if reqCtx.Err() != nil {
			return CancelClient
		}
		return CancelNone
	}
	return ctx, cleanup, sourceFn
}
