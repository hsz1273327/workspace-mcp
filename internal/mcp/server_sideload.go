package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const sideloadRollbackTimeout = 10 * time.Second

// SideloadModule defines lifecycle hooks for an optional sideloaded capability
// (e.g. custom_api_tools, comfyui, blender) registered inside ServerRuntime.
type SideloadModule interface {
	Name() string
	Start(srv *sdkmcp.Server, mux *http.ServeMux) error
	StopAccepting()
	CancelActive()
	Close(ctx context.Context) error
}

// ServerRuntime owns the HTTP handler, the authoritative protected route set derived
// directly from registered mux routes, and the lifecycle of registered sideload modules.
type ServerRuntime struct {
	Handler         http.Handler
	InternalHandler http.Handler
	ProtectedRoutes []string

	mu        sync.Mutex
	modules   []SideloadModule
	closing   bool
	closeDone chan struct{}
	closeErr  error
}

func newServerRuntime(handler http.Handler, protectedRoutes []string, modules []SideloadModule) *ServerRuntime {
	return &ServerRuntime{
		Handler:         handler,
		ProtectedRoutes: append([]string(nil), protectedRoutes...),
		modules:         append([]SideloadModule(nil), modules...),
		closeDone:       make(chan struct{}),
	}
}

// startSideloadModules initializes modules in registration order and rolls back any
// already-started modules in strict reverse (LIFO) order if a later module fails.
func startSideloadModules(srv *sdkmcp.Server, mux *http.ServeMux, modules []SideloadModule) ([]SideloadModule, error) {
	started := make([]SideloadModule, 0, len(modules))
	for _, mod := range modules {
		if mod == nil {
			continue
		}
		if err := mod.Start(srv, mux); err != nil {
			//Why: Roll back already-started sideload modules in LIFO order with a bounded
			// context and join rollback errors so startup failures neither hang nor hide leaks.
			rollbackErr := rollbackSideloadModules(started)
			return nil, errors.Join(fmt.Errorf("start sideload module %q: %w", mod.Name(), err), rollbackErr)
		}
		started = append(started, mod)
	}
	return started, nil
}

func rollbackSideloadModules(started []SideloadModule) error {
	if len(started) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), sideloadRollbackTimeout)
	defer cancel()
	var errs []error
	for i := len(started) - 1; i >= 0; i-- {
		m := started[i]
		m.StopAccepting()
		m.CancelActive()
		if err := m.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("rollback close sideload module %q: %w", m.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// StopAccepting seals all registered sideload modules against new requests (Phase 1).
func (rt *ServerRuntime) StopAccepting() {
	if rt == nil {
		return
	}
	rt.mu.Lock()
	if rt.closing {
		rt.mu.Unlock()
		return
	}
	mods := append([]SideloadModule(nil), rt.modules...)
	rt.mu.Unlock()
	for _, m := range mods {
		m.StopAccepting()
	}
}

// CancelActive cancels in-flight work across all registered sideload modules (Phase 2).
func (rt *ServerRuntime) CancelActive() {
	if rt == nil {
		return
	}
	rt.mu.Lock()
	if rt.closing {
		rt.mu.Unlock()
		return
	}
	mods := append([]SideloadModule(nil), rt.modules...)
	rt.mu.Unlock()
	for _, m := range mods {
		m.CancelActive()
	}
}

// Close tears down all registered sideload modules in reverse (LIFO) order (Phase 4).
// The first caller leads teardown; concurrent callers wait on closeDone bounded by their
// own ctx deadline and observe the shared teardown result if teardown completes first.
func (rt *ServerRuntime) Close(ctx context.Context) error {
	if rt == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	//Why: Use a mutex-guarded leader election instead of sync.Once.Do so concurrent
	// callers can honor their own ctx deadlines on closeDone instead of blocking
	// uncancellably inside sync.Once.Do while the leader tears down.
	rt.mu.Lock()
	isLeader := !rt.closing
	var mods []SideloadModule
	if isLeader {
		rt.closing = true
		mods = append([]SideloadModule(nil), rt.modules...)
	}
	closeDone := rt.closeDone
	rt.mu.Unlock()

	if isLeader {
		var errs []error
		for i := len(mods) - 1; i >= 0; i-- {
			if err := mods[i].Close(ctx); err != nil {
				errs = append(errs, fmt.Errorf("close sideload module %q: %w", mods[i].Name(), err))
			}
		}
		rt.closeErr = errors.Join(errs...)
		close(closeDone)
		return rt.closeErr
	}

	//Why: Prefer an already-completed closeDone before checking ctx.Done() so a
	// completed teardown result is never masked by an expired follower context.
	select {
	case <-closeDone:
		return rt.closeErr
	default:
	}
	select {
	case <-closeDone:
		return rt.closeErr
	case <-ctx.Done():
		select {
		case <-closeDone:
			return rt.closeErr
		default:
			return ctx.Err()
		}
	}
}
