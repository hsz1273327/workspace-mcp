package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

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
	ProtectedRoutes []string

	mu      sync.Mutex
	modules []SideloadModule
	closed  bool
}

func newServerRuntime(handler http.Handler, protectedRoutes []string, modules []SideloadModule) *ServerRuntime {
	return &ServerRuntime{
		Handler:         handler,
		ProtectedRoutes: append([]string(nil), protectedRoutes...),
		modules:         append([]SideloadModule(nil), modules...),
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
			//Why: Roll back already-started sideload modules in LIFO order so partial startup
			// failures never leak goroutines, sockets, or background sidecar workers.
			rollbackSideloadModules(started)
			return nil, fmt.Errorf("start sideload module %q: %w", mod.Name(), err)
		}
		started = append(started, mod)
	}
	return started, nil
}

func rollbackSideloadModules(started []SideloadModule) {
	for i := len(started) - 1; i >= 0; i-- {
		m := started[i]
		m.StopAccepting()
		m.CancelActive()
		_ = m.Close(context.Background())
	}
}

// StopAccepting seals all registered sideload modules against new requests (Phase 1).
func (rt *ServerRuntime) StopAccepting() {
	if rt == nil {
		return
	}
	rt.mu.Lock()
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
	mods := append([]SideloadModule(nil), rt.modules...)
	rt.mu.Unlock()
	for _, m := range mods {
		m.CancelActive()
	}
}

// Close tears down all registered sideload modules in reverse (LIFO) order (Phase 4).
func (rt *ServerRuntime) Close(ctx context.Context) error {
	if rt == nil {
		return nil
	}
	rt.mu.Lock()
	if rt.closed {
		rt.mu.Unlock()
		return nil
	}
	rt.closed = true
	mods := append([]SideloadModule(nil), rt.modules...)
	rt.mu.Unlock()

	var errs []error
	for i := len(mods) - 1; i >= 0; i-- {
		if err := mods[i].Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("close sideload module %q: %w", mods[i].Name(), err))
		}
	}
	return errors.Join(errs...)
}
