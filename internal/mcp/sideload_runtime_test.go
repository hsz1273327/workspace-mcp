package mcp

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

type fakeSideloadModule struct {
	name       string
	startErr   error
	closeErr   error
	closeDelay time.Duration
	events     *[]string
}

func (f *fakeSideloadModule) Name() string { return f.name }
func (f *fakeSideloadModule) Start(_ *sdkmcp.Server, _ *http.ServeMux) error {
	*f.events = append(*f.events, "start:"+f.name)
	return f.startErr
}
func (f *fakeSideloadModule) StopAccepting() { *f.events = append(*f.events, "stop:"+f.name) }
func (f *fakeSideloadModule) CancelActive()  { *f.events = append(*f.events, "cancel:"+f.name) }
func (f *fakeSideloadModule) Close(_ context.Context) error {
	if f.closeDelay > 0 {
		time.Sleep(f.closeDelay)
	}
	*f.events = append(*f.events, "close:"+f.name)
	return f.closeErr
}

func TestStartSideloadModules_PartialFailureRollsBackLIFOAndJoinsErrors(t *testing.T) {
	var events []string
	closeBoom := errors.New("close boom")
	mods := []SideloadModule{
		&fakeSideloadModule{name: "alpha", closeErr: closeBoom, events: &events},
		&fakeSideloadModule{name: "beta", events: &events},
		&fakeSideloadModule{name: "gamma", startErr: errors.New("start boom"), events: &events},
	}
	_, err := startSideloadModules(nil, http.NewServeMux(), mods)
	if err == nil {
		t.Fatal("expected partial startup error")
	}
	if !errors.Is(err, closeBoom) {
		t.Fatalf("expected rollback close error to be joined into startup error, got %v", err)
	}
	want := []string{
		"start:alpha", "start:beta", "start:gamma",
		"stop:beta", "cancel:beta", "close:beta",
		"stop:alpha", "cancel:alpha", "close:alpha",
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("unexpected lifecycle order:\ngot:  %v\nwant: %v", events, want)
	}
}

func TestServerRuntime_ConcurrentCloseSharesResult(t *testing.T) {
	var events []string
	wantErr := errors.New("teardown failed")
	rt := newServerRuntime(http.NewServeMux(), nil, []SideloadModule{
		&fakeSideloadModule{name: "alpha", closeDelay: 25 * time.Millisecond, closeErr: wantErr, events: &events},
	})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = rt.Close(context.Background())
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if !errors.Is(err, wantErr) {
			t.Fatalf("caller %d expected shared close error %v, got %v", i, wantErr, err)
		}
	}
}

func TestNewHTTPHandler_RejectsSideloadModules(t *testing.T) {
	var events []string
	_, err := NewHTTPHandler(Dependencies{
		SideloadModules: []SideloadModule{&fakeSideloadModule{name: "alpha", events: &events}},
	})
	if err == nil {
		t.Fatal("expected NewHTTPHandler to reject non-empty SideloadModules")
	}
}

func TestTaskVisibleToClientInfo_MultiClientOwnerIsolation(t *testing.T) {
	// Multi-client with unrestricted allowed_projects must still isolate private tasks.
	authz := newTestAuthorizer(t, nil, map[string]testClientPolicy{
		"alice": {AllowedTools: []string{"bg_task"}},
		"bob":   {AllowedTools: []string{"bg_task"}},
		"restricted": {
			AllowedTools:    []string{"bg_task"},
			AllowedProjects: []string{"github.com/a/b"},
		},
	})
	priv := task.BGTaskInfo{Project: "github.com/a/b", OwnerClientID: "alice", SharedOutput: false}
	aliceCtx := security.WithOAuthClientID(context.Background(), "alice")
	bobCtx := security.WithOAuthClientID(context.Background(), "bob")
	restrictedCtx := security.WithOAuthClientID(context.Background(), "restricted")

	if !taskVisibleToClientInfo(aliceCtx, authz, priv) {
		t.Fatal("expected owner alice to see her private task")
	}
	if taskVisibleToClientInfo(bobCtx, authz, priv) {
		t.Fatal("expected bob to be denied alice's private task even when allowed_projects is unrestricted")
	}
	if taskVisibleToClientInfo(context.Background(), authz, priv) {
		t.Fatal("expected anonymous context in TrustMultiClient to be denied private task")
	}

	// Restricted client can still see its own empty-project task (e.g. shared-outbox sideload job).
	ownEmptyProj := task.BGTaskInfo{Project: "", OwnerClientID: "restricted", SharedOutput: false}
	if !taskVisibleToClientInfo(restrictedCtx, authz, ownEmptyProj) {
		t.Fatal("expected restricted client to see its own empty-project task")
	}
	otherEmptyProj := task.BGTaskInfo{Project: "", OwnerClientID: "alice", SharedOutput: true}
	if taskVisibleToClientInfo(restrictedCtx, authz, otherEmptyProj) {
		t.Fatal("expected restricted client to be denied another client's empty-project task")
	}
}

func TestServerRuntime_ConcurrentCloseFollowerHonorsOwnDeadline(t *testing.T) {
	var events []string
	blockCh := make(chan struct{})
	mod := &blockingCloseModule{name: "slow", blockCh: blockCh, events: &events}
	rt := newServerRuntime(http.NewServeMux(), nil, []SideloadModule{mod})

	leaderDone := make(chan error, 1)
	go func() {
		leaderDone <- rt.Close(context.Background())
	}()
	time.Sleep(15 * time.Millisecond)

	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := rt.Close(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected follower Close to return DeadlineExceeded, got %v", err)
	}

	close(blockCh)
	if err := <-leaderDone; err != nil {
		t.Fatalf("expected leader Close to succeed, got %v", err)
	}
}

type blockingCloseModule struct {
	name    string
	blockCh chan struct{}
	events  *[]string
}

func (b *blockingCloseModule) Name() string                                   { return b.name }
func (b *blockingCloseModule) Start(_ *sdkmcp.Server, _ *http.ServeMux) error { return nil }
func (b *blockingCloseModule) StopAccepting()                                 {}
func (b *blockingCloseModule) CancelActive()                                  {}
func (b *blockingCloseModule) Close(_ context.Context) error {
	<-b.blockCh
	return nil
}
