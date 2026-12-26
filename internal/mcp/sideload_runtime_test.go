package mcp

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/task"
)

type fakeSideloadModule struct {
	name     string
	startErr error
	events   *[]string
}

func (f *fakeSideloadModule) Name() string { return f.name }
func (f *fakeSideloadModule) Start(_ *sdkmcp.Server, _ *http.ServeMux) error {
	*f.events = append(*f.events, "start:"+f.name)
	return f.startErr
}
func (f *fakeSideloadModule) StopAccepting() { *f.events = append(*f.events, "stop:"+f.name) }
func (f *fakeSideloadModule) CancelActive()  { *f.events = append(*f.events, "cancel:"+f.name) }
func (f *fakeSideloadModule) Close(_ context.Context) error {
	*f.events = append(*f.events, "close:"+f.name)
	return nil
}

func TestStartSideloadModules_PartialFailureRollsBackLIFO(t *testing.T) {
	var events []string
	mods := []SideloadModule{
		&fakeSideloadModule{name: "alpha", events: &events},
		&fakeSideloadModule{name: "beta", events: &events},
		&fakeSideloadModule{name: "gamma", startErr: errors.New("boom"), events: &events},
	}
	_, err := startSideloadModules(nil, http.NewServeMux(), mods)
	if err == nil {
		t.Fatal("expected partial startup error")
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

func TestTaskVisibleToClientInfo_OwnerIsolation(t *testing.T) {
	authz := newTestAuthorizer(t, nil, nil)
	// Unrestricted context sees all tasks.
	priv := task.BGTaskInfo{Project: "github.com/a/b", OwnerClientID: "owner-a", SharedOutput: false}
	if !taskVisibleToClientInfo(context.Background(), authz, priv) {
		t.Fatal("expected unrestricted context to see private task")
	}
	// Shared output is visible across owners when project check passes.
	shared := task.BGTaskInfo{Project: "github.com/a/b", OwnerClientID: "owner-a", SharedOutput: true}
	if !taskVisibleToClientInfo(context.Background(), authz, shared) {
		t.Fatal("expected shared task to be visible")
	}
}
