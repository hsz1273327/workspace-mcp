package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

// Dependencies bundles all services required to wire the MCP HTTP server.
type Dependencies struct {
	Version   string
	Config    *config.Config
	Auth      security.HTTPMiddleware
	Workspace *workspace.Service
	Tasks     *task.Manager
}

// ListWorkspacesInput is the input schema for list_workspaces.
type ListWorkspacesInput struct{}

// CloneRepoInput is the input schema for clone_repo.
type CloneRepoInput struct {
	URL        string `json:"url" jsonschema:"Remote Git repository URL (https://, http://, ssh://, or user@host:owner/repo.git)"`
	Branch     string `json:"branch,omitempty" jsonschema:"Optional branch or tag to check out"`
	Depth      int    `json:"depth,omitempty" jsonschema:"Optional shallow clone depth (positive integer)"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds"`
}

// DevContainerControlInput is the input schema for devcontainer_control.
type DevContainerControlInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional canonical project ID (<host>/<owner>/<repo>); auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Repository directory relative to workspace root (<host>/<owner>/<repo>/...)"`
	Action     string `json:"action" jsonschema:"Lifecycle action to perform: status, rebuild, or stop"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional timeout in seconds for rebuild or stop"`
}

// ReadFileInput is the input schema for read_file.
type ReadFileInput struct {
	Path      string `json:"path" jsonschema:"Path relative to workspace root under <host>/<owner>/<repo>/... (e.g. github.com/org/repo/README.md)"`
	StartLine int    `json:"start_line,omitempty" jsonschema:"1-based starting line number (default 1)"`
	MaxLines  int    `json:"max_lines,omitempty" jsonschema:"Maximum number of lines to read (default 200, max 1000)"`
}

// SearchCodeInput is the input schema for search_code.
type SearchCodeInput struct {
	Dir        string `json:"dir" jsonschema:"Directory path relative to workspace root under <host>/<owner>/<repo> (e.g. github.com/org/repo)"`
	Pattern    string `json:"pattern" jsonschema:"Regular expression pattern to match"`
	MaxResults int    `json:"max_results,omitempty" jsonschema:"Maximum matches to return (default 50, max 200)"`
}

// GitStatusInput is the input schema for git_status.
type GitStatusInput struct {
	Dir string `json:"dir" jsonschema:"Git repository directory relative to workspace root (<host>/<owner>/<repo>)"`
}

// RunCommandInput is the input schema for run_bash and run_python.
type RunCommandInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional canonical project ID (<host>/<owner>/<repo>); auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Working directory relative to workspace root (<host>/<owner>/<repo>/...)"`
	Script     string `json:"script" jsonschema:"Script or command body to execute"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds"`
}

// RunControlCLIInput is the input schema for run_control_cli.
type RunControlCLIInput struct {
	Project    string   `json:"project,omitempty" jsonschema:"Optional canonical project ID (<host>/<owner>/<repo>); auto-derived from work_dir if omitted"`
	WorkDir    string   `json:"work_dir" jsonschema:"Working directory relative to workspace root (<host>/<owner>/<repo>/...)"`
	CLI        string   `json:"cli" jsonschema:"Control-plane CLI binary to run outside DevContainer (must be one of: gh, tea, git)"`
	Args       []string `json:"args" jsonschema:"Argument array passed directly to the CLI without shell interpretation"`
	TimeoutSec int      `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds"`
}

// StartBGInput is the input schema for start_bg.
type StartBGInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional canonical project ID (<host>/<owner>/<repo>); auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Working directory relative to workspace root (<host>/<owner>/<repo>/...)"`
	Command    string `json:"command" jsonschema:"Shell command to run in the background"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional maximum lifetime in seconds"`
}

// PollBGInput is the input schema for poll_bg.
type PollBGInput struct {
	ID       string `json:"id" jsonschema:"Background task ID returned by start_bg"`
	Offset   int64  `json:"offset,omitempty" jsonschema:"Byte offset to read incremental output from"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"Maximum output bytes to return (default 32768)"`
}

// WaitBGInput is the input schema for wait_bg.
type WaitBGInput struct {
	ID             string `json:"id" jsonschema:"Background task ID returned by start_bg"`
	Offset         int64  `json:"offset,omitempty" jsonschema:"Byte offset to read incremental output from"`
	MaxBytes       int    `json:"max_bytes,omitempty" jsonschema:"Maximum output bytes to return (default 32768)"`
	WaitTimeoutSec int    `json:"wait_timeout_sec,omitempty" jsonschema:"Seconds to wait for completion before returning current output (default 25, max 60)"`
}

// KillBGInput is the input schema for kill_bg.
type KillBGInput struct {
	ID string `json:"id" jsonschema:"Background task ID to terminate"`
}

// ListBGInput is the input schema for list_bg.
type ListBGInput struct{}

// NewServer constructs an official MCP Go SDK server with all workspace-mcp tools registered.
func NewServer(deps Dependencies) (*sdkmcp.Server, error) {
	if deps.Workspace == nil || deps.Tasks == nil {
		return nil, errors.New("workspace service and task manager are required")
	}
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	srv := sdkmcp.NewServer(&sdkmcp.Implementation{
		Name:    "workspace-mcp",
		Version: ver,
	}, nil)

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "list_workspaces",
		Description: "List allowed repositories under the canonical <host>/<owner>/<repo> workspace layout along with Git and Dev Container indicators.",
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest, _ ListWorkspacesInput) (*sdkmcp.CallToolResult, any, error) {
		list, err := deps.Workspace.ListWorkspaces()
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(map[string]any{"workspaces": list})
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "clone_repo",
		Description: "Clone a remote Git repository URL into the canonical <host>/<owner>/<repo> workspace directory on the control plane (enforcing allowed_projects).",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in CloneRepoInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.CloneRepo(ctx, in.URL, in.Branch, in.Depth, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "devcontainer_control",
		Description: "Inspect status, rebuild (--remove-existing-container), or stop the Dev Container for a <host>/<owner>/<repo> repository.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in DevContainerControlInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.ControlDevContainer(ctx, in.Project, in.WorkDir, in.Action, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "read_file",
		Description: "Read a bounded range of lines from a file inside a <host>/<owner>/<repo> repository.",
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in ReadFileInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Workspace.ReadFile(in.Path, in.StartLine, in.MaxLines)
		if err != nil {
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Path)
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "search_code",
		Description: "Search text files in a <host>/<owner>/<repo> directory using a regular expression pattern.",
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in SearchCodeInput) (*sdkmcp.CallToolResult, any, error) {
		matches, err := deps.Workspace.SearchCode(in.Dir, in.Pattern, in.MaxResults)
		if err != nil {
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Dir)
		return jsonToolResult(map[string]any{"matches": matches})
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "git_status",
		Description: "Inspect read-only Git branch and working-tree status for a <host>/<owner>/<repo> repository.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in GitStatusInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Workspace.GitStatus(ctx, in.Dir)
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				deps.Tasks.NotifyMissingTool("git_status", in.Dir, "git", err)
			}
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Dir)
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "run_bash",
		Description: "Run a bash script synchronously inside a <host>/<owner>/<repo> directory (routed into DevContainer when configured) with timeout, process-group cleanup, and output truncation. Direct invocation of gh or tea is forbidden here; use run_control_cli instead.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunCommandInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.RunBash(ctx, in.Project, in.WorkDir, in.Script, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "run_python",
		Description: "Run a Python 3 script synchronously inside a <host>/<owner>/<repo> directory on the control plane (always outside DevContainer) with timeout, process-group cleanup, and output truncation.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunCommandInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.RunPython(ctx, in.Project, in.WorkDir, in.Script, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "run_control_cli",
		Description: "Run a whitelisted control-plane CLI (gh, tea, or git) directly outside DevContainer using an argument array (no shell), reusing control-plane credentials and safe.directory.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunControlCLIInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.RunControlCLI(ctx, in.Project, in.WorkDir, in.CLI, in.Args, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "start_bg",
		Description: "Start a long-running shell command in the background inside a <host>/<owner>/<repo> directory with its own process group and persistent log file. Direct invocation of gh or tea is forbidden here; use run_control_cli instead.",
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in StartBGInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.StartBG(in.Project, in.WorkDir, in.Command, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "poll_bg",
		Description: "Poll status and incremental output from a background task by task ID and byte offset.",
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in PollBGInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.PollBG(in.ID, in.Offset, in.MaxBytes)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "wait_bg",
		Description: "Wait up to wait_timeout_sec (max 60s) for a background task to finish and return its status and incremental output.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in WaitBGInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.WaitBG(ctx, in.ID, in.Offset, in.MaxBytes, time.Duration(in.WaitTimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "kill_bg",
		Description: "Terminate a running background task and its entire process group.",
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in KillBGInput) (*sdkmcp.CallToolResult, any, error) {
		res, err := deps.Tasks.KillBG(in.ID)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "list_bg",
		Description: "List all tracked background tasks and their current lifecycle states.",
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest, _ ListBGInput) (*sdkmcp.CallToolResult, any, error) {
		return jsonToolResult(map[string]any{"tasks": deps.Tasks.ListBG()})
	})

	return srv, nil
}

// NewHTTPHandler mounts the stateless Streamable HTTP MCP handler behind Cloudflare Access auth
// alongside an unauthenticated health check endpoint.
func NewHTTPHandler(deps Dependencies) (http.Handler, error) {
	if deps.Config == nil || deps.Auth == nil {
		return nil, errors.New("config and auth verifier are required")
	}
	srv, err := NewServer(deps)
	if err != nil {
		return nil, err
	}

	allowedHosts := deps.Config.Server.AllowedHosts
	mcpHandler := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server {
		return srv
	}, &sdkmcp.StreamableHTTPOptions{
		Stateless:                  true,
		DisableLocalhostProtection: len(allowedHosts) > 0,
	})

	mcpPath := deps.Config.Server.MCPPath
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") {
		mcpPath = "/" + mcpPath
	}
	healthPath := deps.Config.Server.HealthPath
	if healthPath == "" {
		healthPath = "/healthz"
	}
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	mux := http.NewServeMux()
	mux.HandleFunc(healthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": ver,
		})
	})

	authMode := strings.ToLower(strings.TrimSpace(deps.Config.Auth.Mode))
	if !deps.Config.Auth.LocalDevBypass && (authMode == "oauth" || authMode == "both") {
		prHandler := oauthProtectedResourceHandler(deps.Config.Auth.OAuth, mcpPath)
		mux.Handle("/.well-known/oauth-protected-resource", prHandler)
		if mcpPath != "/" {
			mux.Handle("/.well-known/oauth-protected-resource"+mcpPath, prHandler)
		}
	}

	protectedMCP := deps.Auth.Middleware(mcpHandler)
	if len(allowedHosts) > 0 {
		protectedMCP = hostAllowlistMiddleware(allowedHosts, protectedMCP)
	}
	mux.Handle(mcpPath, protectedMCP)

	return mux, nil
}

type oauthProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
}

func oauthProtectedResourceHandler(oauth config.OAuthConfig, mcpPath string) http.Handler {
	publicBase := strings.TrimRight(strings.TrimSpace(oauth.PublicURL), "/")
	issuer := strings.TrimRight(strings.TrimSpace(oauth.Issuer), "/")
	meta := oauthProtectedResourceMetadata{
		Resource:               publicBase + mcpPath,
		AuthorizationServers:   []string{issuer},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        oauth.ScopesSupported,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(meta)
		}
	})
}

func hostAllowlistMiddleware(allowedHosts []string, next http.Handler) http.Handler {
	normalized := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed != "" {
			normalized[trimmed] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHostAllowed(r.Host, normalized) {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, fmt.Sprintf("Forbidden: invalid Host header %q", r.Host), http.StatusForbidden)
	})
}

func isHostAllowed(rawHost string, allowed map[string]struct{}) bool {
	trimmed := strings.ToLower(strings.TrimSpace(rawHost))
	if trimmed == "" {
		return false
	}
	hostname := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		hostname = strings.ToLower(strings.TrimSpace(h))
	} else {
		hostname = strings.Trim(hostname, "[]")
	}

	if hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1" {
		return true
	}
	if _, ok := allowed[trimmed]; ok {
		return true
	}
	_, ok := allowed[hostname]
	return ok
}

func jsonToolResult(v any) (*sdkmcp.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal tool result: %w", err)
	}
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: string(b)},
		},
	}, nil, nil
}
