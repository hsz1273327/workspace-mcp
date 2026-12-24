package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandLocalEnvInString(t *testing.T) {
	env := map[string]string{
		"LANG":        "en_US.UTF-8",
		"http_proxy":  "http://10.0.0.2:3128",
		"HTTPS_PROXY": "http://user:pass@proxy.internal:8080",
		"TZ":          "",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	tests := []struct {
		name        string
		input       string
		want        string
		wantChanged bool
		wantErr     bool
	}{
		{
			name:        "plain string without localEnv",
			input:       "${localWorkspaceFolder}/src",
			want:        "${localWorkspaceFolder}/src",
			wantChanged: false,
		},
		{
			name:        "set var without default",
			input:       "${localEnv:LANG}",
			want:        "en_US.UTF-8",
			wantChanged: true,
		},
		{
			name:        "set var ignores fallback",
			input:       "${localEnv:LANG:C.UTF-8}",
			want:        "en_US.UTF-8",
			wantChanged: true,
		},
		{
			name:        "set proxy var ignores fallback",
			input:       "${localEnv:http_proxy:http://127.0.0.1:7890}",
			want:        "http://10.0.0.2:3128",
			wantChanged: true,
		},
		{
			name:        "proxy URL userinfo is stripped when expanded",
			input:       "${localEnv:HTTPS_PROXY}",
			want:        "http://proxy.internal:8080",
			wantChanged: true,
		},
		{
			name:        "unset var without default expands to empty",
			input:       "${localEnv:https_proxy}",
			want:        "",
			wantChanged: true,
		},
		{
			name:        "unset var with empty default expands to empty",
			input:       "${localEnv:https_proxy:}",
			want:        "",
			wantChanged: true,
		},
		{
			name:        "unset var with simple fallback",
			input:       "${localEnv:LC_ALL:C.UTF-8}",
			want:        "C.UTF-8",
			wantChanged: true,
		},
		{
			name:        "unset var with colon-containing URL default is not truncated",
			input:       "${localEnv:https_proxy:http://127.0.0.1:7890}",
			want:        "http://127.0.0.1:7890",
			wantChanged: true,
		},
		{
			name:        "unset proxy fallback URL userinfo is stripped",
			input:       "${localEnv:ALL_PROXY:http://user:pass@127.0.0.1:7890}",
			want:        "http://127.0.0.1:7890",
			wantChanged: true,
		},
		{
			name:        "set empty var returns empty",
			input:       "${localEnv:TZ:UTC}",
			want:        "",
			wantChanged: true,
		},
		{
			name:        "nested localEnv default",
			input:       "${localEnv:LC_ALL:${localEnv:NO_COLOR:1}}",
			want:        "1",
			wantChanged: true,
		},
		{
			name:    "non-allowlisted var rejected",
			input:   "${localEnv:ADMIN_PASS:fallback}",
			wantErr: true,
		},
		{
			name:    "malformed unclosed localEnv rejected",
			input:   "${localEnv:LANG",
			wantErr: true,
		},
		{
			name:    "malformed empty var name rejected",
			input:   "${localEnv:}",
			wantErr: true,
		},
		{
			name:    "malformed unclosed nested default rejected",
			input:   "${localEnv:LANG:${localEnv:NO_COLOR}",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := expandLocalEnvInString(tc.input, lookup)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if changed != tc.wantChanged {
				t.Fatalf("changed=%v, want %v", changed, tc.wantChanged)
			}
		})
	}
}

func TestResolveDevContainerConfig_PrunesEmptyLocalEnvKeys(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgJSON := `{
		"image": "debian:bookworm-slim",
		"containerEnv": {
			"http_proxy": "${localEnv:http_proxy}",
			"https_proxy": "${localEnv:https_proxy:http://127.0.0.1:7890}",
			"LITERAL_EMPTY": ""
		},
		"remoteEnv": {
			"ALL_PROXY": "${localEnv:ALL_PROXY:}",
			"LANG": "${localEnv:LANG:C.UTF-8}"
		},
		"build": {
			"dockerfile": "Dockerfile",
			"args": {
				"HTTP_PROXY": "${localEnv:HTTP_PROXY}",
				"TZ": "${localEnv:TZ:UTC}"
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	lookup := envSliceLookup([]string{"LANG=ja_JP.UTF-8"})
	resolved, changed, err := resolveDevContainerConfig(ws, lookup)
	if err != nil {
		t.Fatalf("resolveDevContainerConfig: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}

	containerEnv := resolved["containerEnv"].(map[string]any)
	if _, exists := containerEnv["http_proxy"]; exists {
		t.Fatalf("expected unset ${localEnv:http_proxy} key to be pruned from containerEnv, got %v", containerEnv)
	}
	if got := containerEnv["https_proxy"]; got != "http://127.0.0.1:7890" {
		t.Fatalf("expected https_proxy=http://127.0.0.1:7890, got %v", got)
	}
	if got, exists := containerEnv["LITERAL_EMPTY"]; !exists || got != "" {
		t.Fatalf("expected LITERAL_EMPTY=\"\" to be preserved, got %v (exists=%v)", got, exists)
	}

	remoteEnv := resolved["remoteEnv"].(map[string]any)
	if _, exists := remoteEnv["ALL_PROXY"]; exists {
		t.Fatalf("expected empty ${localEnv:ALL_PROXY:} key to be pruned from remoteEnv, got %v", remoteEnv)
	}
	if got := remoteEnv["LANG"]; got != "ja_JP.UTF-8" {
		t.Fatalf("expected LANG=ja_JP.UTF-8, got %v", got)
	}

	buildArgs := resolved["build"].(map[string]any)["args"].(map[string]any)
	if _, exists := buildArgs["HTTP_PROXY"]; exists {
		t.Fatalf("expected unset ${localEnv:HTTP_PROXY} key to be pruned from build.args, got %v", buildArgs)
	}
	if got := buildArgs["TZ"]; got != "UTC" {
		t.Fatalf("expected TZ=UTC, got %v", got)
	}

	// Relative build.dockerfile must be normalized to canonical absolute path under .devcontainer,
	// and omitted build.context must default to dcDirResolved.
	resolvedWS, err := filepath.EvalSymlinks(ws)
	if err != nil {
		t.Fatal(err)
	}
	resolvedDCDir := filepath.Join(resolvedWS, ".devcontainer")
	buildMap := resolved["build"].(map[string]any)
	if got, want := buildMap["dockerfile"], filepath.Join(resolvedDCDir, "Dockerfile"); got != want {
		t.Fatalf("expected normalized build.dockerfile=%q, got %v", want, got)
	}
	if got, want := buildMap["context"], resolvedDCDir; got != want {
		t.Fatalf("expected defaulted build.context=%q, got %v", want, got)
	}
}

func TestResolveDevContainerConfig_NormalizesRelativeContext(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgJSON := `{
		"build": {
			"dockerfile": "Dockerfile",
			"context": ".."
		},
		"containerEnv": {
			"http_proxy": "${localEnv:http_proxy:}"
		}
	}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	resolved, changed, err := resolveDevContainerConfig(ws, envSliceLookup(nil))
	if err != nil {
		t.Fatalf("resolveDevContainerConfig: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	resolvedWS, err := filepath.EvalSymlinks(ws)
	if err != nil {
		t.Fatal(err)
	}
	buildMap := resolved["build"].(map[string]any)
	if got, want := buildMap["context"], resolvedWS; got != want {
		t.Fatalf("expected normalized build.context=%q, got %v", want, got)
	}
}

func TestResolveDevContainerConfig_RevalidatesAfterExpansion(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		cfg  string
	}{
		{
			name: "runArgs default synthesizes --privileged",
			cfg:  `{"image":"debian:bookworm-slim","runArgs":["${localEnv:NO_COLOR:--privileged}"]}`,
		},
		{
			name: "runArgs default synthesizes host-root bind mount",
			cfg:  `{"image":"debian:bookworm-slim","runArgs":["${localEnv:NO_COLOR:-v}","/:/host"]}`,
		},
		{
			name: "securityOpt split token synthesizes label=disable",
			cfg:  `{"image":"debian:bookworm-slim","securityOpt":["${localEnv:NO_COLOR:label=}disable"]}`,
		},
		{
			name: "mounts split token synthesizes host /etc bind mount",
			cfg:  `{"image":"debian:bookworm-slim","mounts":["${localEnv:NO_COLOR:sour}ce=/etc,target=/mnt"]}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.cfg), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, _, err := resolveDevContainerConfig(ws, envSliceLookup(nil)); err == nil {
				t.Fatalf("expected resolveDevContainerConfig to reject %s after expansion", tc.name)
			}
		})
	}

	// Safe array field expansion (e.g. runArgs -e) should still succeed.
	safeCfg := `{"image":"debian:bookworm-slim","runArgs":["-e","LANG=${localEnv:LANG:C.UTF-8}"]}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(safeCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	resolved, changed, err := resolveDevContainerConfig(ws, envSliceLookup([]string{"LANG=en_US.UTF-8"}))
	if err != nil {
		t.Fatalf("expected safe runArgs localEnv expansion to succeed, got: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	runArgs := resolved["runArgs"].([]any)
	if runArgs[1] != "LANG=en_US.UTF-8" {
		t.Fatalf("expected expanded runArgs[1]=LANG=en_US.UTF-8, got %v", runArgs[1])
	}
}

func TestPrepareLifecycleCommandWithCleanup_OverrideConfig(t *testing.T) {
	binDir := t.TempDir()
	fakeCLI := filepath.Join(binDir, "devcontainer")
	if err := os.WriteFile(fakeCLI, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	// Unset both proxy vars completely so os.LookupEnv returns false.
	_ = os.Unsetenv("http_proxy")
	_ = os.Unsetenv("https_proxy")

	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{
		"image": "debian:bookworm-slim",
		"containerEnv": {
			"http_proxy": "${localEnv:http_proxy}",
			"https_proxy": "${localEnv:https_proxy:http://127.0.0.1:7890}"
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	executor := NewDevContainerExecutor("devcontainer")
	cmd, cleanup, err := executor.PrepareLifecycleCommandWithCleanup(context.Background(), ws, false)
	if err != nil {
		t.Fatalf("PrepareLifecycleCommandWithCleanup: %v", err)
	}

	var overridePath string
	for i := 0; i < len(cmd.Args)-1; i++ {
		if cmd.Args[i] == "--override-config" {
			overridePath = cmd.Args[i+1]
			break
		}
	}
	if overridePath == "" {
		t.Fatalf("expected --override-config in args, got %v", cmd.Args)
	}
	data, err := os.ReadFile(overridePath)
	if err != nil {
		t.Fatalf("read override config %q: %v", overridePath, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal override config: %v", err)
	}
	ce := parsed["containerEnv"].(map[string]any)
	if _, exists := ce["http_proxy"]; exists {
		t.Fatalf("expected http_proxy to be pruned in override config, got %s", string(data))
	}
	if ce["https_proxy"] != "http://127.0.0.1:7890" {
		t.Fatalf("expected https_proxy fallback in override config, got %s", string(data))
	}

	cleanup()
	if _, err := os.Stat(overridePath); !os.IsNotExist(err) {
		t.Fatalf("expected cleanup to remove %q, stat err=%v", overridePath, err)
	}

	// Even without localEnv placeholders, --override-config pins the validated snapshot to prevent TOCTOU.
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd2, cleanup2, err := executor.PrepareLifecycleCommandWithCleanup(context.Background(), ws, false)
	if err != nil {
		t.Fatalf("PrepareLifecycleCommandWithCleanup (no localEnv): %v", err)
	}
	defer cleanup2()
	if !strings.Contains(strings.Join(cmd2.Args, " "), "--override-config") {
		t.Fatalf("expected pinned --override-config even when no localEnv is present, got %v", cmd2.Args)
	}
}

func TestPrepareCommand_StripsProxyCredentialsForExec(t *testing.T) {
	binDir := t.TempDir()
	fakeCLI := filepath.Join(binDir, "devcontainer")
	if err := os.WriteFile(fakeCLI, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("HTTPS_PROXY", "http://alice:supersecret@proxy.internal:8080")
	t.Setenv("http_proxy", "http://bob:pw123@127.0.0.1:7890")

	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	executor := NewDevContainerExecutor("devcontainer")
	executor.isRunningFn = func(context.Context, string) (bool, error) { return true, nil }

	cmd, err := executor.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: ws,
		WorkDir:  ws,
		Command:  "echo",
		Args:     []string{"hi"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	joined := strings.Join(cmd.Env, "\n")
	if strings.Contains(joined, "supersecret") || strings.Contains(joined, "pw123") {
		t.Fatalf("expected proxy credentials to be stripped from devcontainer exec env, got %v", cmd.Env)
	}
	if !strings.Contains(joined, "HTTPS_PROXY=http://proxy.internal:8080") {
		t.Fatalf("expected sanitized HTTPS_PROXY host:port in env, got %v", cmd.Env)
	}
	if !strings.Contains(joined, "http_proxy=http://127.0.0.1:7890") {
		t.Fatalf("expected sanitized http_proxy host:port in env, got %v", cmd.Env)
	}

	// Also verify spec.Env path.
	cmd2, err := executor.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: ws,
		WorkDir:  ws,
		Command:  "echo",
		Env:      []string{"HTTPS_PROXY=http://alice:supersecret@proxy.internal:8080", "LANG=C.UTF-8"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand (spec.Env): %v", err)
	}
	if strings.Contains(strings.Join(cmd2.Env, "\n"), "supersecret") {
		t.Fatalf("expected spec.Env proxy credentials to be stripped, got %v", cmd2.Env)
	}
}

func TestReadFile_StripsProxyCredentialsForExec(t *testing.T) {
	binDir := t.TempDir()
	envOut := filepath.Join(t.TempDir(), "exec.env")
	fakeCLI := filepath.Join(binDir, "devcontainer")
	script := "#!/bin/sh\nenv > " + envOut + "\nprintf 'ok'\n"
	if err := os.WriteFile(fakeCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("HTTPS_PROXY", "http://alice:supersecret@proxy.internal:8080")

	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	executor := NewDevContainerExecutor("devcontainer")
	executor.isRunningFn = func(context.Context, string) (bool, error) { return true, nil }

	data, err := executor.ReadFile(context.Background(), ws, "/tmp/demo.txt", 1024)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != "ok" {
		t.Fatalf("unexpected ReadFile output: %q", string(data))
	}
	captured, err := os.ReadFile(envOut)
	if err != nil {
		t.Fatalf("read captured env: %v", err)
	}
	if strings.Contains(string(captured), "supersecret") {
		t.Fatalf("expected ReadFile devcontainer exec env to strip proxy credentials, got %s", string(captured))
	}
	if !strings.Contains(string(captured), "HTTPS_PROXY=http://proxy.internal:8080") {
		t.Fatalf("expected sanitized HTTPS_PROXY in ReadFile env, got %s", string(captured))
	}
}

func TestSanitizeLocalEnvValue_FailClosedOnMalformedProxy(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "malformed URL with invalid percent escape strips userinfo",
			raw:  "http://user:p%zz@proxy.internal:8080",
			want: "http://proxy.internal:8080",
		},
		{
			name: "malformed URL with space strips userinfo",
			raw:  "http://user:secret@bad host:7890",
			want: "http://bad host:7890",
		},
		{
			name: "schemeless user:pass@host:port strips userinfo",
			raw:  "user:secret@127.0.0.1:7890",
			want: "127.0.0.1:7890",
		},
		{
			name: "valid URL with userinfo strips userinfo",
			raw:  "http://user:secret@proxy.internal:8080/path",
			want: "http://proxy.internal:8080/path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeLocalEnvValue("HTTPS_PROXY", tc.raw)
			if got != tc.want {
				t.Fatalf("sanitizeLocalEnvValue(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if strings.Contains(got, "secret") {
				t.Fatalf("secret leaked in %q", got)
			}
		})
	}
}

func TestResolveDevContainerConfig_MapKeysAndNonStringEnv(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Secret variable referenced inside a map key must be rejected.
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{
		"image": "debian:bookworm-slim",
		"containerEnv": {
			"KEY_${localEnv:ADMIN_PASS}": "val"
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveDevContainerConfig(ws, envSliceLookup([]string{"ADMIN_PASS=s3cr3t"})); err == nil {
		t.Fatal("expected map key referencing ADMIN_PASS to be rejected")
	}

	// Allowed localEnv in map key and nested non-string env-map value should expand cleanly.
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{
		"image": "debian:bookworm-slim",
		"containerEnv": {
			"APP_${localEnv:LC_ALL:C}": "ok"
		},
		"build": {
			"args": {
				"NESTED": ["${localEnv:LANG:C.UTF-8}"]
			}
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	resolved, changed, err := resolveDevContainerConfig(ws, envSliceLookup([]string{"LC_ALL=POSIX", "LANG=en_US.UTF-8"}))
	if err != nil {
		t.Fatalf("resolveDevContainerConfig: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	ce := resolved["containerEnv"].(map[string]any)
	if ce["APP_POSIX"] != "ok" {
		t.Fatalf("expected expanded map key APP_POSIX=ok, got %v", ce)
	}
	buildArgs := resolved["build"].(map[string]any)["args"].(map[string]any)
	nested := buildArgs["NESTED"].([]any)
	if nested[0] != "en_US.UTF-8" {
		t.Fatalf("expected expanded nested build.args value en_US.UTF-8, got %v", nested)
	}
}

func TestResolveDevContainerConfig_WorkspacePathWithDollar(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "repo$with$dollar")
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{
		"build": {
			"dockerfile": "Dockerfile",
			"context": "."
		},
		"containerEnv": {
			"LANG": "${localEnv:LANG:C.UTF-8}"
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	resolved, changed, err := resolveDevContainerConfig(ws, envSliceLookup(nil))
	if err != nil {
		t.Fatalf("expected workspace path with $ to succeed, got: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	buildMap := resolved["build"].(map[string]any)
	if !strings.Contains(buildMap["context"].(string), "repo$with$dollar") {
		t.Fatalf("expected normalized build.context to preserve $ dir, got %v", buildMap["context"])
	}
}

func TestDevContainerExecutor_DockerHelpersUseEnvFilter(t *testing.T) {
	binDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "docker.env")
	fakeDocker := filepath.Join(binDir, "docker")
	script := "#!/bin/sh\n" +
		"env >> " + logFile + "\n" +
		"echo '---' >> " + logFile + "\n" +
		"if [ \"$1\" = \"ps\" ]; then echo 'cid123'; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("FILTERED_SECRET_VAR", "must_not_leak")
	t.Setenv("HTTPS_PROXY", "http://alice:supersecret@proxy.internal:8080")

	executor := NewDevContainerExecutor("devcontainer")
	executor.SetEnvFilter(func(env []string) []string {
		out := make([]string, 0, len(env))
		for _, kv := range env {
			if strings.HasPrefix(kv, "FILTERED_SECRET_VAR=") {
				continue
			}
			out = append(out, kv)
		}
		return out
	})

	running, err := executor.isDevContainerRunning(context.Background(), "/tmp/ws")
	if err != nil || !running {
		t.Fatalf("isDevContainerRunning = (%v, %v), want (true, nil)", running, err)
	}
	if err := executor.cleanupDevContainerExecByID(context.Background(), "/tmp/ws", "exec-1"); err != nil {
		t.Fatalf("cleanupDevContainerExecByID: %v", err)
	}
	if err := executor.stopDevContainerByFolder(context.Background(), "/tmp/ws"); err != nil {
		t.Fatalf("stopDevContainerByFolder: %v", err)
	}

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read docker env log: %v", err)
	}
	if strings.Contains(string(data), "must_not_leak") {
		t.Fatalf("expected envFilter to strip FILTERED_SECRET_VAR from docker helpers, got %s", string(data))
	}
	if strings.Contains(string(data), "supersecret") || strings.Contains(string(data), "alice:") {
		t.Fatalf("expected sanitizeDevContainerExecEnv to strip proxy userinfo from docker helpers, got %s", string(data))
	}
	if strings.Count(string(data), "---") != 5 {
		t.Fatalf("expected 5 docker invocations, got %d", strings.Count(string(data), "---"))
	}
}

func TestValidateAndResolveDevContainerConfig_RejectsNonObjectEnvMaps(t *testing.T) {
	cases := []struct {
		name   string
		config string
	}{
		{
			name:   "remoteEnv string with localEnv",
			config: `{"image":"debian:bookworm-slim","remoteEnv":"${localEnv:HTTPS_PROXY}"}`,
		},
		{
			name:   "containerEnv array with localEnv",
			config: `{"image":"debian:bookworm-slim","containerEnv":["${localEnv:HTTPS_PROXY}"]}`,
		},
		{
			name:   "build.args array with localEnv",
			config: `{"build":{"dockerfile":"Dockerfile","args":["X=${localEnv:HTTPS_PROXY}"]}}`,
		},
		{
			name:   "build.args string with localEnv",
			config: `{"build":{"dockerfile":"Dockerfile","args":"X=${localEnv:HTTPS_PROXY}"}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			dcDir := filepath.Join(ws, ".devcontainer")
			if err := os.MkdirAll(dcDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := ValidateDevContainerConfig(ws); err == nil {
				t.Fatalf("expected ValidateDevContainerConfig to reject %s", tc.name)
			}
			if _, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false }); err == nil {
				t.Fatalf("expected resolveDevContainerConfig to reject %s", tc.name)
			}
		})
	}
}

func TestResolveDevContainerConfig_TopLevelKeysAndMapKeyCollisions(t *testing.T) {
	t.Run("top-level key expanding to dangerous field rejected by revalidation", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := `{"image":"debian:bookworm-slim","${localEnv:LANG:privileged}":true}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err == nil {
			t.Fatal("expected revalidation to reject top-level key expanded to privileged:true")
		}
	})

	t.Run("empty expanded env map key rejected", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"${localEnv:TZ}":"val"}}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err == nil || !strings.Contains(err.Error(), "cannot be empty") {
			t.Fatalf("expected empty expanded key error, got %v", err)
		}
	})

	t.Run("expanded env map key colliding with existing key rejected", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"FOO":"1","${localEnv:LANG:FOO}":"2"}}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err == nil || !strings.Contains(err.Error(), "collides with existing key") {
			t.Fatalf("expected collision with existing key error, got %v", err)
		}
	})

	t.Run("two expanded env map keys colliding with each other rejected", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"${localEnv:LANG:SAME}":"1","${localEnv:TZ:SAME}":"2"}}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err == nil || !strings.Contains(err.Error(), "key collision") {
			t.Fatalf("expected key collision error, got %v", err)
		}
	})
}

func TestDevContainerLifecycle_StripsProxyCredentialsFromEnv(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "lifecycle.env")
	fakeCLI := filepath.Join(binDir, "devcontainer")
	script := "#!/bin/sh\n" +
		"env >> " + logFile + "\n" +
		"echo '---' >> " + logFile + "\n" +
		"exit 0\n"
	if err := os.WriteFile(fakeCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HTTPS_PROXY", "http://alice:supersecret@proxy.internal:8080")
	t.Setenv("http_proxy", "http://bob:pw123@127.0.0.1:7890")

	executor := NewDevContainerExecutor(fakeCLI)

	cmd, cleanup, err := executor.PrepareLifecycleCommandWithCleanup(context.Background(), ws, false)
	if err != nil {
		t.Fatalf("PrepareLifecycleCommandWithCleanup: %v", err)
	}
	defer cleanup()
	joined := strings.Join(cmd.Env, "\n")
	if strings.Contains(joined, "supersecret") || strings.Contains(joined, "pw123") || strings.Contains(joined, "alice:") || strings.Contains(joined, "bob:") {
		t.Fatalf("expected PrepareLifecycleCommandWithCleanup env to strip proxy userinfo, got:\n%s", joined)
	}
	if !strings.Contains(joined, "HTTPS_PROXY=http://proxy.internal:8080") {
		t.Fatalf("expected sanitized HTTPS_PROXY in PrepareLifecycleCommandWithCleanup env, got:\n%s", joined)
	}

	if err := executor.runDevContainerUp(context.Background(), ws); err != nil {
		t.Fatalf("runDevContainerUp: %v", err)
	}
	if err := executor.runDevContainerRebuild(context.Background(), ws); err != nil {
		t.Fatalf("runDevContainerRebuild: %v", err)
	}

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read lifecycle env log: %v", err)
	}
	logged := string(data)
	if strings.Contains(logged, "supersecret") || strings.Contains(logged, "pw123") || strings.Contains(logged, "alice:") || strings.Contains(logged, "bob:") {
		t.Fatalf("expected runDevContainerUp/Rebuild env to strip proxy userinfo, got:\n%s", logged)
	}
	if !strings.Contains(logged, "HTTPS_PROXY=http://proxy.internal:8080") || !strings.Contains(logged, "http_proxy=http://127.0.0.1:7890") {
		t.Fatalf("expected sanitized proxy host:port in lifecycle env, got:\n%s", logged)
	}
	if strings.Count(logged, "---") != 2 {
		t.Fatalf("expected 2 lifecycle invocations (up + rebuild), got %d", strings.Count(logged, "---"))
	}
}

func TestResolveDevContainerConfig_ImplicitBuildDefaultsMaterialized(t *testing.T) {
	t.Run("build section without explicit dockerfile or context", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := `{
			"build": {
				"args": {
					"HTTP_PROXY": "${localEnv:HTTP_PROXY}"
				}
			}
		}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}

		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatalf("resolveDevContainerConfig: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true")
		}
		dcResolved := evalSymlinksBestEffort(dcDir)
		wantDockerfile := evalSymlinksBestEffort(filepath.Join(dcResolved, "Dockerfile"))
		buildMap := resolved["build"].(map[string]any)
		if buildMap["dockerfile"] != wantDockerfile {
			t.Fatalf("build.dockerfile = %v, want %q", buildMap["dockerfile"], wantDockerfile)
		}
		if buildMap["context"] != dcResolved {
			t.Fatalf("build.context = %v, want %q", buildMap["context"], dcResolved)
		}
	})

	t.Run("top-level context without explicit dockerFile", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := `{
			"context": ".",
			"containerEnv": {
				"LANG": "${localEnv:LANG:C.UTF-8}"
			}
		}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}

		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatalf("resolveDevContainerConfig: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true")
		}
		dcResolved := evalSymlinksBestEffort(dcDir)
		wantDockerfile := evalSymlinksBestEffort(filepath.Join(dcResolved, "Dockerfile"))
		if resolved["dockerFile"] != wantDockerfile {
			t.Fatalf("dockerFile = %v, want %q", resolved["dockerFile"], wantDockerfile)
		}
		if resolved["context"] != dcResolved {
			t.Fatalf("context = %v, want %q", resolved["context"], dcResolved)
		}
	})
}

func TestResolveDevContainerConfig_RebasesRelativeMountPaths(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "sub2"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `{
		"image": "debian:bookworm-slim",
		"containerEnv": {
			"LANG": "${localEnv:LANG:C.UTF-8}"
		},
		"workspaceMount": "type=bind,source=.,target=/workspace",
		"mounts": [
			"type=bind,source=./sub,target=/mnt/sub",
			"./sub2:/mnt/sub2:ro",
			"type=volume,source=named_vol,target=/cache",
			"type=bind,source=${localWorkspaceFolder}/sub,target=/mnt/ws",
			{"type": "bind", "source": "./sub", "target": "/mnt/obj"}
		],
		"runArgs": [
			"-v", "./sub:/mnt/v1",
			"--volume=./sub2:/mnt/v2:ro",
			"--mount", "type=bind,source=./sub,target=/mnt/m1",
			"--mount=type=bind,src=./sub2,dst=/mnt/m2"
		]
	}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("resolveDevContainerConfig: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	wsResolved := evalSymlinksBestEffort(ws)
	subAbs := evalSymlinksBestEffort(filepath.Join(wsResolved, "sub"))
	sub2Abs := evalSymlinksBestEffort(filepath.Join(wsResolved, "sub2"))

	if got := resolved["workspaceMount"]; got != "type=bind,source="+wsResolved+",target=/workspace" {
		t.Fatalf("workspaceMount = %v", got)
	}
	mounts := resolved["mounts"].([]any)
	if mounts[0] != "type=bind,source="+subAbs+",target=/mnt/sub" {
		t.Fatalf("mounts[0] = %v", mounts[0])
	}
	if mounts[1] != sub2Abs+":/mnt/sub2:ro" {
		t.Fatalf("mounts[1] = %v", mounts[1])
	}
	if mounts[2] != "type=volume,source=named_vol,target=/cache" {
		t.Fatalf("mounts[2] (named volume) should remain unchanged, got %v", mounts[2])
	}
	if mounts[3] != "type=bind,source=${localWorkspaceFolder}/sub,target=/mnt/ws" {
		t.Fatalf("mounts[3] (${localWorkspaceFolder}) should remain unchanged, got %v", mounts[3])
	}
	objMount := mounts[4].(map[string]any)
	if objMount["source"] != subAbs {
		t.Fatalf("mounts[4].source = %v, want %q", objMount["source"], subAbs)
	}

	runArgs := resolved["runArgs"].([]any)
	if runArgs[1] != subAbs+":/mnt/v1" {
		t.Fatalf("runArgs[1] = %v", runArgs[1])
	}
	if runArgs[2] != "--volume="+sub2Abs+":/mnt/v2:ro" {
		t.Fatalf("runArgs[2] = %v", runArgs[2])
	}
	if runArgs[4] != "type=bind,source="+subAbs+",target=/mnt/m1" {
		t.Fatalf("runArgs[4] = %v", runArgs[4])
	}
	if runArgs[5] != "--mount=type=bind,src="+sub2Abs+",dst=/mnt/m2" {
		t.Fatalf("runArgs[5] = %v", runArgs[5])
	}
}

func TestResolveDevContainerConfig_NilLookupFailsClosed(t *testing.T) {
	t.Setenv("LANG", "en_US.UTF-8")
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG}"}}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	resolved, changed, err := resolveDevContainerConfig(ws, nil)
	if err != nil {
		t.Fatalf("resolveDevContainerConfig: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	ce := resolved["containerEnv"].(map[string]any)
	if _, exists := ce["LANG"]; exists {
		t.Fatalf("expected nil lookup to fail closed and prune LANG, got %v", ce)
	}
}

func TestLocalEnv_NestingDepthCap(t *testing.T) {
	nested := "ok"
	for i := 0; i < maxLocalEnvNestingDepth+2; i++ {
		nested = "${localEnv:LANG:" + nested + "}"
	}
	if err := checkLocalEnvInString(nested); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected checkLocalEnvInString nesting depth error, got %v", err)
	}
	if _, _, err := expandLocalEnvInString(nested, func(string) (string, bool) { return "", false }); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected expandLocalEnvInString nesting depth error, got %v", err)
	}
}

func TestDevContainerLifecycle_CleansUpOverrideOnFailureAndStripsProxyInOverride(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `{"image":"debian:bookworm-slim","containerEnv":{"HTTPS_PROXY":"${localEnv:HTTPS_PROXY}"}}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	outDir := t.TempDir()
	pathLog := filepath.Join(outDir, "override.path")
	pwdLog := filepath.Join(outDir, "pwd.log")
	jsonCopy := filepath.Join(outDir, "override.json")
	fakeCLI := filepath.Join(binDir, "devcontainer")
	script := "#!/bin/sh\n" +
		"pwd >> " + pwdLog + "\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--override-config\" ]; then\n" +
		"    shift\n" +
		"    echo \"$1\" >> " + pathLog + "\n" +
		"    cp \"$1\" " + jsonCopy + "\n" +
		"  fi\n" +
		"  shift\n" +
		"done\n" +
		"exit 1\n"
	if err := os.WriteFile(fakeCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HTTPS_PROXY", "http://alice:supersecret@proxy.internal:8080")
	executor := NewDevContainerExecutor(fakeCLI)

	if err := executor.runDevContainerUp(context.Background(), ws); err == nil {
		t.Fatal("expected runDevContainerUp to fail when CLI exits 1")
	}
	if err := executor.runDevContainerRebuild(context.Background(), ws); err == nil {
		t.Fatal("expected runDevContainerRebuild to fail when CLI exits 1")
	}

	// Verify cmd.Dir was consistently set to workspaceFolder.
	pwdBytes, err := os.ReadFile(pwdLog)
	if err != nil {
		t.Fatalf("read pwd.log: %v", err)
	}
	wsResolved := evalSymlinksBestEffort(ws)
	pwdLines := strings.Split(strings.TrimSpace(string(pwdBytes)), "\n")
	if len(pwdLines) != 2 {
		t.Fatalf("expected 2 pwd entries, got %v", pwdLines)
	}
	for _, line := range pwdLines {
		if evalSymlinksBestEffort(strings.TrimSpace(line)) != wsResolved {
			t.Fatalf("expected cmd.Dir=%q, got %q", wsResolved, line)
		}
	}

	// Verify override JSON stripped proxy userinfo.
	overrideBytes, err := os.ReadFile(jsonCopy)
	if err != nil {
		t.Fatalf("read override.json copy: %v", err)
	}
	if strings.Contains(string(overrideBytes), "supersecret") || strings.Contains(string(overrideBytes), "alice:") {
		t.Fatalf("override JSON leaked proxy userinfo: %s", string(overrideBytes))
	}
	if !strings.Contains(string(overrideBytes), "http://proxy.internal:8080") {
		t.Fatalf("override JSON missing sanitized proxy URL: %s", string(overrideBytes))
	}

	// Verify both temporary --override-config files were cleaned up on failure.
	pathsBytes, err := os.ReadFile(pathLog)
	if err != nil {
		t.Fatalf("read override.path: %v", err)
	}
	overridePaths := strings.Split(strings.TrimSpace(string(pathsBytes)), "\n")
	if len(overridePaths) != 2 {
		t.Fatalf("expected 2 override config paths, got %v", overridePaths)
	}
	for _, p := range overridePaths {
		if _, err := os.Stat(strings.TrimSpace(p)); !os.IsNotExist(err) {
			t.Fatalf("expected temp override file %q to be removed on failure, stat err=%v", p, err)
		}
	}
}

func TestResolveDevContainerConfig_RejectsOutsideImplicitDefaultDockerfileSymlink(t *testing.T) {
	cases := []struct {
		name   string
		config string
	}{
		{
			name:   "build object without explicit dockerfile",
			config: `{"build":{},"containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"}}`,
		},
		{
			name:   "top-level context without explicit dockerFile",
			config: `{"context":".","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outsideDir := t.TempDir()
			outsideFile := filepath.Join(outsideDir, "host-secret.Dockerfile")
			if err := os.WriteFile(outsideFile, []byte("FROM scratch\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			ws := t.TempDir()
			dcDir := filepath.Join(ws, ".devcontainer")
			if err := os.MkdirAll(dcDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideFile, filepath.Join(dcDir, "Dockerfile")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}

			if err := ValidateDevContainerConfig(ws); err == nil || !strings.Contains(err.Error(), "outside workspace root") {
				t.Fatalf("expected ValidateDevContainerConfig to reject outside implicit Dockerfile symlink, got %v", err)
			}
			if _, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false }); err == nil || !strings.Contains(err.Error(), "outside workspace root") {
				t.Fatalf("expected resolveDevContainerConfig to reject outside implicit Dockerfile symlink, got %v", err)
			}
		})
	}
}

func TestResolveDevContainerConfig_MountSourceAndSrcAliases(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	safeDir := filepath.Join(ws, "safe")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(safeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wsResolved := evalSymlinksBestEffort(ws)
	safeResolved := evalSymlinksBestEffort(safeDir)

	t.Run("empty source falls back to src and rebases both keys", func(t *testing.T) {
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"},"mounts":[{"type":"bind","source":"","src":".","target":"/work"}]}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil || !changed {
			t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
		}
		mounts := resolved["mounts"].([]any)
		m := mounts[0].(map[string]any)
		if m["source"] != wsResolved || m["src"] != wsResolved {
			t.Fatalf("expected both source and src to rebase to %q, got source=%v src=%v", wsResolved, m["source"], m["src"])
		}
	})

	t.Run("conflicting non-empty source and src rejected", func(t *testing.T) {
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"},"mounts":[{"type":"bind","source":"./safe","src":".","target":"/work"}]}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateDevContainerConfig(ws); err == nil || !strings.Contains(err.Error(), "conflicting source") {
			t.Fatalf("expected ValidateDevContainerConfig to reject conflicting source/src, got %v", err)
		}
		if _, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false }); err == nil || !strings.Contains(err.Error(), "conflicting source") {
			t.Fatalf("expected resolveDevContainerConfig to reject conflicting source/src, got %v", err)
		}
	})

	t.Run("matching source and src both rebased", func(t *testing.T) {
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"},"mounts":[{"type":"bind","source":"./safe","src":"./safe","target":"/work"}]}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil || !changed {
			t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
		}
		mounts := resolved["mounts"].([]any)
		m := mounts[0].(map[string]any)
		if m["source"] != safeResolved || m["src"] != safeResolved {
			t.Fatalf("expected both source and src to rebase to %q, got source=%v src=%v", safeResolved, m["source"], m["src"])
		}
	})
}

func TestValidateAndResolveDevContainerConfig_CSVQuotedMountFields(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	subDir := filepath.Join(ws, "sub")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	subResolved := evalSymlinksBestEffort(subDir)

	rejected := []struct {
		name   string
		config string
	}{
		{
			name:   "runArgs quoted source outside workspace",
			config: `{"image":"debian:bookworm-slim","runArgs":["--mount","type=bind,\"source=/etc\",target=/mnt"]}`,
		},
		{
			name:   "mounts quoted src outside workspace",
			config: `{"image":"debian:bookworm-slim","mounts":["type=bind,\"src=/etc\",target=/mnt"]}`,
		},
		{
			name:   "workspaceMount quoted type and source outside workspace",
			config: `{"image":"debian:bookworm-slim","workspaceMount":"\"type=bind\",\"source=/etc\",target=/work"}`,
		},
		{
			name:   "malformed unclosed quote in mount spec",
			config: `{"image":"debian:bookworm-slim","mounts":["type=bind,\"source=/etc,target=/mnt"]}`,
		},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := ValidateDevContainerConfig(ws); err == nil {
				t.Fatalf("expected ValidateDevContainerConfig to reject %s", tc.name)
			}
			if _, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false }); err == nil {
				t.Fatalf("expected resolveDevContainerConfig to reject %s", tc.name)
			}
		})
	}

	t.Run("valid quoted relative source inside workspace is rebased", func(t *testing.T) {
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"},"mounts":["type=bind,\"source=./sub\",target=/mnt"]}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil || !changed {
			t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
		}
		mounts := resolved["mounts"].([]any)
		got := mounts[0].(string)
		want := "type=bind,source=" + subResolved + ",target=/mnt"
		if got != want {
			t.Fatalf("rebased quoted mount = %q, want %q", got, want)
		}
	})
}

func TestValidateAndResolveDevContainerConfig_RelativeHostPathsWithoutLeadingDot(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	subDir := filepath.Join(ws, "sub", "dir")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	subResolved := evalSymlinksBestEffort(subDir)

	rejected := []struct {
		name   string
		config string
	}{
		{
			name:   "mounts shorthand traversal without leading dot",
			config: `{"image":"debian:bookworm-slim","mounts":["foo/../../../../etc:/mnt"]}`,
		},
		{
			name:   "runArgs volume traversal without leading dot",
			config: `{"image":"debian:bookworm-slim","runArgs":["-v","foo/../../../../etc:/mnt"]}`,
		},
		{
			name:   "localEnv expanded traversal without leading dot",
			config: `{"image":"debian:bookworm-slim","mounts":["${localEnv:NO_PROXY:foo/../../../../etc}:/mnt"]}`,
		},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, _, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false }); err == nil {
				t.Fatalf("expected resolveDevContainerConfig to reject %s", tc.name)
			}
		})
	}

	t.Run("inside-workspace relative path without leading dot is rebased and named volume preserved", func(t *testing.T) {
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"},"mounts":["sub/dir:/mnt","my-cache:/cache"],"runArgs":["-v","sub/dir:/work"]}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil || !changed {
			t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
		}
		mounts := resolved["mounts"].([]any)
		if mounts[0].(string) != subResolved+":/mnt" {
			t.Fatalf("expected sub/dir mount to rebase to %q, got %q", subResolved+":/mnt", mounts[0])
		}
		if mounts[1].(string) != "my-cache:/cache" {
			t.Fatalf("expected named volume my-cache to stay unchanged, got %q", mounts[1])
		}
		runArgs := resolved["runArgs"].([]any)
		if runArgs[1].(string) != subResolved+":/work" {
			t.Fatalf("expected runArgs -v sub/dir to rebase to %q, got %q", subResolved+":/work", runArgs[1])
		}
	})
}

func TestResolveDevContainerConfig_DefaultContextStaysDevContainerDir(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "Dockerfile"), []byte("FROM debian:bookworm-slim\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dcDirResolved := evalSymlinksBestEffort(dcDir)
	dfResolved := evalSymlinksBestEffort(filepath.Join(ws, "Dockerfile"))

	t.Run("build.dockerfile outside .devcontainer keeps build.context at .devcontainer", func(t *testing.T) {
		cfg := `{"build":{"dockerfile":"../Dockerfile"},"containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"}}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil || !changed {
			t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
		}
		buildMap := resolved["build"].(map[string]any)
		if buildMap["dockerfile"] != dfResolved || buildMap["context"] != dcDirResolved {
			t.Fatalf("expected build.dockerfile=%q build.context=%q, got dockerfile=%v context=%v", dfResolved, dcDirResolved, buildMap["dockerfile"], buildMap["context"])
		}
	})

	t.Run("top-level dockerFile outside .devcontainer keeps context at .devcontainer", func(t *testing.T) {
		cfg := `{"dockerFile":"../Dockerfile","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"}}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil || !changed {
			t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
		}
		if resolved["dockerFile"] != dfResolved || resolved["context"] != dcDirResolved {
			t.Fatalf("expected dockerFile=%q context=%q, got dockerFile=%v context=%v", dfResolved, dcDirResolved, resolved["dockerFile"], resolved["context"])
		}
	})
}

func TestSanitizeLocalEnvValue_MalformedSingleAndTripleSlashProxyFailClosed(t *testing.T) {
	cases := []string{
		"http:/user:pass@proxy:8080",
		"https:///user:pass@proxy:8080",
		"http:/alice:supersecret@127.0.0.1:7890/path",
	}
	for _, raw := range cases {
		if got := sanitizeLocalEnvValue("HTTP_PROXY", raw); got != "" {
			t.Fatalf("sanitizeLocalEnvValue(%q) = %q, want empty string (fail-closed)", raw, got)
		}
		env := sanitizeDevContainerExecEnv([]string{"HTTPS_PROXY=" + raw, "KEEP=1"})
		joined := strings.Join(env, "\n")
		if strings.Contains(joined, "pass") || strings.Contains(joined, "supersecret") || strings.Contains(joined, "HTTPS_PROXY=") {
			t.Fatalf("sanitizeDevContainerExecEnv(%q) leaked credential: %v", raw, env)
		}
		if !strings.Contains(joined, "KEEP=1") {
			t.Fatalf("expected unrelated env preserved, got %v", env)
		}
	}
}

func TestIdempotentUpAndEnsureUp_RejectPostExpansionForbiddenConfig(t *testing.T) {
	cases := []struct {
		name   string
		config string
	}{
		{
			name:   "top-level key expands to privileged",
			config: `{"image":"debian:bookworm-slim","${localEnv:NO_COLOR:privileged}":true}`,
		},
		{
			name:   "runArgs element expands to --privileged",
			config: `{"image":"debian:bookworm-slim","runArgs":["${localEnv:NO_COLOR:--privileged}"]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NO_COLOR", "")
			_ = os.Unsetenv("NO_COLOR")

			ws := t.TempDir()
			dcDir := filepath.Join(ws, ".devcontainer")
			if err := os.MkdirAll(dcDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}

			if err := ValidateDevContainerConfig(ws); err == nil {
				t.Fatalf("expected ValidateDevContainerConfig to reject %s", tc.name)
			}

			exec := NewDevContainerExecutor("devcontainer")
			exec.isRunningFn = func(context.Context, string) (bool, error) { return true, nil }
			exec.upFn = func(context.Context, string) error {
				t.Fatalf("upFn should not be called when post-expansion validation fails")
				return nil
			}

			if _, err := exec.Up(context.Background(), ws); err == nil {
				t.Fatalf("expected idempotent Up to reject %s even when container is running", tc.name)
			}
			if err := exec.EnsureUp(context.Background(), ws); err == nil {
				t.Fatalf("expected idempotent EnsureUp to reject %s even when container is running", tc.name)
			}
		})
	}
}

func TestValidateAndResolveDevContainerConfig_ShorthandMountWithEquals(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	eqDir := filepath.Join(ws, "a=b")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(eqDir, 0o755); err != nil {
		t.Fatal(err)
	}
	eqDirResolved := evalSymlinksBestEffort(eqDir)

	rejected := []struct {
		name   string
		config string
	}{
		{
			name:   "mounts shorthand outside workspace with equals",
			config: `{"image":"debian:bookworm-slim","mounts":["/tmp/a=b:/mnt"]}`,
		},
		{
			name:   "runArgs mount shorthand outside workspace with equals",
			config: `{"image":"debian:bookworm-slim","runArgs":["--mount","/tmp/a=b:/mnt"]}`,
		},
		{
			name:   "mounts relative traversal with equals",
			config: `{"image":"debian:bookworm-slim","mounts":["../a=b:/mnt"]}`,
		},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := ValidateDevContainerConfig(ws); err == nil {
				t.Fatalf("expected ValidateDevContainerConfig to reject %s", tc.name)
			}
		})
	}

	t.Run("inside-workspace relative shorthand with equals is accepted and rebased", func(t *testing.T) {
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"},"mounts":["./a=b:/data"]}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
		if err != nil || !changed {
			t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
		}
		mounts := resolved["mounts"].([]any)
		want := eqDirResolved + ":/data"
		if mounts[0].(string) != want {
			t.Fatalf("rebased shorthand mount with equals = %q, want %q", mounts[0], want)
		}
	})
}

func TestIdempotentUpAndRouterValidation_RespectEnvFilter(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")

	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `{"image":"debian:bookworm-slim","runArgs":["${localEnv:HTTPS_PROXY:--privileged}"]}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	stripHTTPSProxy := func(env []string) []string {
		out := make([]string, 0, len(env))
		for _, entry := range env {
			if strings.HasPrefix(strings.ToUpper(entry), "HTTPS_PROXY=") {
				continue
			}
			out = append(out, entry)
		}
		return out
	}

	router := NewRouter(ModeDevContainer, nil, "devcontainer")
	router.devContainer.SetEnvFilter(stripHTTPSProxy)
	router.devContainer.isRunningFn = func(context.Context, string) (bool, error) { return true, nil }
	router.devContainer.upFn = func(context.Context, string) error {
		t.Fatalf("upFn should not be called when envFiltered validation rejects config")
		return nil
	}

	if err := router.ValidateDevContainerConfig(ws); err == nil {
		t.Fatalf("expected Router.ValidateDevContainerConfig to reject config when envFilter removes HTTPS_PROXY")
	}
	if _, err := router.UpDevContainer(context.Background(), ws); err == nil {
		t.Fatalf("expected idempotent UpDevContainer to reject config when envFilter removes HTTPS_PROXY")
	}
	if err := router.devContainer.EnsureUp(context.Background(), ws); err == nil {
		t.Fatalf("expected idempotent EnsureUp to reject config when envFilter removes HTTPS_PROXY")
	}
}

func TestAllowedLocalEnvAndDevContainerEnv_RejectsSecretLCAndXDG(t *testing.T) {
	blocked := []string{"LC_PASSWORD", "LC_SESSION_COOKIE", "LC_SECRET", "XDG_SESSION_COOKIE", "XDG_ACTIVATION_TOKEN", "XDG_SSH_AUTH_SOCK"}
	for _, name := range blocked {
		if isAllowedLocalEnvRef(name) {
			t.Fatalf("expected isAllowedLocalEnvRef(%q) == false", name)
		}
		if isAllowedDevContainerEnv(name) {
			t.Fatalf("expected isAllowedDevContainerEnv(%q) == false", name)
		}
	}

	allowed := []string{"LC_ALL", "LC_CTYPE", "LC_MESSAGES", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"}
	for _, name := range allowed {
		if !isAllowedLocalEnvRef(name) {
			t.Fatalf("expected isAllowedLocalEnvRef(%q) == true", name)
		}
		if !isAllowedDevContainerEnv(name) {
			t.Fatalf("expected isAllowedDevContainerEnv(%q) == true", name)
		}
	}

	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"LC_PASSWORD", "XDG_SESSION_COOKIE"} {
		cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LEAK":"${localEnv:` + name + `}"}}`
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateDevContainerConfig(ws); err == nil {
			t.Fatalf("expected ValidateDevContainerConfig to reject ${localEnv:%s}", name)
		}
	}

	sanitized := SanitizeDevContainerEnv([]string{
		"LC_ALL=C.UTF-8",
		"LC_PASSWORD=secret",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"XDG_SESSION_COOKIE=cookie",
	})
	kept := make(map[string]bool, len(sanitized))
	for _, entry := range sanitized {
		if k, _, ok := strings.Cut(entry, "="); ok {
			kept[k] = true
		}
	}
	if !kept["LC_ALL"] || !kept["XDG_RUNTIME_DIR"] {
		t.Fatalf("expected SanitizeDevContainerEnv to keep LC_ALL and XDG_RUNTIME_DIR, got %v", sanitized)
	}
	if kept["LC_PASSWORD"] || kept["XDG_SESSION_COOKIE"] {
		t.Fatalf("expected SanitizeDevContainerEnv to drop LC_PASSWORD and XDG_SESSION_COOKIE, got %v", sanitized)
	}
}

func TestResolveMountHostPath_AbsolutePathInsideDollarWorkspace(t *testing.T) {
	parent := t.TempDir()
	ws := filepath.Join(parent, "repo$with$dollar")
	dcDir := filepath.Join(ws, ".devcontainer")
	subDir := filepath.Join(ws, "sub")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	subResolved := evalSymlinksBestEffort(subDir)

	// Absolute in-workspace bind mount path whose '$' comes solely from workspace root must pass.
	cfg := `{"image":"debian:bookworm-slim","mounts":["type=bind,source=` + subResolved + `,target=/mnt"]}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDevContainerConfig(ws); err != nil {
		t.Fatalf("expected absolute bind source inside '$'-named workspace to pass, got %v", err)
	}

	// Dynamic env-var syntax in mount source must still be rejected.
	for _, bad := range []string{`{"image":"debian:bookworm-slim","mounts":["$HOME/sub:/mnt"]}`, `{"image":"debian:bookworm-slim","mounts":["/tmp/$USER/sub:/mnt"]}`} {
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateDevContainerConfig(ws); err == nil {
			t.Fatalf("expected dynamic env-var mount %s to be rejected", bad)
		}
	}
}

func TestNormalizeOverrideMountPaths_RunArgsMountShorthandWithEquals(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	eqDir := filepath.Join(ws, "a=b")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(eqDir, 0o755); err != nil {
		t.Fatal(err)
	}
	eqDirResolved := evalSymlinksBestEffort(eqDir)

	cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"},"runArgs":["--mount","./a=b:/mnt"]}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	resolved, changed, err := resolveDevContainerConfig(ws, func(string) (string, bool) { return "", false })
	if err != nil || !changed {
		t.Fatalf("resolveDevContainerConfig = (%v, %v), want changed=true err=nil", changed, err)
	}
	runArgs := resolved["runArgs"].([]any)
	want := eqDirResolved + ":/mnt"
	if runArgs[1].(string) != want {
		t.Fatalf("expected runArgs --mount shorthand to rebase to %q, got %q", want, runArgs[1])
	}
}
