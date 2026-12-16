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
			name: "securityOpt default synthesizes label=disable",
			cfg:  `{"image":"debian:bookworm-slim","securityOpt":["${localEnv:NO_COLOR:label=disable}"]}`,
		},
		{
			name: "mounts default synthesizes host /etc bind mount",
			cfg:  `{"image":"debian:bookworm-slim","mounts":["${localEnv:NO_COLOR:type=bind,source=/etc,target=/mnt}"]}`,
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

	// Without localEnv placeholders, no --override-config should be passed.
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd2, cleanup2, err := executor.PrepareLifecycleCommandWithCleanup(context.Background(), ws, false)
	if err != nil {
		t.Fatalf("PrepareLifecycleCommandWithCleanup (no localEnv): %v", err)
	}
	defer cleanup2()
	if strings.Contains(strings.Join(cmd2.Args, " "), "--override-config") {
		t.Fatalf("did not expect --override-config when no localEnv is present, got %v", cmd2.Args)
	}
}
