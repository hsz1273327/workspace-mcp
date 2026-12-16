package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRunArgs_ShortFlagClusters_R14(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatalf("mkdir .devcontainer: %v", err)
	}
	subDir := filepath.Join(ws, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}

	writeCfg := func(t *testing.T, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(body), 0o644); err != nil {
			t.Fatalf("write devcontainer.json: %v", err)
		}
	}

	blocked := []struct {
		name string
		cfg  string
	}{
		{"clustered -dv host root", `{"image":"debian:bookworm-slim","runArgs":["-dv","/:/host"]}`},
		{"clustered -iv= host etc", `{"image":"debian:bookworm-slim","runArgs":["-iv=/etc:/mnt"]}`},
		{"clustered -dv attached", `{"image":"debian:bookworm-slim","runArgs":["-dv/:/host"]}`},
		{"clustered -itdv docker sock", `{"image":"debian:bookworm-slim","runArgs":["-itdv","/var/run/docker.sock:/sock"]}`},
		{"unknown short flag cluster", `{"image":"debian:bookworm-slim","runArgs":["-xv","/:/host"]}`},
		{"unknown single short flag", `{"image":"debian:bookworm-slim","runArgs":["-z"]}`},
	}
	for _, tc := range blocked {
		t.Run("block_"+tc.name, func(t *testing.T) {
			writeCfg(t, tc.cfg)
			if err := ValidateDevContainerConfig(ws); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	allowed := []struct {
		name string
		cfg  string
	}{
		{"safe boolean cluster -it", `{"image":"debian:bookworm-slim","runArgs":["-it"]}`},
		{"safe clustered -de separate val", `{"image":"debian:bookworm-slim","runArgs":["-de","FOO=bar"]}`},
		{"safe clustered -de attached val with v", `{"image":"debian:bookworm-slim","runArgs":["-deFOO=v:/:/host"]}`},
		{"safe clustered -dv inside workspace", `{"image":"debian:bookworm-slim","runArgs":["-dv","` + subDir + `:/data"]}`},
		{"safe clustered -dv named volume", `{"image":"debian:bookworm-slim","runArgs":["-dv","myvol:/data"]}`},
	}
	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			writeCfg(t, tc.cfg)
			if err := ValidateDevContainerConfig(ws); err != nil {
				t.Fatalf("expected %s to be allowed, got: %v", tc.name, err)
			}
		})
	}
}

func TestDevContainerExecutor_CustomEnvFilterAppliedEverywhere_R14(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatalf("mkdir .devcontainer: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatalf("write devcontainer.json: %v", err)
	}

	envDumpFile := filepath.Join(t.TempDir(), "env.dump")
	stubCLI := filepath.Join(t.TempDir(), "fake-devcontainer")
	script := "#!/bin/sh\nenv > \"" + envDumpFile + "\"\nif [ \"$1\" = \"exec\" ]; then printf 'hello-from-container'; fi\nexit 0\n"
	if err := os.WriteFile(stubCLI, []byte(script), 0o755); err != nil {
		t.Fatalf("write stub cli: %v", err)
	}

	t.Setenv("ADMIN_PASS", "super-secret-admin")
	t.Setenv("RCLONE_AUTH", "super-secret-rclone")
	t.Setenv("LANG", "C.UTF-8")

	router := NewRouter(ModeDevContainer, nil, stubCLI)
	router.SetEnvFilter(func(env []string) []string {
		out := make([]string, 0, len(env))
		for _, kv := range env {
			if strings.HasPrefix(kv, "ADMIN_PASS=") || strings.HasPrefix(kv, "RCLONE_AUTH=") {
				continue
			}
			out = append(out, kv)
		}
		return out
	})
	router.devContainer.isRunningFn = func(context.Context, string) (bool, error) { return false, nil }

	assertEnvClean := func(t *testing.T, label string, env []string) {
		t.Helper()
		joined := strings.Join(env, "\n")
		if strings.Contains(joined, "super-secret-admin") || strings.Contains(joined, "ADMIN_PASS=") {
			t.Fatalf("%s leaked ADMIN_PASS", label)
		}
		if strings.Contains(joined, "super-secret-rclone") || strings.Contains(joined, "RCLONE_AUTH=") {
			t.Fatalf("%s leaked RCLONE_AUTH", label)
		}
		if !strings.Contains(joined, "LANG=C.UTF-8") {
			t.Fatalf("%s unexpectedly stripped allowlisted LANG", label)
		}
	}

	// 1. PrepareLifecycleCommandWithCleanup
	lifeCmd, cleanup, err := router.devContainer.PrepareLifecycleCommandWithCleanup(context.Background(), ws, false)
	if err != nil {
		t.Fatalf("PrepareLifecycleCommandWithCleanup: %v", err)
	}
	defer cleanup()
	assertEnvClean(t, "PrepareLifecycleCommandWithCleanup", lifeCmd.Env)

	// 2. Up (executes runDevContainerUp)
	if _, err := router.devContainer.Up(context.Background(), ws); err != nil {
		t.Fatalf("Up: %v", err)
	}
	dumped, err := os.ReadFile(envDumpFile)
	if err != nil {
		t.Fatalf("read env dump after Up: %v", err)
	}
	assertEnvClean(t, "Up", strings.Split(string(dumped), "\n"))

	// 3. Rebuild (executes runDevContainerRebuild)
	if err := router.devContainer.Rebuild(context.Background(), ws); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	dumped, err = os.ReadFile(envDumpFile)
	if err != nil {
		t.Fatalf("read env dump after Rebuild: %v", err)
	}
	assertEnvClean(t, "Rebuild", strings.Split(string(dumped), "\n"))

	// 4. PrepareCommand (devcontainer exec)
	router.devContainer.isRunningFn = func(context.Context, string) (bool, error) { return true, nil }
	execCmd, err := router.devContainer.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: ws,
		WorkDir:  ws,
		Command:  "echo",
		Args:     []string{"ok"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	assertEnvClean(t, "PrepareCommand", execCmd.Env)

	// 5. ReadFile (preview.go)
	data, err := router.devContainer.ReadFile(context.Background(), ws, "/tmp/demo.txt", 1024)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != "hello-from-container" {
		t.Fatalf("unexpected ReadFile output %q", string(data))
	}
	dumped, err = os.ReadFile(envDumpFile)
	if err != nil {
		t.Fatalf("read env dump after ReadFile: %v", err)
	}
	assertEnvClean(t, "ReadFile", strings.Split(string(dumped), "\n"))
}
