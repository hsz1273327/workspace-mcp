package task

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

// ReadContainerFile extracts a bounded regular file from inside the Dev Container associated
// with workDir (e.g. /tmp/demo.mp3) without modifying .devcontainer/devcontainer.json.
func (m *Manager) ReadContainerFile(ctx context.Context, workDir, containerPath string, maxBytes int64) ([]byte, error) {
	resolved, err := m.guard.ResolveDir(workDir)
	if err != nil {
		return nil, err
	}
	proj := m.guard.ProjectID(resolved)
	if proj == "" {
		return nil, errors.New("work_dir must point to a repository directory")
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	releaseSync, err := m.beginSyncActivity(repoRoot)
	if err != nil {
		return nil, err
	}
	defer releaseSync()

	effTimeout := clampTimeout(0, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	if effTimeout <= 0 {
		effTimeout = 30 * time.Second
	}
	//Why: Derive a bounded, shutdown-cancelable context registered with Manager.CancelActiveRuns
	// so a slow or hung Dev Container startup/exec cannot stall Manager.Drain until drain timeout.
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()
	unregisterCancel := m.registerSyncCancel(cancel)
	defer unregisterCancel()

	if !m.router.IsDevContainerTracked(repoRoot) {
		releaseLifecycle, lcErr := m.acquireImplicitLifecycle(repoRoot, 1, 0, "")
		if lcErr != nil {
			return nil, lcErr
		}
		defer releaseLifecycle()
	}
	return m.router.ReadContainerFile(execCtx, proj, repoRoot, containerPath, maxBytes)
}
