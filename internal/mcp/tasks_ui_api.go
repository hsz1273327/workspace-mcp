package mcp

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func (h *tasksUIHandler) handleAPIList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authz.AuthorizeTool(r.Context(), "bg_task") {
		writeJSONError(w, http.StatusForbidden, "client is not permitted to list background tasks")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	all := h.deps.Tasks.ListBG()
	visible := make([]task.BGTaskInfo, 0, len(all))
	for _, info := range all {
		if !taskVisibleToClientInfo(r.Context(), h.authz, info) {
			continue
		}
		visible = append(visible, info)
	}
	// Sort: active (running/queued) first (newest started first), then finished (newest finished first).
	sort.Slice(visible, func(i, j int) bool {
		iRun := task.IsActiveBGStatus(visible[i].Status)
		jRun := task.IsActiveBGStatus(visible[j].Status)
		if iRun != jRun {
			return iRun
		}
		ti := visible[i].StartedAt
		if !iRun && visible[i].FinishedAt != nil {
			ti = *visible[i].FinishedAt
		}
		tj := visible[j].StartedAt
		if !jRun && visible[j].FinishedAt != nil {
			tj = *visible[j].FinishedAt
		}
		return ti.After(tj)
	})

	canKill := h.authz.AuthorizeTool(r.Context(), "bg_task") && h.authz.AuthorizeBuiltinWrite(r.Context())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"tasks":         visible,
		"retention":     h.retentionStr,
		"notifications": configuredNotifications(h.deps.Config),
		"can_kill":      canKill,
		"server_time":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *tasksUIHandler) handleAPITask(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	apiPrefix := h.basePath + "/api/"
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, apiPrefix), "/")
	if rest == "" {
		writeJSONError(w, http.StatusNotFound, "task id required")
		return
	}
	isKill := false
	taskID := rest
	if strings.HasSuffix(rest, "/kill") {
		isKill = true
		taskID = strings.TrimSuffix(rest, "/kill")
	}
	if taskID == "" || strings.Contains(taskID, "/") {
		writeJSONError(w, http.StatusNotFound, "invalid task path")
		return
	}
	if isKill {
		h.handleAPITaskKill(w, r, taskID)
		return
	}
	h.handleAPITaskOutput(w, r, taskID)
}

func (h *tasksUIHandler) handleAPITaskKill(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authz.AuthorizeTool(r.Context(), "bg_task") || !h.authz.AuthorizeBuiltinWrite(r.Context()) {
		writeJSONError(w, http.StatusForbidden, "client is not permitted to kill background tasks")
		return
	}
	killed, killErr := h.deps.Tasks.KillBGAuthorizedInfo(taskID, func(info task.BGTaskInfo) error {
		if !taskVisibleToClientInfo(r.Context(), h.authz, info) {
			return errTasksUIAccessDenied
		}
		return nil
	})
	if killErr != nil {
		//Why: Return uniform 404 for both out-of-scope and nonexistent tasks
		// (matching GET /tasks/api/<id>) so project-restricted write clients
		// cannot probe whether arbitrary sequential task IDs exist.
		if errors.Is(killErr, errTasksUIAccessDenied) || errors.Is(killErr, task.ErrTaskNotFound) {
			writeJSONError(w, http.StatusNotFound, "task not found")
			return
		}
		slog.Warn("tasks_ui: failed to kill background task", "task_id", taskID, "error", killErr)
		writeJSONError(w, http.StatusInternalServerError, "failed to kill task")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"task": killed})
}

func (h *tasksUIHandler) handleAPITaskOutput(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authz.AuthorizeTool(r.Context(), "bg_task") {
		writeJSONError(w, http.StatusForbidden, "client is not permitted to inspect background task output")
		return
	}
	//Why: Authorize owning project BEFORE reading/copying task output and return a
	// uniform 404 for both nonexistent and out-of-scope tasks so project-restricted
	// clients cannot probe whether an arbitrary task ID exists.
	pollRes, err := tailBGAuthorizedFn(h.deps.Tasks, taskID, tasksOutputMaxBytes, func(info task.BGTaskInfo) error {
		if !taskVisibleToClientInfo(r.Context(), h.authz, info) {
			return errTasksUIAccessDenied
		}
		return nil
	})
	if err != nil {
		//Why: Only map missing or unauthorized tasks to 404; surface unexpected
		// backend errors as 500 (matching POST /tasks/api/<id>/kill) instead of masking them.
		if errors.Is(err, errTasksUIAccessDenied) || errors.Is(err, task.ErrTaskNotFound) {
			writeJSONError(w, http.StatusNotFound, "task not found")
			return
		}
		slog.Warn("tasks_ui: failed to read background task output", "task_id", taskID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to read task output")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"task": pollRes.Task,
		//Why: Strip ANSI CSI/OSC escapes and stray C0/DEL control bytes consistently with
		// handleBGTaskWait so web dashboard and API consumers receive clean plain text.
		"output":     security.CleanTerminalOutput(pollRes.Output),
		"session_id": pollRes.Task.SessionID,
		"truncated":  pollRes.Truncated,
	})
}
