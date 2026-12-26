package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

const (
	maxReviewHTTPBodyBytes           = 64 * 1024 // 64 KiB; requests pass repo/branch metadata, never raw diffs
	defaultReviewHTTPMaxConcurrent   = 2
	defaultReviewHTTPRateLimitPerMin = 10
	reviewHTTPRateWindow             = time.Minute
	maxReviewHTTPRateTrackedIPs      = 1024
)

type reviewHTTPRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string][]time.Time
}

func newReviewHTTPRateLimiter(limit int, window time.Duration) *reviewHTTPRateLimiter {
	return &reviewHTTPRateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string][]time.Time),
	}
}

func (rl *reviewHTTPRateLimiter) Allow(ip string, now time.Time) bool {
	if rl == nil || rl.limit <= 0 {
		return true
	}
	cutoff := now.Add(-rl.window)
	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Prune expired buckets when map grows large.
	if len(rl.entries) >= maxReviewHTTPRateTrackedIPs {
		for k, ts := range rl.entries {
			kept := ts[:0]
			for _, t := range ts {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(rl.entries, k)
			} else {
				rl.entries[k] = kept
			}
		}
		if _, exists := rl.entries[ip]; !exists && len(rl.entries) >= maxReviewHTTPRateTrackedIPs {
			evictReviewOldestBucket(rl.entries)
		}
	}

	hist := rl.entries[ip]
	kept := hist[:0]
	for _, t := range hist {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.limit {
		rl.entries[ip] = kept
		return false
	}
	kept = append(kept, now)
	rl.entries[ip] = kept
	return true
}

// evictReviewOldestBucket deletes the single bucket whose most recent request is
// oldest, so spoofed/many-IP traffic cannot permanently 429 new legitimate IPs.
func evictReviewOldestBucket(entries map[string][]time.Time) {
	var oldestIP string
	var oldestTime time.Time
	first := true
	for ip, list := range entries {
		var latest time.Time
		if len(list) > 0 {
			latest = list[len(list)-1]
		}
		if first || latest.Before(oldestTime) {
			oldestIP = ip
			oldestTime = latest
			first = false
		}
	}
	if !first {
		delete(entries, oldestIP)
	}
}

// ReviewCodeInput is the input schema for the dedicated read-only review_code MCP tool.

func NewReviewHTTPHandler(deps Dependencies) (http.Handler, error) {
	if deps.Plan != nil {
		deps.Config = deps.Plan.Config()
	}
	if deps.Config == nil || deps.Subagent == nil || deps.Workspace == nil || deps.Tasks == nil {
		return nil, errors.New("config, subagent engine, workspace service, and task manager are required for review HTTP API")
	}
	tokenEnv := strings.TrimSpace(deps.Config.Sideload.Subagent.ReviewHTTP.BearerTokenEnv)
	expectedToken := strings.TrimSpace(os.Getenv(tokenEnv))
	if expectedToken == "" {
		return nil, fmt.Errorf("subagent.review_http.bearer_token_env %q is not set or empty", tokenEnv)
	}
	expectedHash := sha256.Sum256([]byte(expectedToken))

	ipResolver, err := security.NewClientIPResolver(deps.Config.Server.TrustedProxies, deps.Config.Server.ClientIPHeader)
	if err != nil {
		return nil, fmt.Errorf("review HTTP client IP resolver: %w", err)
	}
	maxConcurrent := deps.Config.Sideload.Subagent.ReviewHTTP.MaxConcurrent
	if maxConcurrent <= 0 {
		maxConcurrent = defaultReviewHTTPMaxConcurrent
	}
	rateLimit := deps.Config.Sideload.Subagent.ReviewHTTP.RateLimitPerMin
	if rateLimit <= 0 {
		rateLimit = defaultReviewHTTPRateLimitPerMin
	}
	sem := make(chan struct{}, maxConcurrent)
	limiter := newReviewHTTPRateLimiter(rateLimit, reviewHTTPRateWindow)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed; use POST")
			return
		}

		// Enforce per-IP rate limiting BEFORE Bearer token authentication so
		// unauthenticated brute-force probes are throttled immediately.
		clientIP := ipResolver.ClientIP(r)
		if !limiter.Allow(clientIP, time.Now()) {
			w.Header().Set("Retry-After", "60")
			writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded for review endpoint")
			return
		}

		// Constant-time Bearer authentication
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		const bearerPrefix = "Bearer "
		if len(authHeader) <= len(bearerPrefix) || !strings.EqualFold(authHeader[:len(bearerPrefix)], bearerPrefix) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="workspace-mcp-review"`)
			writeJSONError(w, http.StatusUnauthorized, "missing or invalid Authorization Bearer token")
			return
		}
		providedHash := sha256.Sum256([]byte(strings.TrimSpace(authHeader[len(bearerPrefix):])))
		if subtle.ConstantTimeCompare(providedHash[:], expectedHash[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="workspace-mcp-review"`)
			writeJSONError(w, http.StatusUnauthorized, "invalid Bearer token")
			return
		}

		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			if fn := reviewHTTPOnSlotAcquired; fn != nil {
				fn()
			}
		default:
			w.Header().Set("Retry-After", "10")
			writeJSONError(w, http.StatusServiceUnavailable, "maximum concurrent review requests reached; try again later")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxReviewHTTPBodyBytes)
		var req ReviewHTTPRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds maximum allowed size")
				return
			}
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON request body: %v", err))
			return
		}
		// Reject trailing garbage after the JSON object
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSONError(w, http.StatusBadRequest, "request body must contain a single JSON object")
			return
		}

		projectID, repoRoot, statusCode, err := resolveOrCloneReviewRepo(r.Context(), deps, req)
		if err != nil {
			publicMsg := "failed to resolve repository for review"
			if statusCode == http.StatusBadRequest {
				publicMsg = "invalid review request"
			}
			writeReviewError(w, deps, statusCode, publicMsg, err)
			return
		}

		shouldFetch := true
		if req.Fetch != nil {
			shouldFetch = *req.Fetch
		} else if strings.TrimSpace(req.BaseRef) == "" && strings.TrimSpace(req.HeadRef) == "" {
			shouldFetch = false
		}
		//Why: Hold the exclusive repo write lock during PrepareReview; downgrade to a
		// non-exclusive read slot across RunReview only when PrepareReview created an
		// isolated worktree, keeping the exclusive lock for live working-tree reviews.
		downgradeToRead, releaseAll, lockErr := deps.Tasks.BeginRepoWriteActivityWithHandoff(r.Context(), projectID)
		if lockErr != nil {
			writeReviewError(w, deps, http.StatusConflict, "repository is busy with a scoped dispatch or lifecycle operation", lockErr)
			return
		}
		defer releaseAll()

		var regWT func(string) func()
		if deps.Tasks != nil {
			regWT = deps.Tasks.RegisterActiveReviewWorktree
		}
		prepReview, err := deps.Subagent.PrepareReview(r.Context(), subagent.ReviewPrepareOptions{
			Mode:              req.Mode,
			Project:           projectID,
			RepoRoot:          repoRoot,
			BaseRef:           req.BaseRef,
			HeadRef:           req.HeadRef,
			Paths:             req.Paths,
			ExcludePaths:      req.ExcludePaths,
			ExcludeCategories: req.ExcludeCategories,
			MinSeverity:       req.MinSeverity,
			Focus:             req.Focus,
			Fetch:             shouldFetch,
			Git:               deps.Tasks,
			RegisterWorktree:  regWT,
		})
		if err != nil {
			writeReviewError(w, deps, http.StatusBadRequest, "failed to prepare review for the requested repository and refs", err)
			return
		}
		defer prepReview.Cleanup()
		//Why: Only downgrade when reviewing an isolated worktree; non-isolated live-tree
		// reviews must keep the exclusive repo write lock held until deferred releaseAll().
		if prepReview.Isolated {
			downgradeToRead()
		}

		timeout, err := parseOptionalTimeoutSec("timeout_sec", req.TimeoutSec)
		if err != nil {
			writeReviewError(w, deps, http.StatusBadRequest, "invalid timeout_sec", err)
			return
		}
		effDeadline := timeout
		if effDeadline <= 0 {
			effDeadline = deps.Config.Sideload.Subagent.DefaultTimeout.Duration
		}
		if maxT := deps.Config.Sideload.Subagent.MaxTimeout.Duration; maxT > 0 && effDeadline > maxT {
			effDeadline = maxT
		}
		if effDeadline > 0 {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(effDeadline + 15*time.Second))
		}
		res, err := deps.Subagent.RunReview(r.Context(), prepReview, req.Model, req.Provider, timeout)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				//Why: Surface pre-start/prepare context deadlines as 504 Gateway Timeout
				// consistently with res.TimedOut so CI callers never see a misleading 500.
				writeReviewError(w, deps, http.StatusGatewayTimeout, "review execution timed out", err)
				return
			}
			writeReviewError(w, deps, http.StatusInternalServerError, "review execution failed", err)
			return
		}
		if res == nil {
			writeReviewError(w, deps, http.StatusBadGateway, "review execution failed", errors.New("subagent returned empty review result"))
			return
		}
		if res.TimedOut {
			//Why: Engine.Run surfaces timeouts via TimedOut=true with err==nil; return 504 so
			// HTTP/CI callers never mistake a timed-out review for a clean pass.
			detail := strings.TrimSpace(res.ErrorMessage)
			if detail == "" {
				detail = "subagent review timed out"
			}
			writeReviewError(w, deps, http.StatusGatewayTimeout, "review execution timed out", errors.New(detail))
			return
		}
		if strings.EqualFold(strings.TrimSpace(res.StopReason), "error") || res.ExitCode != 0 {
			//Why: Subagent CLIs can exit 0 with StopReason "error" or exit non-zero with err==nil;
			// return 502 so HTTP/CI callers never mistake an aborted run for a clean pass.
			detail := strings.TrimSpace(res.ErrorMessage)
			if detail == "" {
				if res.ExitCode != 0 {
					detail = fmt.Sprintf("subagent exited with code %d", res.ExitCode)
				} else {
					detail = "subagent stopped with reason: error"
				}
			}
			writeReviewError(w, deps, http.StatusBadGateway, "review execution aborted", errors.New(detail))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(res)
	}), nil
}

func resolveOrCloneReviewRepo(ctx context.Context, deps Dependencies, req ReviewHTTPRequest) (string, string, int, error) {
	project := strings.TrimSpace(req.Project)
	repoURL := strings.TrimSpace(req.RepoURL)
	if project == "" && repoURL == "" {
		return "", "", http.StatusBadRequest, errors.New("either project or repo_url is required")
	}

	if project != "" {
		projectID, repoRoot, err := deps.Workspace.ResolveRepoRoot(project)
		if err == nil {
			if repoURL != "" {
				urlProj, urlErr := task.ResolveCloneProjectID(cloneOptionsFromConfig(deps.Config, task.CloneRepoOptions{
					URL: repoURL,
				}))
				if urlErr != nil {
					return "", "", http.StatusBadRequest, urlErr
				}
				if urlProj != projectID {
					return "", "", http.StatusBadRequest, fmt.Errorf("project %q does not match repo_url target %q", projectID, urlProj)
				}
			}
			if _, statErr := os.Stat(repoRoot); statErr == nil {
				return projectID, repoRoot, http.StatusOK, nil
			}
			// Not cloned yet: if repo_url is supplied (or canonical host/owner/repo can be cloned), clone below.
			if repoURL == "" {
				parts := strings.Split(projectID, "/")
				if len(parts) == 3 {
					repoURL = "https://" + projectID + ".git"
				}
			}
		} else {
			return "", "", http.StatusForbidden, err
		}
	}

	cloneOpts := cloneOptionsFromConfig(deps.Config, task.CloneRepoOptions{
		URL: repoURL,
	})
	targetProj, err := task.ResolveCloneProjectID(cloneOpts)
	if err != nil {
		return "", "", http.StatusBadRequest, err
	}
	if !deps.Workspace.IsProjectAllowed(targetProj) {
		return "", "", http.StatusForbidden, fmt.Errorf("project %q is not in allowed_projects", targetProj)
	}

	// If already cloned locally, reuse it directly.
	if existingID, existingRoot, resErr := deps.Workspace.ResolveRepoRoot(targetProj); resErr == nil {
		if _, statErr := os.Stat(existingRoot); statErr == nil {
			return existingID, existingRoot, http.StatusOK, nil
		}
	}

	cloneRes, err := deps.Tasks.CloneRepoWithOptions(ctx, cloneOpts)
	if err != nil {
		return "", "", http.StatusBadGateway, fmt.Errorf("clone repository %q for review: %w", targetProj, err)
	}
	if cloneRes.ExitCode != 0 || cloneRes.TimedOut {
		return "", "", http.StatusBadGateway, fmt.Errorf("clone repository %q failed (exit=%d): %s", targetProj, cloneRes.ExitCode, cloneRes.Output)
	}
	return cloneRes.Project, cloneRes.WorkDir, http.StatusOK, nil
}

func writeReviewError(w http.ResponseWriter, deps Dependencies, status int, publicMsg string, err error) {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	// Keep absolute paths, git stderr, and other internal details in server logs only.
	logger.Error("review HTTP request failed", "status", status, "error", err)
	writeJSONError(w, status, publicMsg)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
