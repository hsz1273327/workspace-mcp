# workspace-mcp

**English** | [简体中文](README.zh-CN.md)

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

A self-hosted control-plane Model Context Protocol (MCP) server written in Go for remote workspace engineering. Ships with a **zero-third-party built-in OAuth 2.0 Authorization Server** enabled by default, plus optional integration with external OIDC/OAuth IdPs or Cloudflare Access.

## Core Capabilities

- **Secure-by-Default Built-In OAuth 2.0 (Zero Third-Party Dependencies)**: Exposing a personal machine to the public internet requires authentication out of the box—`auth.local_dev_bypass` defaults to `false`, `auth.mode` defaults to `"oauth"`, and `auth.oauth.provider` defaults to `"builtin"`. `workspace-mcp` serves `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` (RFC 8414), `/oauth/authorize` (mandatory PKCE `S256`, multi-client `clients` map with per-client secrets, exact `allowed_redirect_uris` / trusted `allowed_redirect_uri_prefixes` with traversal guards, per-client `client_id` audit/usage logs, CSRF + per-IP brute-force rate limiting), and `/oauth/token` (HS256 JWTs + refresh token rotation), so remote clients like Gemini Web or ChatGPT connect directly with zero external IdP accounts. Skipping auth (`local_dev_bypass: true`) is strictly an explicit opt-in restricted to loopback addresses. External third-party IdPs (`provider: "external"`, supporting both JWKS RS256/ES256 JWTs and Google OAuth `ya29.xxx` opaque tokens) and Cloudflare Access (`mode: "cloudflare_access"` or `"both"`) are also supported.
- **Canonical `<host>/<owner>/<repo>` Layout, Dot-Free Aliases & Atomic `apply_patch`**: Organizes all repositories under `<workspace.root>/<host>/<owner>/<repo>` (for example, `github.com/example-org/demo` and `gitea.example.com/team/demo`) and exposes deterministic dot-free workspace aliases (`ws_<repo>_<hash>`) so remote MCP hosts do not trigger URL/domain filters; supports zero-touch remote onboarding via structured URL-free `git_workflow(action=clone|fetch|pull|push)` (with `background: true` for large repos) and pure-Go in-process atomic multi-file editing via `apply_patch` (`PathGuard` + `os.OpenRoot`, exact context verification, `dry_run` preview, and `.git/` / symlink escape protection).
- **Decoupled Control Plane & Runtime**: Mounts a single parent workspaces directory and reuses project-level `.devcontainer/devcontainer.json` on demand (`devcontainer up` / `devcontainer exec`) for `run_bash`/`start_bg`, with anti-downgrade protection in `auto` mode (refusing silent fallback to control-plane direct execution if `.devcontainer/devcontainer.json` is removed), while confining all control-plane `DirectExecutor` commands (`run_python` and direct-mode `run_bash`/`start_bg`) with a default-enabled Linux Landlock LSM sandbox (filesystem isolation, automatic ABI v6 signal & abstract Unix socket scoping on Linux >= 6.12, and optional ABI v4+ outbound TCP blocking via `execution.sandbox.block_tcp: true`; opt-out via `execution.sandbox.mode: "off"`) and `git_workflow` / `forge_workflow` on the control plane outside DevContainers; supports `devcontainer_control` (`status`/`up`/`rebuild`/`stop`, with `background: true` for async image pulls/builds), idle container reclamation (default `2h`, min `1h`), in-container orphan process cleanup, and a built-in isolated DinD sidecar Compose stack. Keep the user UID/GID aligned across the host workspace, the control-plane container (default `1000:1000`), and project DevContainer images (typically `1000:1000` across all three, or set `"updateRemoteUserUID": true` in `.devcontainer/devcontainer.json`); mismatched non-root UIDs can cause permission-denied errors when modifying or creating files across the control plane and DevContainer.
- **Multimodal Visual & Audio Inspection (`read_media`) + Optional Shared Assets Space (`shared_assets`)**: Always-registered `read_media` auto-detects raster images (`ImageContent`, PNG/JPEG/WebP/GIF up to 5 MiB) and audio (`AudioContent`, WAV/MP3/OGG/FLAC/M4A/AAC/WebM up to 5 MiB) via magic bytes and supports both workspace paths and DevContainer-internal paths (such as `/tmp/shot.png` or `/tmp/demo.mp3`) for closed-loop AI self-inspection without polluting Git; optionally configure `sideload.assets.inbox_dir` and/or `sideload.assets.outbox_dir` (and `sideload.assets.sync_url` / `sideload.assets.outbox_sync_url`) to conditionally register the unified `shared_assets(action="list" | "import" | "export" | "sync", ...)` tool backed by a decoupled, cloud-provider-agnostic `rclone rcd` sidecar (`--profile assets-sync`) without bundling cloud CLIs or OAuth tokens into `workspace-mcp`. Write actions (`import`, `sync` inbox) require write capability, while shared-space write actions (`export`, `sync` outbox) are RBAC default-deny unless `allow_shared_space_write: true`, with a unified `outbox/<rel>` read view in `list`/`import` for zero-round-trip cross-repo artifact transfers.
- **Pluggable Ephemeral Preview Links (`create_preview_link`)**: Optionally pair `workspace-mcp` with a lightweight Valkey/Redis sidecar (`--profile preview`, configured with `preview.redis_url` + `--maxmemory` + `allkeys-lru`) to conditionally expose `create_preview_link`. Agents can extract single evaluation artifacts or up to 20 artifacts (`items`) for a zero-CDN side-by-side comparison gallery (images, audio, video, PDF, logs) directly from workspace files or a DevContainer's `/tmp` (without modifying `.devcontainer/devcontainer.json`) and return short-lived HMAC-SHA256 signed HTTPS URLs with native HTTP `Range` streaming and strict anti-XSS headers—keeping Git repos and shared cloud folders clean, while single-machine deployments remain 100% zero-dependency when unconfigured.
- **Sideloaded Subagent (`pi`) for Code Review & Async Task Dispatch (`review_code`, `dispatch_subagent`, optional `POST /v1/review`)**: Optionally enable `sideload.subagent.enabled: true` to sideload the [`pi`](https://github.com/earendil-works/pi) coding agent (in DinD-managed `docker` mode or host `direct` mode) without bundling it into the base image. Exposes two RBAC-gated MCP tools—read-only `review_code` (`allow_subagent_review`, supporting `diff` mode with `--name-status`/`--stat` summaries plus bounded unified diff hunks configurable via `sideload.subagent.review_max_diff_bytes` [default 64 KiB, max 512 KiB], `full` repository audit mode, `security` audit mode (built-in prompt suppressing non-security style Nits), and `arch` architecture/trade-off review mode (built-in prompt), plus optional `exclude_paths` (applied to both git inventory/diff collection and prompt suppression), `exclude_categories`, `min_severity`, and `serial_modules` (deterministic module-directory serial sharding for `full`/`diff`/`security`/`arch` modes with per-shard `timeout_sec` scaled by shard count up to `execution.max_bg_timeout`, producing a single aggregated report/notification) filters in isolated detached git worktrees with configurable `diff`/`full` review prompts) and pure-async write-capable `dispatch_subagent` (`allow_subagent_dispatch`, supporting `title`, `session_id` resume, `sideload.subagent.roles` multi-role heterogeneous model routing with 3-layer hard write-scope enforcement and automatic baseline-snapshot rollback on out-of-scope edits, optional `sideload.subagent.dispatch_exec_mode_prefer: "devcontainer"` control-plane DevContainer execution bridge with zero credential leakage and fail-closed safety, and structured completion summaries appended to `bg_task(action="wait")` and completion email notifications)—plus an optional CI-facing `POST /v1/review` HTTP endpoint (default `false`, constant-time Bearer token) while never exposing task-dispatch over HTTP.
- **Configuration Over Code**: All path mappings, host aliases, runtime routing policies, timeout/resource limits, asset inbox settings, email notifications, and authentication settings are injected via external YAML/JSON configuration and environment variables. Only sanitized templates (`config.example.yaml`, `docker-compose.example.yml`, `.env.example`) are committed.
- **Security Boundaries**: Enforces `server.allowed_hosts` Host-header protection across all routes and supports `server.trusted_proxies` / `server.client_ip_header` (e.g., `CF-Connecting-IP`) for accurate per-client login rate limiting behind reverse proxies, enforces >= 32-byte built-in OAuth signing secrets, per-request CSP nonces + CSRF protection on `/tasks`, and concurrency/rate caps on `POST /v1/review`; confines all file and working-directory operations to configured workspace roots and allowlists; replaces free-form CLI execution with two strongly-typed, repository-locked control-plane workflow tools: `git_workflow` (`status`, `clone`, `diff`, `log`, `show`, `branch_*`, `switch`, `add`, `commit` with optional `execution.control_cli.git_commit_policy`, `restore`, `reset` soft/mixed only, `stash`, `merge`, `cherry_pick`, `revert`, `tag_*`, `rm`, `mv`, `fetch`, `pull --no-rebase`, `push` to `origin` without `--force`; permanently banning `git rebase`) and `forge_workflow` (`list_milestones`, `list_issues`, `create_milestone`, `create_issue`, tiered-evidence `check_item`, `verify_gate`, bilingual `create_release`, plus structured `pr_*`, `issue_*`, `run_*`, `release_*`, and `auth_status` actions with optional `execution.control_cli.forge_workflow.pr_gate_enabled` / `require_verified_evidence` gating: linked-issue existence check on `pr_create` for early/draft PRs, full checkpoint & verified-evidence gate on `pr_merge`) while reusing host `git`/`gh`/`tea` credentials mounted under `/home/workspace/` (see [Deployment Guide](docs/deployment-and-resources.md) for per-OS mount paths) and blocking direct `gh`/`tea` invocations in `run_bash`/`start_bg`; truncates oversized output with full logs on disk and redacts sensitive environment variables.
- **Synchronous, Background, Runtime Self-Observability & Async Wake-Up Lifecycle**: Supports bounded synchronous command execution (default `30s`, default hard cap `45s`), process-group-backed (`Setpgid`) background tasks via `start_bg` and `bg_task(action="list" | "wait" | "read_log" | "kill")` (with configurable `default_bg_wait_timeout` / `max_bg_wait_timeout`, per-client `max_bg_wait_timeout` soft caps, periodic MCP `notifications/progress` heartbeats via `bg_wait_progress_interval`, `wait_timeout_sec=0` for immediate non-blocking poll, `tail_bytes` end-of-log reading, `total_bytes` metadata, `output_mode="summary"|"rendered"` stripping `thinking_delta` JSONL noise for `review`/`subagent` tasks, and automatic ANSI/progress-bar cleaning, plus `read_log` for offset/tail reading or RE2 regex search with `pattern`/`context_lines`/`max_matches` across tracked `bg-*` task logs and spilled `cli-*`/`sync-*`/`clone-*` logs referenced by `log_id` (capped at `256 KiB` output, `2 MiB` per line, `32 MiB` regex scan, `512`-byte pattern, and `256` retained spilled-log metadata entries)), remote self-observability and safe whitelisted GC via `runtime_ops(action="diagnostics" | "gc")` (cgroup v2/v1 PIDs/CPU/memory watermarks, goroutines, zombies, orphan review worktrees, sidecar health, and `dry_run: true`-by-default reclamation respecting `activeLifecycle` locks and write RBAC), automatic retention/log cleanup, and optional SMTP completion email alerts (for remote agent email-trigger wake-ups) and HTTP Webhook notifications (`notifications.webhook` with optional Bearer auth and HMAC-SHA256 `X-Workspace-MCP-Signature-256` signatures via `MultiNotifier`), with configurable kind/duration filtering (`notifications.always_notify_kinds` defaulting to `["review", "subagent", "clone", "git", "devcontainer"]` and `notifications.min_bg_duration` defaulting to `30s` to suppress noisy short-lived `bg`/`shell` alerts without dropping async review/subagent/git/clone/devcontainer wake-ups) plus per-task `start_bg(notify=true|false)` overrides, and a built-in zero-CDN `/tasks` status dashboard (`server.tasks_ui_enabled: true`, `client_id` + admin password sign-in, browser desktop completion alerts, and configurable `execution.bg_task_retention` defaulting to `48h`).

## Repository Structure

```text
.
├── .devcontainer/
│   └── devcontainer.json           # Self-hosted Go 1.25 DevContainer for developing workspace-mcp
├── .github/workflows/
│   ├── feature-test.yml            # Vet, race tests, lint, compile & on-demand Docker check (feature* branches only)
│   ├── release.yml                 # Cross-platform binary build & GitHub Release asset upload
│   └── docker-release.yaml         # Multi-arch (amd64/arm64) container publish on Release
├── cmd/workspace-mcp/              # Server entrypoint, auth wiring, housekeeping loop & graceful shutdown
├── docs/
│   ├── architecture.md             # Architecture design, security model & tool reference (16 core + optional shared_assets, preview & subagent tools)
│   └── deployment-and-resources.md # Resource budgeting, built-in & 3rd-party OAuth setup, Docker Compose (DinD/rclone/Valkey) & systemd guide
├── internal/
│   ├── config/                     # External config loading, env overrides & startup validation
│   ├── mcp/                        # Official Go MCP SDK Streamable HTTP server, Host allowlist & OAuth endpoints
│   ├── notify/                     # Optional SMTP email & HTTP Webhook (HMAC-SHA256) completion notifiers + MultiNotifier
│   ├── preview/                    # Pluggable Redis/Valkey RESP2 store & HMAC-signed ephemeral preview HTTP handler
│   ├── procutil/                   # Zero-dependency process-group, env-tagged orphan cleanup, exit-code & ReapGuard primitives
│   ├── runtime/                    # Direct / DevContainer executors, routing, control, orphan & idle cleanup
│   ├── security/                   # Built-in OAuth 2.0 AS, external JWT/opaque verifier, CF Access, path/alias guard & output cleaning
│   ├── subagent/                   # Sideloaded pi engine (docker/direct), isolated git worktree review & JSONL summary parser
│   ├── task/                       # Sync execution, git_workflow, forge_workflow, devcontainer_control & BG tasks
│   └── workspace/                  # <host>/<owner>/<repo> discovery, list_dir, file/image/audio reading, assets inbox, rg search & Git status
├── Dockerfile                      # Multi-stage debian:bookworm-slim image (docker/buildx/compose, @devcontainers/cli, git, git-lfs, openssh-client, gh, tea, python3, ripgrep)
├── docker-compose.example.yml      # Sanitized Docker Compose (built-in DinD + optional cloudflared, rclone-sync & valkey-preview sidecars)
├── config.example.yaml             # Sanitized configuration template (defaults to built-in self-hosted OAuth 2.0)
├── .env.example                    # Sanitized environment template for Compose
├── README.zh-CN.md                 # Simplified Chinese documentation
└── go.mod
```

## Quick Start

### Option 1: Docker Compose (Recommended — Built-In DinD Sidecar + Built-In OAuth 2.0)

```bash
cp .env.example .env
cp config.example.yaml config.yaml
# 1. In .env: set WORKSPACE_MCP_HOST_WORKSPACES and built-in OAuth secrets:
#    WORKSPACE_MCP_OAUTH_CLIENT_SECRET, WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD, WORKSPACE_MCP_OAUTH_SIGNING_SECRET
# 2. In config.yaml: set server.listen_addr to "0.0.0.0:8080", add your public domain to server.allowed_hosts,
#    set auth.oauth.public_url, and configure auth.oauth.builtin.allowed_redirect_uri_prefixes (or exact allowed_redirect_uris).
docker compose -f docker-compose.example.yml up -d
```

### Option 2: Prebuilt Release Binary (Host Native)

```bash
# Download and extract the archive for your platform from GitHub Releases
cp config.example.yaml config.yaml
# Set WORKSPACE_MCP_OAUTH_CLIENT_SECRET, WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD, and WORKSPACE_MCP_OAUTH_SIGNING_SECRET,
# edit workspace.root and auth.oauth.public_url / allowed_redirect_uri_prefixes (or allowed_redirect_uris) in config.yaml, then run:
./workspace-mcp -config ./config.yaml
```

See [docs/deployment-and-resources.md](docs/deployment-and-resources.md) for the full walkthrough—including **zero-third-party built-in OAuth 2.0** (default), **external third-party IdP setup** (Auth0/Keycloak/Google OAuth opaque tokens), **Cloudflare Access**, DinD sidecar, optional `rclone rcd` assets inbox sidecar, optional Valkey preview sidecar, and host `systemd` deployment.

## Development & Release Workflow

1. **Issue-Driven Branch Conventions**: All work starts from an Issue and uses one of the allowlisted branch prefixes (`["feature/", "fix/", "review/", "doc/"]`, aligned with `execution.control_cli.git_commit_policy.allowed_branch_prefixes`):
   - **`feature/<slug>` & `fix/<slug>` (interactive)**: Scoped to delivering the requested feature or bug fix and passing functional/unit tests without unbounded review scope creep.
   - **`review/<slug>` (interactive full-scope audit)**: Dedicated hardening/audit branch that runs an autonomous heterogeneous bilateral review loop (`fix -> push -> CI -> independent review_code` + self-check). Keep the PR open across rounds and stop only when both sides report clean (**0 Blocker & 0 Major**) and all CI checks are green (with a bounded oscillation circuit-breaker).
   - **`doc/<slug>`**: Documentation-only branch isolated from source-code changes (`enforce_doc_branch_only`).
   - **Unattended `v0.6.0` (`#131`)**: The control-plane `IssueRunner` runs strictly `mode="diff"` review loops per issue rather than unbounded full-repo audits.
2. **Branch CI Matrix**: `.github/workflows/feature-test.yml` runs automatically on pushes to `feature*`, `fix*`, and `review*` branches (plus `workflow_dispatch`) to execute `go vet`, `go test -race`, `golangci-lint`, cross-platform compilation, and on-demand Docker build checks.
3. **Pull Request & Release**: Merge verified branches into `master` via Pull Request. Publish a GitHub Release to trigger `.github/workflows/release.yml` (cross-compiled binaries + `checksums.txt`) and `.github/workflows/docker-release.yaml` (multi-arch `linux/amd64` + `linux/arm64` images).

## License

This project is licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (`LicenseRef-MITNC-1.0`) — see [LICENSE](LICENSE) for full terms.
