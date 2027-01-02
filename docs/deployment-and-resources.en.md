# Deployment Guide and Resource Estimation

**English** | [简体中文](deployment-and-resources.md)

This guide covers resource budgeting, tuning recommendations, **zero-third-party built-in OAuth 2.0 setup (default)**, **external IdP / Cloudflare Access setup**, optional shared assets inbox sidecar setup, and full deployment instructions for both **Docker Compose + DinD Sidecar** and **native host `systemd`** (both supporting `.devcontainer`).

## 1. Component Resource Estimates

| Component | Idle CPU | Idle Memory (RSS) | Peak Memory / Disk Estimate | Notes |
| --- | --- | --- | --- | --- |
| **`workspace-mcp` (Go Control Plane)** | < 0.1% | 12 - 20 MiB | ~35 - 180 MiB (briefly higher while invoking `devcontainer` CLI) | Multi-stage `debian:bookworm-slim` image (strips `npm`/`npx`/`yarn`/`corepack` and Node headers and trims `tea` size; includes `node`, `@devcontainers/cli`, `docker`/`buildx`/`compose`, `git`, `git-lfs`, `openssh-client`, `gh`, `tea`, `python3`, and `ripgrep`). |
| **`dind` Sidecar (`docker:27-dind`)** | < 0.5% | 60 - 100 MiB | Depends on active Dev Containers and image volume size | Started by default with the control plane in Docker Compose to isolate AI-launched Dev Containers. |
| **`cloudflared` (Cloudflare Tunnel, Optional)** | < 0.5% | 25 - 45 MiB | 50 - 80 MiB | Outbound TLS tunnel without opening inbound ports (replaceable with Nginx, Caddy, Tailscale Funnel, or another HTTPS reverse proxy). |
| **`rclone-sync` Sidecar (`rclone/rclone:1.68`, Optional)** | < 0.1% | 10 - 25 MiB | ~40 - 128 MiB (briefly higher during large syncs) | Enabled via `--profile assets-sync` to isolate cloud OAuth credentials and expose a read-only assets inbox volume to `workspace-mcp`. |
| **`valkey-preview` Sidecar (`valkey/valkey:8-alpine`, Optional)** | < 0.1% | 8 - 15 MiB | <= 512 MiB (hard cap, LRU eviction) | Enabled via `--profile preview` with in-memory LRU eviction (`--save "" --appendonly no`) for short-lived signed preview links. |
| **Lightweight Dev Container (Go / Node / Python)** | < 1% | 150 - 500 MiB / container | 1 - 2 GiB (build/test phase) | Started on demand and stopped after idle timeout (default `2h`). |
| **Heavy Build (Rust / C++ / Multi-Service)** | Bursty | 300 - 800 MiB / container | 2 - 6 GiB | Pair with `max_bg_tasks` to cap concurrency. |
| **Task Log Directory (`task_log_dir`)** | - | - | 50 - 500 MiB | Must not overlap `workspace.root`; pruned automatically according to `task_log_retention` (default 7 days). |

### Control-Plane Memory Cap Formula

```text
Control-plane peak RSS ≈ 20 MiB (Go runtime & baseline services)
                       + max_bg_tasks * 1 MiB               (active BG task sliding memory windows)
                       + max_retained_bg_tasks * <=1 MiB     (retained completed BG task memory windows)
                       + max_sync_tasks * <=4 MiB           (sync command concurrency & memory cap, default 16)
                       + concurrent subagents * ~100-130 MiB (review_code / dispatch_subagent, e.g. pi Node.js)
                       + devcontainer CLI transient peak (~100 MiB, cold start only)
```

- **Control-plane only (no concurrent subagents)**: Steady-state Go control-plane memory is roughly **20 - 35 MiB**; `mem_limit: 512m` is barely sufficient when running only control-plane tools and occasional `@devcontainers/cli` cold starts.
- **With sideloaded `review_code` / `dispatch_subagent` (recommended)**: Each `pi` (Node.js) subprocess consumes roughly **100 - 130 MiB**; in production, 3 concurrent reviews pushed cgroup memory to **~429 MiB / 512 MiB (83.7%)**, leaving minimal headroom before OOM and slowing scheduling.
  - Single serial review: set at least `mem_limit: 1g`;
  - 2-3+ concurrent cross-repo reviews: start at `mem_limit: 2g` and pair with a global concurrency cap to prevent memory exhaustion.
- **Compact settings (for 8 GiB RAM NUC8 / NAS)**: Set `max_sync_tasks: 8`, `max_bg_tasks: 4`, `max_retained_bg_tasks: 16`, `devcontainer_idle_ttl: "1h"`, and `task_log_retention: "72h"` to limit log memory and avoid keeping idle Dev Containers around.

## 2. Built-In Efficiency and Resource Optimizations

1. **Bounded Sliding Memory Windows**: Synchronous commands (4 MiB) and background tasks (1 MiB) enforce memory ceilings while streaming full logs to disk to prevent OOMs during long builds.
2. **Task History Eviction and Log Retention Cleanup**: Background housekeeping prunes `.log` files older than `task_log_retention` (excluding active tasks) and evicts the oldest completed tasks beyond `max_retained_bg_tasks`.
3. **On-Demand Start and Idle Dev Container Reclamation**: First use of a repository with `.devcontainer/devcontainer.json` runs `devcontainer up` with single-flight deduplication; default `runtime.devcontainer_idle_ttl` is `"2h"` (minimum `"1h"` when enabled; `"0s"` disables). Repositories with active sync or background tasks are exempt, command completion and read-only/poll accesses on the same repository refresh idle timers, and expired idle containers are stopped (`docker stop`) without deleting containers or caches so subsequent calls resume quickly.
4. **In-Container Orphan Process Cleanup**: Each `devcontainer exec` injects `WORKSPACE_MCP_EXEC_ID` so timed-out or `bg_task(action="kill")`-stopped tasks clean up lingering child/descendant processes inside the container.
5. **Accelerated Code Search**: When `rg` (ripgrep) is installed, `search_code` uses streaming `rg` and stops early once `max_results` is reached, falling back to Go traversal when `rg` is absent.
6. **Compact Subagent & Review JSONL Log Persistence**: In production modes (when `logging.level` is not `"debug"`), `review_code` and `dispatch_subagent` background task logs run through a post-redaction streaming JSONL compactor that drops high-frequency streaming deltas (`message_update`, `tool_execution_update`, etc.) and bounds duplicated history/tool-result snapshots (`agent_end`, `turn_end.toolResults`, oversized tool payloads), preserving `session_id`, final verdicts/summaries (capped at `1 MiB` per compacted line), and error details (`error` events and `errorMessage` are preserved verbatim up to `64 KiB`, with larger errors truncated to `64 KiB` plus `original_bytes`). Single-line buffering is capped at `8 MiB` (with immediate buffer release after large lines), and pathological lines exceeding `8 MiB` trip an OOM circuit breaker emitting a minimal truncated stub without the original payload. Set `logging.level: "debug"` to retain the raw unfiltered JSONL stream for deep troubleshooting.

## 3. Deployment Mode Selection

| Deployment Mode | Path Mapping | Isolation and Operations |
| --- | --- | --- |
| **Docker Compose (Built-In DinD Sidecar, Recommended for Containers)** | Any host directory -> `/workspaces` (no path coupling) | Single `docker compose up -d` supports core tools (`git_workflow`, `forge_workflow`, `read_media`, `git`, `git-lfs`, `openssh-client`, `gh`, `tea`, `python3`, `ripgrep`) and `.devcontainer`; `workspace-mcp` runs non-root and unprivileged while AI Dev Containers run inside isolated `dind` and survive `workspace-mcp` upgrades. |
| **Native Host Binary + `systemd`** | Uses host paths directly | Minimal footprint and direct reuse of host Docker image cache; missing binaries report errors directly and trigger optional SMTP alerts when configured. |

> **Why DinD Sidecar instead of `FROM docker:dind` or mounting host `/var/run/docker.sock` (DooD)?**
> - **Versus `FROM docker:dind`**: A sidecar keeps `workspace-mcp` as an unprivileged single-purpose process so restarting/upgrading `workspace-mcp` does not tear down running Dev Containers in `dind`.
> - **Versus host `/var/run/docker.sock` (DooD)**: Mounting the host Docker socket couples host and container paths 1:1 and grants root-equivalent control over all containers on the host.

## 4. Docker Compose Deployment Guide

### 4.1 Prepare Workspaces (Canonical Layout)

`workspace-mcp` uses `<workspace.root>/<host>/<owner>/<repo>`. Prepare a parent directory on the host and clone repositories into it, for example `/srv/workspaces`:

```bash
mkdir -p /srv/workspaces/github.com/example-org
git clone https://github.com/example-org/demo.git /srv/workspaces/github.com/example-org/demo
```

### 4.2 Configure `.env` and `config.yaml`

Copy the sanitized templates into your deployment directory (never commit secrets to Git):

```bash
cp .env.example .env
cp config.example.yaml config.yaml
```

1. **Edit `.env`**:
   - Set `WORKSPACE_MCP_HOST_WORKSPACES=/srv/workspaces` (any host path works; it does not need to match `/workspaces` inside the container).
   - **Set built-in OAuth 2.0 secrets (zero third-party services)**: Generate strong random values with `openssl rand -base64 32` for:
     - `WORKSPACE_MCP_OAUTH_CLIENT_SECRET` (client secret entered in Gemini or other MCP clients)
     - `WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD` (password entered on the browser consent page; also accepts `sha256:<hex>` or `pbkdf2-sha256:<iter>$<salt_b64>$<dk_b64>`)
     - `WORKSPACE_MCP_OAUTH_SIGNING_SECRET` (signs HS256 access tokens; keep fixed across restarts to avoid invalidating active tokens)
   - Optionally set registry mirror prefixes on `WORKSPACE_MCP_IMAGE` and `DOCKER_DIND_IMAGE` (for example `ghcr.nju.edu.cn/hsz1273327/workspace-mcp:latest`).
   - `DOCKER_HOST`, `DOCKER_TLS_VERIFY`, and `DOCKER_CERT_PATH` default to the `dind` sidecar in `docker-compose.example.yml` (and are commented in `.env.example`).
2. **Edit `config.yaml`**:
   - Set `server.listen_addr: "0.0.0.0:8080"` inside the container (the host port in `docker-compose.example.yml` is bound to `127.0.0.1:8080`).
   - Add your public hostname(s) to `server.allowed_hosts` (for example `"mcp.example.com"`).
   - Keep `workspace.root: "/workspaces"`.
   - **Keep secure defaults enabled**: `auth.local_dev_bypass: false`, `auth.mode: "oauth"`, `auth.oauth.provider: "builtin"`, set `auth.oauth.public_url: "https://mcp.example.com"`, configure `auth.oauth.builtin.allowed_redirect_uri_prefixes` (recommended, e.g., `https://oauth-redirect.googleusercontent.com/r/`) or exact `auth.oauth.builtin.allowed_redirect_uris`, and set `auth.oauth.builtin.state_file: "/var/lib/workspace-mcp/oauth-state.json"` (`0600`, hash-only) to persist refresh tokens across restarts.
   - **Local auth bypass (explicit opt-in only)**: Authentication is never bypassed by default. For local-only testing, set `auth.local_dev_bypass: true` with a loopback `server.listen_addr` (`127.0.0.1:8080` or `localhost:8080`); combining `local_dev_bypass: true` with `0.0.0.0` is rejected at startup.
   - `runtime.devcontainer_idle_ttl` defaults to `"2h"` (minimum `"1h"`, `"0s"` to disable).
3. **Configure Control-Plane `git` / `gh` / `tea` Credentials (Startup Config Recommended; Host Mounts Local-Dev Fallback Only)**:
   - `git_workflow` and `forge_workflow` always execute outside DevContainers via strongly-typed argument arrays (no shell), while `run_bash`, `run_python`, and `start_bg` never receive control-plane credentials, keeping tokens and keys strictly inside the control-plane boundary.
   - **Recommended (Production Default): Instance-level `credentials:` in `config.yaml` + `.env`**
     - Directly mounting host `~/.ssh`, `~/.config/gh`, or `~/.config/tea` hands the host operator's full personal identity to the MCP instance, violating least privilege and breaking per-instance isolation.
     - Instead, issue minimal-privilege fine-grained PATs / Gitea tokens scoped only to `workspace.allowed_projects` (and an optional dedicated SSH deploy key) and bind them in `config.yaml` via `*_env` references (never store plaintext secrets in YAML):
       ```yaml
       credentials:
         git:
           user_name: "Workspace Bot"
           user_email: "bot@example.com"
           # Optional dedicated SSH private key (not host personal ~/.ssh)
           # ssh_key_path: "/run/secrets/git_id_ed25519"
           # Optional: per-host author identity & SSH key overrides for multi-forge instances (supports host or host:port; empty fields inherit global defaults above)
           # hosts:
           #   github.com:
           #     user_name: "Personal Name"
           #     user_email: "personal@gmail.com"
           #     ssh_key_path: "/run/secrets/github_ed25519"
           #   gitea.example.com:
           #     user_name: "Gitea Dev"
           #     user_email: "dev@gitea.example.com"
           #     ssh_key_path: "/run/secrets/gitea_ed25519"
         github:
           token_env: "WORKSPACE_MCP_GITHUB_TOKEN"
           # host: "github.com" # Override for GitHub Enterprise Server
         gitea:
           mygitea:
             url: "https://gitea.example.com"
             token_env: "WORKSPACE_MCP_GITEA_TOKEN"
             user: "workspace-bot"
             default: true
       ```
     - **Isolation & Secret Protection**:
       - Whenever `credentials.git`, `credentials.github`, or `credentials.gitea` is configured, `workspace-mcp` automatically isolates that tool from host-mounted configs (`GIT_CONFIG_GLOBAL=/dev/null`, isolated `GH_CONFIG_DIR`, `0600` runtime `tea/config.yml` inside a `0700` private dir, and a secret-free host-scoped `GIT_ASKPASS` helper).
       - Configured credentials apply to both `git_workflow` (`git`) and `forge_workflow` (`gh` / `tea`), and all resolved tokens are automatically scrubbed as `[REDACTED]` from CLI outputs and persisted task logs. Missing env vars or unreadable `ssh_key_path` fail closed at startup.
       - You can also customize `allowlist` / `denylist` rules under `execution.control_cli` in `config.yaml`.
   - **Optional Fallback (Local Single-User Dev Only): Host Config Mounts**
     - When a tool's `credentials.*` section is **left empty**, `git_workflow` and `forge_workflow` fall back to mounted configs under `/home/workspace/` in `docker-compose.example.yml` (Docker Compose does not expand `~`; use explicit absolute paths):

     | Tool / Purpose | Container Mount Target | Linux Host Path | macOS Host Path | Windows Host Path (Git Bash / WSL2 / Compose) |
     | --- | --- | --- | --- | --- |
     | **`git` global config** | `/home/workspace/.gitconfig:ro` | `~/.gitconfig` | `~/.gitconfig` | `~/.gitconfig` (or `C:\Users\<user>\.gitconfig`) |
     | **`git` SSH keys & `known_hosts`** | `/home/workspace/.ssh:ro` | `~/.ssh` | `~/.ssh` | `~/.ssh` (or `C:\Users\<user>\.ssh`) |
     | **`git` HTTPS credentials (optional)** | `/home/workspace/.git-credentials:ro` | `~/.git-credentials` | Prefer `credentials.github` (Keychain on macOS) | `~/.git-credentials` (or prefer `credentials.github`) |
     | **`gh` (GitHub CLI) auth** | `/home/workspace/.config/gh:ro` | `~/.config/gh` | `~/.config/gh` | `%AppData%\GitHub CLI` (`~/.config/gh` in Git Bash/WSL) |
     | **`tea` (Gitea CLI) auth** | `/home/workspace/.config/tea:ro` | `~/.config/tea` | `~/Library/Application Support/tea` (also checks `~/.config/tea`) | `%AppData%\tea` (also checks `~/.config/tea`) |

4. **Optional: Attach a Shared Read-Only Assets Inbox (Four Standard Patterns)**:
   - **Conditional tool exposure**:
     - Without `sideload.assets.inbox_dir` or `sideload.assets.outbox_dir`: no shared assets tools are registered.
     - With `sideload.assets.inbox_dir` set and `sideload.assets.sync_url` empty (for NFS/SMB mounts, Syncthing, or local bind mounts): registers `shared_assets` with `list` and `import` actions enabled (`sync` disabled).
     - With both `sideload.assets.inbox_dir` and `sideload.assets.sync_url` set (for `rclone-sync` sidecar remotes): registers `shared_assets` with `list`, `import`, and `sync` (`target="inbox"`) enabled.
   - **Read-only boundary**: `workspace-mcp` mounts the inbox read-only (`:ro`) and never holds cloud OAuth/S3 credentials directly.
   - **Four patterns at a glance**:

     | Pattern | Covered Remotes / Storage | Requires `rclone-sync` Sidecar | `shared_assets(action="sync")` |
     | --- | --- | --- | --- |
     | **1. OAuth Remotes (`rclone.conf`)** | Google Drive, OneDrive, Dropbox, iCloud Drive, pCloud, Box, MEGA | Yes (`--profile assets-sync`) | Yes (when `sync_url` is set) |
     | **2. S3 Protocol (Env-only, no `rclone.conf`)** | MinIO, Cloudflare R2, AWS S3, Alibaba OSS, Tencent COS, Backblaze B2, Garage, SeaweedFS | Yes (`--profile assets-sync`) | Yes (when `sync_url` is set) |
     | **3. WebDAV Protocol (Env-only, no `rclone.conf`)** | Nextcloud, OwnCloud, Nutstore, NAS WebDAV, and **OpenList / Alist** | Yes (`--profile assets-sync`) | Yes (when `sync_url` is set) |
     | **4. Native Mount / Live Sync (No sidecar)** | LAN NAS (**NFS / SMB** volumes), **Syncthing** / Resilio Sync / host directory | No | No (`sync_url` left empty) |

   - **Patterns 1-3 (`rclone-sync` sidecar steps)**:
     1. Prepare credentials via one of three options: `rclone.conf` in `WORKSPACE_MCP_RCLONE_CONFIG_DIR`, `RCLONE_CONFIG_S3INBOX_*` env vars, or `RCLONE_CONFIG_WEBDAVINBOX_*` env vars (with `PASS` obscured via `rclone obscure <password>`).
     2. Set a strong `WORKSPACE_MCP_ASSETS_SYNC_PASSWORD` in `.env` (required when `--profile assets-sync` is enabled).
     3. Uncomment `- workspace_mcp_inbox:/assets-inbox:ro` under `workspace-mcp.volumes` in `docker-compose.example.yml`.
     4. Enable the `sideload.assets` block in `config.yaml` (with `"_async": true` recommended in `sync_payload` for large media files, polling via `shared_assets(action="sync", job_id=...)` until `finished: true` before `shared_assets(action="list")` and `shared_assets(action="import")`).
     5. Start with `docker compose -f docker-compose.example.yml --profile assets-sync up -d`.
   - **Pattern 4 (NFS / SMB volume or Syncthing mount, no sidecar)**:
     1. Configure an `nfs`/`cifs` volume or `:ro` bind mount for `/assets-inbox` in `docker-compose.example.yml`.
     2. Set `sideload.assets.inbox_dir: "/assets-inbox"` and `sideload.assets.sync_url: ""` in `config.yaml`.
   - **Optional: Controlled Shared Outbox (`outbox_dir`, cross-repo artifact handoff + optional cloud push)**:
     - **Physical separation + unified read view**: Keep `sideload.assets.inbox_dir` mounted read-only (`:ro`) and mount a separate writable volume `workspace_mcp_outbox:/assets-outbox:rw` for `shared_assets(action="export")`. When `sideload.assets.outbox_dir` is configured, `shared_assets(action="list")` merges the inbox with the virtual `outbox/<path>` namespace and `shared_assets(action="import")` reads `outbox/<path>` directly, enabling zero-round-trip local cross-repo transfers.
     - **Single `rclone-sync` sidecar (no bidirectional conflicts)**: Mount `workspace_mcp_outbox:/assets-outbox:ro` on the same `rclone-sync` container for reverse uploads. `shared_assets(action="sync", target="outbox")` is only enabled when both `sideload.assets.outbox_dir` and `sideload.assets.outbox_sync_url` are set (automatically inheriting `sync_*` auth and `status_url` when omitted).
     - **Default-deny per-client RBAC**: Under `auth.oauth.builtin.clients`, `shared_assets(action="export")` and `shared_assets(action="sync", target="outbox")` are **denied by default** for all clients (including `role: "developer"`) unless `allow_shared_space_write: true` is configured; `role: "reviewer"` + `allow_shared_space_write: true` is rejected at startup and `denied_tools` always wins.

### 4.3 Start the Service

```bash
# Default stack: workspace-mcp + DinD sidecar with built-in OAuth 2.0
docker compose -f docker-compose.example.yml up -d

# Include Cloudflare Tunnel sidecar
docker compose -f docker-compose.example.yml --profile tunnel up -d

# Include optional rclone rcd assets sync sidecar (can combine with --profile tunnel)
docker compose -f docker-compose.example.yml --profile tunnel --profile assets-sync up -d
```

### 4.4 Post-Deployment Verification

```bash
# 1. Verify dind and workspace-mcp reach healthy status
docker compose -f docker-compose.example.yml ps

# 2. Check health and built-in OAuth metadata endpoints
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/.well-known/oauth-protected-resource
curl -s http://127.0.0.1:8080/.well-known/oauth-authorization-server

# 3. Verify unauthenticated /mcp requests return 401 with RFC 9728 WWW-Authenticate
curl -i -X POST http://127.0.0.1:8080/mcp -d '{}'

# 4. Verify DinD connectivity over TLS and CLI availability inside workspace-mcp
docker exec workspace-mcp docker info --format '{{.ServerVersion}}'
docker exec workspace-mcp devcontainer --version
docker exec workspace-mcp sh -c 'python3 --version && git --version && git lfs version && gh --version | head -n1 && tea --version'
```

### 4.5 Public Exposure and Authentication Modes

Whenever exposing behind a reverse proxy (Nginx, Caddy, Cloudflare Tunnel, or Tailscale Funnel), set `server.allowed_hosts` in `config.yaml` so the Go MCP SDK's DNS rebinding protection does not reject external `Host` headers with `403`:

```yaml
server:
  allowed_hosts:
    - "mcp.example.com"
```

#### Mode 1 (Default Recommended, Zero Third-Party Services): Built-In OAuth 2.0 (`auth.oauth.provider: "builtin"`)

Requires no external IdP account and works directly with MCP OAuth clients such as Gemini Web:

```yaml
server:
  listen_addr: "0.0.0.0:8080"
  allowed_hosts:
    - "mcp.example.com"
auth:
  local_dev_bypass: false
  mode: "oauth"
  oauth:
    provider: "builtin"
    public_url: "https://mcp.example.com"
    scopes_supported:
      - "mcp"
    builtin:
      client_id: "gemini-web"
      client_secret_env: "WORKSPACE_MCP_OAUTH_CLIENT_SECRET"
      admin_password_env: "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD"
      signing_secret_env: "WORKSPACE_MCP_OAUTH_SIGNING_SECRET"
      allowed_redirect_uris: []
      allowed_redirect_uri_prefixes:
        - "https://oauth-redirect.googleusercontent.com/r/"
      # Optional multi-client configuration with per-client RBAC (also propagated in auth.mode: "both"):
      # clients:
      #   gemini-web:
      #     client_secret_env: "WORKSPACE_MCP_OAUTH_GEMINI_SECRET"
      #     allowed_redirect_uri_prefixes:
      #       - "https://oauth-redirect.googleusercontent.com/r/"
      #     role: "developer"              # Presets: developer (at most 1 write-capable client per instance) | reviewer (read-only, multiple allowed)
#     allow_shared_space_write: true # Explicit opt-in for shared_assets(action="export"|"sync", target="outbox") (default-deny even for developer)
      #   chatgpt-web:
      #     client_secret_env: "WORKSPACE_MCP_OAUTH_CHATGPT_SECRET"
      #     allowed_redirect_uri_prefixes:
      #       - "https://chatgpt.com/connector_platform_oauth_redirect/"
      #     role: "reviewer"               # Read-only reviewer (multiple allowed); filtered in tools/list and enforced fail-closed in tools/call
      #     denied_tools: ["shared_assets"]   # Explicit deny always takes precedence
      #     allowed_projects:              # Intersected with global workspace.allowed_projects (omitted = unrestricted; explicit [] = deny all)
      #       - "github.com/your-org/public-repo"
      access_token_ttl: "1h"
      refresh_token_ttl: "720h"
      state_file: "/var/lib/workspace-mcp/oauth-state.json"
```

**Connecting Gemini Web**:
1. Configure `allowed_redirect_uri_prefixes` (or exact `allowed_redirect_uris`) in `config.yaml` and start `workspace-mcp`.
2. In Gemini Web's custom MCP connector settings, enter `https://mcp.example.com/mcp`, choose **OAuth 2.0**, and enter the matching `client_id` and `WORKSPACE_MCP_OAUTH_CLIENT_SECRET`.
3. Complete authorization on `https://mcp.example.com/oauth/authorize` using `WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD` (if using Cloudflare Access in front, add Bypass rules for `/.well-known/oauth-*`, `/oauth/*`, and `/mcp`).

#### Mode 2 (Optional Third-Party Service): External OIDC / OAuth 2.0 IdP (`auth.oauth.provider: "external"`)

Supports both JWT IdPs (Auth0, Keycloak, Authentik, Okta, Logto via JWKS RS256/ES256) and opaque tokens (such as Google `ya29.xxx` via `userinfo_endpoint` plus `https://oauth2.googleapis.com/tokeninfo` `aud`/`azp` checks and SHA-256 short-TTL caching), always requiring `allowed_emails` or `allowed_subjects` and `email_verified: true`.

```yaml
auth:
  local_dev_bypass: false
  mode: "oauth"
  oauth:
    provider: "external"
    public_url: "https://mcp.example.com"
    issuer: "https://your-tenant.auth0.com"
    audience: "https://mcp.example.com/mcp"
    allowed_emails:
      - "you@example.com"
    scopes_supported:
      - "openid"
      - "email"
```

#### Mode 3 (Optional Third-Party Service): Cloudflare Access (`auth.mode: "cloudflare_access"` or `"both"`)

Validates `Cf-Access-Jwt-Assertion` for CLI/IDE clients sending service token headers (`CF-Access-Client-Id` / `CF-Access-Client-Secret`), or supports both OAuth and Cloudflare Access when `mode: "both"` (which also requires configuring `auth.oauth`).

```yaml
auth:
  local_dev_bypass: false
  mode: "cloudflare_access"
  public_origin: "https://mcp.example.com"
  cloudflare_access:
    team_domain: "https://<your-team>.cloudflareaccess.com"
    audience: "<your-cf-access-aud-tag>"
```

#### Unified Auth Provenance, Fail-Closed CSRF Boundaries, and Cloudflare Tunnel Prerequisite

- **Public Origin Baseline (`auth.public_origin`)**: Every non-`local_dev_bypass` deployment (including pure `cloudflare_access`, `both`, and `oauth`) must resolve a valid public origin at startup—either via pathless `auth.public_origin` (`WORKSPACE_MCP_AUTH_PUBLIC_ORIGIN`) or by falling back to the origin of `auth.oauth.public_url` (startup fails fast if both are set and conflict). When `local_dev_bypass: true` omits an explicit origin, the server derives the same-port loopback set `{http://localhost:<port>, http://127.0.0.1:<port>, http://[::1]:<port>}`.
- **Centralized Fail-Closed CSRF Guard**: All core HTTP routes (`/mcp`, OAuth endpoints, Tasks UI, icon routes, `/healthz`, `review_http`, and `preview.Service.RegisterRoutes`) mount through a single `registerRoute` pipeline enforcing `auth -> CSRF -> handler` on protected routes (`/mcp`, `<tasks-path>`, `<tasks-path>/api/...`, `POST <tasks-path>/logout`, `POST <tasks-path>/login`, and `POST /oauth/authorize`; standalone sideload modules follow the `SideloadModule` lifecycle contract):
  - Once a request reaches the CSRF guard on a `csrfProtected` route, `TRACE` returns `405` (unauthenticated requests on authenticated routes are rejected earlier by auth with `401`/redirect), while safe methods (`GET`/`HEAD`/`OPTIONS`) pass.
  - On authenticated routes (`/mcp` and dashboard routes) in `oauth` / `both` modes, valid `Authorization: Bearer` credentials and allowlisted CF Edge Service Tokens are exempt from CSRF, and invalid, malformed, or duplicate `Authorization` headers immediately fail with `401` (never falling back to cookies). Pure `cloudflare_access` mode rejects all `Authorization` headers with `401`. Unauthenticated form routes (`POST <tasks-path>/login`, `POST /oauth/authorize`) ignore `Authorization` and always enforce same-origin CSRF headers.
  - In `auth.mode: "both"`, built-in dashboard session cookies take strict precedence over Cloudflare Access on dashboard routes (`<tasks-path>`, `<tasks-path>/api/...`, `POST <tasks-path>/logout`), returning `401` on invalid/expired cookies without falling back to CF. On `/mcp`, `MultiAuthVerifier` enforces `Bearer > CF`, and any dashboard cookie acts only as a browser-session marker for CSRF (not as an `/mcp` auth credential).
  - Browser sessions and built-in login/consent forms (`POST <tasks-path>/login`, `POST /oauth/authorize`) enforce strict `Origin` (exact match) and `Sec-Fetch-Site: same-origin` validation (rejecting duplicate headers or both-missing headers with `403`, and requiring both to pass when both are present; legacy scripts relying on `X-Requested-With` must migrate to same-origin headers or Bearer tokens).
  - `local_dev_bypass: true` exempts local CLI/script calls only when both `Origin` and `Sec-Fetch-Site` are absent; sending either header triggers strict validation of whichever header(s) are present (`Origin` against the explicit configured origin, or the derived same-port loopback set when omitted; `Sec-Fetch-Site` must be `same-origin`).
  - Non-browser protocol and public/signed endpoints (`POST /oauth/token`, `/.well-known/*`, `/healthz`, icon routes, `sideload.subagent.review_http.path`, and signed/public preview routes) are explicitly exempt from `Origin`/`Sec-Fetch-Site` checks.
- **Cloudflare Access Service Token CSRF Bypass & Direct-Access Prerequisite**:
  - By default `auth.cloudflare_access.allow_service_token_csrf_bypass: false` (all CF-authenticated requests are treated as browser sessions and require CSRF checks).
  - To allow headless CLI/CI CF Service Tokens to call `POST /mcp` without CSRF headers, explicitly enable `allow_service_token_csrf_bypass: true` (`WORKSPACE_MCP_AUTH_CF_ALLOW_SERVICE_TOKEN_CSRF_BYPASS`) **and** populate a non-empty `allowed_service_token_ids` allowlist (`WORKSPACE_MCP_AUTH_CF_ALLOWED_SERVICE_TOKEN_IDS`, exact-matching the verified JWT `common_name` claim; empty allowlists fail fast at startup). When authenticating via CF service token (no `Authorization` header), the presence of any `CF_Authorization` or built-in session cookie unconditionally enforces CSRF.
  - **Deployment Prerequisite Invariant**: When running in Cloudflare Access mode, **never expose the `workspace-mcp` listening port directly on a public IP bypassing Cloudflare Tunnel / edge firewall** (bind to loopback `127.0.0.1:8080` or a private interface behind `cloudflared` and configure `server.allowed_hosts`) so every external request is mediated by Cloudflare Access edge authentication and JWKS verification.

### 4.6 Routine Operations and Troubleshooting

- **Upgrade `workspace-mcp` without restarting `dind` or running DevContainers**:
  ```bash
  docker compose -f docker-compose.example.yml pull workspace-mcp
  docker compose -f docker-compose.example.yml up -d --no-deps workspace-mcp
  ```
- **Prune DinD build cache and unused images**:
  ```bash
  docker exec workspace-mcp docker system prune -f
  ```
- **UID / GID permissions and non-root compatibility**: `GIT_SAFE_DIRECTORY_WILDCARD` is **disabled (`false`) by default** (`git_workflow` injects per-repo restricted `safe.directory` entries; opt in via `--build-arg GIT_SAFE_DIRECTORY_WILDCARD=true` only if needed for custom `git` invocations). Set `user: "<uid>:<gid>"` in `docker-compose.example.yml` if host mounts use a non-default UID/GID; the entrypoint handles `libnss-wrapper` fallback under `no-new-privileges:true`.
- **Cross-side UID alignment**: Keep UID/GID aligned across the control plane (default `1000:1000`), host workspace directories, and project DevContainers (typically `1000:1000`, or `"updateRemoteUserUID": true` in `.devcontainer/devcontainer.json`).
- **Sync timeouts vs. background tasks**: `run_bash` and `run_python` default to a `30s` timeout and `45s` hard cap; when a synchronous call exceeds the slow-call threshold (`min(25s, 60% of max_sync_timeout)`) or times out, the MCP response includes a read-only `hint` field advising `start_bg` + `bg_task(action="wait")` (only when the caller has effective authorization for both `start_bg` and `bg_task`; omitted on normal fast calls and internal subagent bridge calls). Use `start_bg` or `git_workflow(action=clone|fetch|pull|push, background=true)` for operations expected to exceed 15-20s (including large-repo clone, fetch, pull, or push).
- **`direct` vs. `devcontainer` isolation**: `direct` runs commands directly on the control-plane host/container without container isolation from sibling directories; add `.devcontainer/devcontainer.json` with `runtime.default_mode: "auto"` for isolated Dev Container execution.

## 5. Native Host Deployment (`systemd`)

The host binary archive contains only the static `workspace-mcp` binary and does not install external dependencies automatically. Install `git`, `git-lfs`, `openssh-client`, `python3`, `ripgrep`, `gh` (`>= v2.73.0` required so `forge_workflow(action="pr_edit")` avoids GitHub's deprecated Projects (classic) GraphQL error; the official Docker image bundles a pinned version), `tea`, Docker, and `@devcontainers/cli` as needed. Missing binaries or `exit_code: 127` errors return clear error messages and send SMTP alerts when `notifications.email` is configured.

```ini
# /etc/systemd/system/workspace-mcp.service
[Unit]
Description=workspace-mcp Control Plane Server
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=your-dev-user
Group=your-dev-user
ExecStart=/usr/local/bin/workspace-mcp -config /etc/workspace-mcp/config.yaml
EnvironmentFile=-/etc/workspace-mcp/env
Restart=on-failure
RestartSec=5s
MemoryMax=256M
CPUQuota=200%

[Install]
WantedBy=multi-user.target
```

### Pluggable Ephemeral Preview Links (`--profile preview` + Valkey/Redis Sidecar)

When `preview.redis_url` is empty, `create_preview_link` is not registered. To enable short-lived HMAC-SHA256 signed HTTPS preview links without polluting Git or shared cloud storage:

1. Configure `preview.redis_url` (and `preview.redis_password_env` if needed; never embed passwords in the URL) in `config.yaml`. Leave `preview.signing_secret_env` empty to use an ephemeral per-process HMAC secret (links expire on restart and never reuse the OAuth signing key), or set a dedicated env var with at least 32 bytes (fails closed if configured but empty).
2. Start `valkey/valkey:8-alpine` via `docker compose -f docker-compose.example.yml --profile preview up -d` (`--maxmemory 512mb --maxmemory-policy allkeys-lru --save "" --appendonly no`).
3. Call `create_preview_link(work_dir="ws_...", container_path="/tmp/demo.mp3")` to pull artifacts from a workspace or DevContainer `/tmp` path without modifying `.devcontainer/devcontainer.json`.
- **Zero-CDN Embedded 3D Model Viewer (`.glb`/`.gltf`/`.stl`/`.obj`)**:
  - **Supported formats & constraints**: Self-contained `.glb` (`model/gltf-binary`), `.gltf` (`model/gltf+json`, glTF 2.x only with embedded `data:` buffer/image URIs), `.stl` (`model/stl`, binary & ASCII), and `.obj` (`model/obj`, no `mtllib`) automatically include an optional `viewer_url` pointing to the `//go:embed` pure-JS WebGL viewer. `.blend` (`application/x-blender`) and models referencing external URIs, WASM mesh compression extensions (Draco/Meshopt), or `mtllib` remain download-only via `url` (`viewer_url` omitted).
  - **Security boundaries**: Existing `/preview/<id>` downloads and zero-script `GalleryCSP` remain completely untouched (and never emit `Access-Control-Allow-Origin`). The 3D viewer HTML route `/preview/view3d/<id>` and raw model stream `/preview/view3d/<id>/model` (the `/model` stream supports HTTP `Range`) use domain-separated HMAC signatures (`view3d:<id>:<exp>`, non-replayable against `/preview/<id>`), enforce a sandboxed opaque-origin CSP (`sandbox allow-scripts allow-downloads`, zero inline scripts/styles, zero WASM/Workers, `script-src`/`style-src` locked to `<viewer-base>/preview/assets/`, `connect-src` locked to `<viewer-base>/preview/view3d/`), and only `/preview/view3d/*` and `/preview/assets/*` emit `Access-Control-Allow-Origin: *` (never `Access-Control-Allow-Credentials`).
  - **Cloudflare Access Bypass examples**: When fronted by Cloudflare Access, add Bypass rules matching your `<viewer-base>` (`preview.public_url`):
    - Without reverse-proxy path prefix: `https://mcp.example.com/preview/view3d/*`, `https://mcp.example.com/preview/assets/*` (alongside `https://mcp.example.com/preview/*`)
    - With reverse-proxy path prefix (e.g. `/mcp-prefix`): `https://proxy.example.com/mcp-prefix/preview/view3d/*`, `https://proxy.example.com/mcp-prefix/preview/assets/*` (alongside `https://proxy.example.com/mcp-prefix/preview/*`)

### Pluggable Sideloaded Subagent (`pi`: `review_code`, `dispatch_subagent`, and Optional `POST /v1/review`)

`workspace-mcp` can sideload the [`pi`](https://github.com/earendil-works/pi) coding/review agent without bundling it into the default image (disabled by default; when `sideload.subagent.enabled: false`, neither tool is registered and no extra resources are used):

- **Execution modes (`sideload.subagent.runtime`)**:
  - `runtime: "docker"` (recommended for Compose): `workspace-mcp` lazily launches hardened containers inside the existing `dind` sidecar (ephemeral `--read-only` single-repo containers for `review`, per-repo isolated containers for `dispatch` named via `sideload.subagent.container.name_prefix`).
  - `runtime: "direct"` (native host): invokes a host-installed `pi` binary (`binary: "pi"`). On Linux hosts, both direct `review` and `dispatch` enforce fail-closed Linux Landlock confinement (read-only repo for `review`, repo or role-scoped writable paths for `dispatch`, plus an isolated temporary `HOME`). On non-Linux hosts Landlock is unavailable and the process still holds configured LLM API keys, so `runtime: "docker"` remains recommended for production or multi-client deployments.
- **Credentials & RBAC boundaries**:
  - Only the configured LLM API keys (`sideload.subagent.api_key_envs`, e.g. `["WORKSPACE_MCP_SUBAGENT_API_KEY"]`) are injected into the subagent, while control-plane forge tokens (`GH_TOKEN`/`GITEA_TOKEN`) are stripped; prompts are delivered over `stdin` rather than argv.
  - Under multi-client RBAC, both `review_code` and `dispatch_subagent` are **default-deny**: opt in per client via `allow_subagent_review: true` (read-only) and `allow_subagent_dispatch: true` (write-capable; counts toward the single-writer limit and rejected on `reviewer`).
- **Code review (pure-async MCP `review_code` & synchronous optional HTTP `POST /v1/review`)**:
  - Supports `mode: "diff"` (default), `mode: "full"` (full-repo or `paths` subtree audit), `mode: "security"` (exploitable security audit suppressing non-security style Nits), and `mode: "arch"` (architecture and trade-off review; `security`/`arch` use diff scope when `base_ref` is set and repo/paths inventory otherwise), plus optional `exclude_paths` (applied to both git inventory/diff collection and prompt suppression), `exclude_categories`, `min_severity` (`nit`/`medium`/`blocker`), and `serial_modules` (deterministic module-directory serial sharding for `full`/`diff`/`security`/`arch` with per-shard `timeout_sec` and one aggregated report/notification), inside isolated detached git worktrees under `<workspace.root>/.workspace-mcp-review/` (auto-cloning allowlisted repos for cold CI runs and cleaning up afterward).
  - `config.example.yaml` includes pre-filled `review_prompt` and `full_review_prompt` defaults for customizing `diff`/`full` modes (inline or via `review_prompt_file` / `full_review_prompt_file`); `security` and `arch` modes use dedicated built-in prompt templates and are not overridden by `review_prompt`/`full_review_prompt`.
  - `diff` mode injects `--name-status`/`--stat` summaries plus a bounded unified diff patch (`git diff -M -C`, `sideload.subagent.review_max_diff_bytes`, default `65536` = 64 KiB, `0` uses the default, max `524288` = 512 KiB; overridable via `WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES`), truncating cleanly while directing the reviewer to `read`/`grep` remaining files; post-processing also emits bounded `Relocated / Unchanged Code Blocks` and same-package Go symbol-level secondary diffs (stdlib `go/parser` + `go/ast` only; cross-package moves and moved+modified code remain under full review, failing open on errors or size limits).
  - For GitHub/Gitea Actions CI, optionally enable `sideload.subagent.review_http.enabled: true` with an independent `sideload.subagent.review_http.bearer_token_env` (e.g. `WORKSPACE_MCP_REVIEW_HTTP_TOKEN`) to expose **only** `POST /v1/review` (task dispatch is never exposed over HTTP).
- **Pure-async task dispatch (`dispatch_subagent`)**:
  - Always runs asynchronously and returns `task_id` immediately without blocking the caller session; supports optional `title` and `session_id` resume.
  - On completion, `workspace-mcp` parses `pi --mode json` into a structured summary (`Session ID`, `Stop Reason`, `Tool Calls`, `Final Output`, `Error`) appended to `bg_task(action="wait")` and delivered to all enabled notification channels via `MultiNotifier`: SMTP email (for automatic Gemini email-trigger wake-up), optional HTTP Webhook (`notifications.webhook`, with optional Bearer auth and HMAC-SHA256 `X-Workspace-MCP-Signature-256` signature for IM/mobile push or downstream automation), with configurable kind/duration filtering (`notifications.always_notify_kinds` defaulting to `["review", "subagent", "clone", "git", "devcontainer"]`, `notifications.min_bg_duration` defaulting to `30s` for short-lived `bg`/`shell` tasks, and per-task `start_bg(notify=true|false)` overrides), and the built-in `/tasks` async status dashboard (`server.tasks_ui_enabled: true`, `client_id` + admin password login, browser desktop alerts, and configurable `execution.bg_task_retention` defaulting to `48h`).

### Tool-Level Structured Audit Logging & Per-Platform Usage Analytics

Every MCP `tools/call` invocation emits a structured JSON `slog.Info` record with `msg: "mcp tool call"` (never logging secrets, raw bearer tokens, file contents, or command payloads), making it straightforward to audit and measure per-platform usage across Gemini, ChatGPT, and CLI clients:

| Field | Type | Description |
|---|---|---|
| `msg` | string | Always `"mcp tool call"` |
| `client_id` | string | Authenticated built-in OAuth `client_id` (empty string for Cloudflare Access, external IdP, or local dev bypass) |
| `tool_name` | string | Invoked MCP tool name (e.g. `read_file`, `run_bash`, `git_workflow`, `forge_workflow`) |
| `project` | string | Resolved canonical repository ID (`<host>/<owner>/<repo>`) when applicable (omitted for non-project tools such as `list_workspaces`) |
| `status` | string | Outcome: `ok`, `denied` (rejected by RBAC), or `error` (tool/validation failure) |
| `duration_ms` | integer | End-to-end tool call duration in milliseconds |
| `error_kind` | string | Emitted only when `status` is `denied` or `error`; low-cardinality classification enum (`authz_denied`, `invalid_input`, `not_found`, `patch_parse_error`, `patch_context_mismatch`, `policy_blocked`, `conflict_busy`, `timeout`, `upstream_error`, `internal_error`) |
| `error_summary` | string | Emitted only when `status` is `denied` or `error`; single-line, secret-redacted diagnostic summary capped at 160 bytes (strips source snippets from patch mismatch errors) |

Example `jq` aggregation queries against `docker compose logs --no-log-prefix workspace-mcp`:

```bash
# 1. Total tool calls per client_id
docker compose logs --no-log-prefix workspace-mcp   | jq -Rs 'split("\n") | map(fromjson? | select(.msg == "mcp tool call")) | group_by(.client_id) | map({client_id: .[0].client_id, calls: length})'

# 2. Call counts and average duration by client_id and tool_name
docker compose logs --no-log-prefix workspace-mcp   | jq -Rs 'split("\n") | map(fromjson? | select(.msg == "mcp tool call")) | group_by([.client_id, .tool_name]) | map({client_id: .[0].client_id, tool: .[0].tool_name, calls: length, avg_ms: ((map(.duration_ms) | add) / length | round)})'

# 3. Inspect RBAC denials (denied) and tool errors (error)
docker compose logs --no-log-prefix workspace-mcp   | jq -R 'fromjson? | select(.msg == "mcp tool call" and (.status == "denied" or .status == "error")) | {time, client_id, tool_name, project, status, error_kind, error_summary, duration_ms}'
```


### Deployment Hardening: Optional Rootless DinD & Sidecar Resource Limits

For production or multi-project self-hosted deployments, you can further tighten host isolation and resource boundaries around the DinD and sidecar containers:

1. **Optional Rootless DinD (`docker:27-dind-rootless`)**:
   - Set `DOCKER_DIND_IMAGE=docker:27-dind-rootless` in `.env` to run the nested Docker daemon inside a rootless user namespace rather than as container UID 0.
   - **Prerequisites & Trade-offs**:
     - The host Linux kernel must allow unprivileged user namespaces (`kernel.unprivileged_userns_clone=1` on older Debian/Ubuntu kernels) and support `fuse-overlayfs` / native rootless `overlay2`.
     - Container bind-mount UID/GID ownership on `/workspaces` maps through the rootless subuid range (`1000` inside `dind-rootless` maps to `root` inside nested containers); align `workspace-mcp`'s `user:` and host `./workspaces` directory permissions accordingly.
     - Note that `docker:27-dind-rootless` still requires `privileged: true` (or explicit seccomp/apparmor unconfined + `/dev/fuse`) on the outer DinD container in Compose, while significantly reducing root-equivalent exposure inside nested containers.
2. **Sidecar Resource Limits (`mem_limit`, `cpus`, `pids_limit`)**:
   - `docker-compose.example.yml` sets explicit `mem_limit`, `cpus`, and `pids_limit` on `workspace-mcp` (`512m` / `2.0` / `512`), `cloudflared` (`128m` / `0.5` / `128`), `rclone-sync` (`128m` / `0.5` / `128`), and `valkey-preview` (`640m` / `0.5` / `128`).
   - Uncomment and size `mem_limit`, `cpus`, and `pids_limit` on the `dind` service (for example `4g` / `4.0` / `1024`) to cap total memory and process counts across all nested Dev Containers and subagent runs.
3. **Auth & Endpoint Hardening Defaults**:
   - `auth.oauth.builtin.signing_secret_env`, when set, must be at least **32 bytes** (256 bits) or startup fails fast; weak/short (`< 12` chars) or placeholder admin passwords emit a startup warning log.
   - Optional `POST /v1/review` enforces per-IP `sideload.subagent.review_http.rate_limit_per_min` (default `10`, returning `429 Too Many Requests`) **before** Bearer token authentication to throttle unauthenticated brute-force probes, alongside configurable `sideload.subagent.review_http.max_concurrent` (default `2`, returning `503 Service Unavailable`).
4. **Landlock Signal/Network Isolation & Bare-Metal `yama.ptrace_scope`**:
   - On Linux >= 6.12 (Landlock ABI >= 6), the control-plane `DirectExecutor` sandbox automatically enables `LANDLOCK_SCOPE_SIGNAL` and `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` to prevent sandboxed child processes from signaling PID 1 (`workspace-mcp`) or connecting to abstract Unix sockets.
   - If control-plane direct commands do not require outbound network access, set `execution.sandbox.block_tcp: true` (or `WORKSPACE_MCP_SANDBOX_BLOCK_TCP=true`) on Linux >= 6.7 (Landlock ABI >= 4) to block all outbound TCP `connect()` calls from sandboxed processes and prevent SSRF against internal sidecars (`rclone`, `valkey`, `dind`).
   - **Bare-metal Linux (`systemd`) recommendation**: Verify `kernel.yama.ptrace_scope >= 1` (e.g., set `kernel.yama.ptrace_scope = 1` in `/etc/sysctl.d/99-workspace-mcp.conf` and run `sysctl --system`) so same-UID sandboxed child processes cannot `ptrace` the parent `workspace-mcp` process.

## 6. Connecting External Blender / ComfyUI MCP Servers (`sideload.mcp_servers`)

`workspace-mcp` does **not** hardcode Blender or ComfyUI runtimes. Run them as separate, operator-managed Streamable HTTP MCP servers and bridge their tools via `sideload.mcp_servers` in either `"direct"` mode (`<tool_prefix>_<tool>`) or `"action"` aggregate mode (single `<tool_prefix>` tool with built-in `action="describe"` introspection and optional `compact_descriptions: true`).

1. Start each external MCP server listening only on loopback or a private network interface (for example, Blender MCP on `http://127.0.0.1:8765/mcp` and ComfyUI MCP on `http://127.0.0.1:8766/mcp`). Protect them with bearer tokens injected from environment variables.
2. Add sanitized `sideload.mcp_servers` entries in `config.yaml` (never commit literal tokens; reference env vars via `headers_env`):

```yaml
sideload:
  mcp_servers:
    - name: "blender"
      enabled: true
      url: "http://127.0.0.1:8765/mcp"
      tool_prefix: "blender"
      expose_mode: "direct"        # "direct" (default) | "action"
      compact_descriptions: false  # true trims descriptions / renders compact 1-line signatures
      required: false
      headers_env:
        Authorization: "BLENDER_MCP_AUTH_HEADER"
      read_only_tools: ["get_scene_info", "get_object_info"]
      trust_readonly_hint: false
      timeout: "30s"
      max_concurrent: 4
    - name: "comfyui"
      enabled: true
      url: "http://127.0.0.1:8766/mcp"
      tool_prefix: "comfyui"
      expose_mode: "action"        # Recommended for tool-heavy servers to reduce prompt footprint
      compact_descriptions: true
      required: false
      headers_env:
        Authorization: "COMFYUI_MCP_AUTH_HEADER"
      read_only_tools: ["list_models", "get_queue"]
      trust_readonly_hint: false
      timeout: "30s"
      max_concurrent: 2
```

3. Grant explicit per-client access under `auth.oauth.builtin.clients.<id>.sideload_allowed_tools` using canonical `<prefix>_<action>` keys (for example, `["blender_get_scene_info", "comfyui_list_models"]`)—switching `expose_mode` between `"direct"` and `"action"` requires zero RBAC config changes. Because `trust_readonly_hint` defaults to `false`, any tool omitted from `read_only_tools` is classified as a **write** tool and requires a `developer` client plus `AuthorizeSideloadWrite`. In `"action"` mode, audit logs keep `tool_name="<prefix>"` and add a low-cardinality `action_key` (`<prefix>_<action>` or `<prefix>/describe`).
4. Ensure `server.write_timeout` satisfies `timeout + 1s <= server.write_timeout`, and export `BLENDER_MCP_AUTH_HEADER` / `COMFYUI_MCP_AUTH_HEADER` in the service environment (for example, `.env` or systemd `EnvironmentFile`).
5. Restart `workspace-mcp` after adding or updating downstream tools because discovery is strictly one-shot at startup; exposed tool name and canonical RBAC key collisions with built-in tools, fixed sideload specs, `custom_api_tools`, or other MCP servers fail fast during startup. In `"action"` mode, remote tools literally named `"describe"`, servers with 0 allowed tools, or schemas outside the `internal/schema` safe subset fail discovery for that server (`required: true` aborts startup; `required: false` skips with a warning).

### Standard Artifact-Bridging & Preview Loop (via `/assets-inbox/<tool>:ro`, `shared_assets`, and `create_preview_link`)

Externally deployed ComfyUI and Blender MCP servers typically write generated images, renders, or `.glb`/`.stl`/`.obj` exports to host directories. Meanwhile, `workspace-mcp` inside its container restricts `create_preview_link` (including the zero-CDN 3D viewer) and `read_media` strictly to `/workspaces/<host>/<owner>/<repo>/...` or DevContainer-internal paths, and should never expose raw host filesystem paths to remote models.

#### Prerequisites

- **Assets config**: Configure `sideload.assets.inbox_dir: "/assets-inbox"` in `config.yaml` (and if exporting via outbox, also set `sideload.assets.outbox_dir: "/assets-outbox"`, grant per-client `allow_shared_space_write: true`, and initialize outbox volume ownership as noted in item 2 below).
- **Write-capable client**: `shared_assets(action="import")` writes into the target repository workspace and is gated by `AuthorizeBuiltinWrite` (read-only/`reviewer` clients can `list`, but cannot `import`).
- **Preview links (optional)**: `create_preview_link` is registered whenever `preview.redis_url` is non-empty (start `--profile preview` when using the bundled Valkey sidecar; if `preview.redis_url` is set while Redis/Valkey is unreachable, startup fails fast; when unset, use the always-available read-only `read_media` tool for 2D images/audio).

The recommended production pattern merges the following additional-mounts excerpt into the existing `workspace-mcp` service in `docker-compose.example.yml` (keeping existing `config.yaml`, `/workspaces`, and `dind_certs_client` mounts), bind-mounting each external tool's output directory as a **read-only subdirectory** into `workspace-mcp` only (**never into `rclone-sync`**):

```yaml
# Additional-mounts excerpt — merge into the workspace-mcp service in docker-compose.example.yml
services:
  workspace-mcp:
    extra_hosts:
      - "host.docker.internal:host-gateway" # Required only when external MCP servers run on the host
    volumes:
      - workspace_mcp_inbox:/assets-inbox:ro
      - /path/to/comfyui/output:/assets-inbox/comfyui:ro
      - /path/to/blender-output:/assets-inbox/blender:ro
      - workspace_mcp_outbox:/assets-outbox:rw # Optional: required only when outbox_dir is enabled
```

#### Standard Agent Loop

1. The external ComfyUI or Blender MCP server writes images, render frames, or `.glb`/`.stl`/`.obj` artifacts to its host output directory.
2. The model calls `shared_assets(action="list")` to discover `comfyui/<file>` or `blender/<file>` (`list` defaults to `max_depth=2`; for deeper subdirectories such as `comfyui/batch1/frame.png`, pass `sub_dir="comfyui"` or increase `max_depth` up to `5`), then `shared_assets(action="import")` to copy the artifact into the target repository workspace.
3. The model calls `create_preview_link` (2D image/comparison gallery or zero-CDN 3D model viewer) or `read_media` for visual inspection and user review.

#### Production Gotchas & Security Boundaries

1. **Bridged artifacts stay isolated from cloud sync**: When `sync_payload` is configured as a cloud-to-inbox pull (for example, rclone `/sync/copy`) and the host output directories are bind-mounted `:ro` exclusively on `workspace-mcp`, bridged host output contents stay outside `rclone-sync`'s visible volume (`rclone-sync` only sees the pre-created empty mountpoint directories in the shared volume), preventing accidental upload or deletion of bridged tool outputs.
   - **Namespace shadowing note**: Subdirectory bind mounts shadow any same-named top-level folders inside `workspace_mcp_inbox`. If cloud-synced content may contain `comfyui/` or `blender/`, mount under a dedicated reserved prefix (for example, `/assets-inbox/host-tools/comfyui`).
2. **Pre-creating mountpoints on a read-only parent volume (Docker / `runc` gotcha)**: When the parent volume `workspace_mcp_inbox:/assets-inbox:ro` is mounted read-only, `runc` cannot automatically `mkdir` nested mountpoints at container startup and fails with:
   `create mountpoint for /assets-inbox/blender mount: read-only file system`.
   Note that `docker-compose.example.yml` declares `workspace_mcp_inbox` without a top-level `name:`, so Docker Compose creates `<compose_project>_workspace_mcp_inbox`. Pre-create the empty mountpoint directories on the **actual Compose volume's writable side** before starting `workspace-mcp`:
   ```bash
   # Option A: run after --profile assets-sync is up and before (re)starting workspace-mcp (use Option B if rclone-sync runs non-root)
   docker exec <rclone-sync-container> mkdir -p /assets-inbox/comfyui /assets-inbox/blender

   # Option B (recommended): derive the exact volume name from your active Compose project (-p / COMPOSE_PROJECT_NAME, or create the volume via Compose first), verify it, then initialize via a one-shot container
   docker volume ls --filter name=workspace_mcp_inbox
   docker run --rm -v <compose_project>_workspace_mcp_inbox:/assets-inbox:rw alpine:3.20 \
     mkdir -p /assets-inbox/comfyui /assets-inbox/blender
   ```
   - **Optional `workspace_mcp_outbox` ownership initialization**: Fresh Compose named volumes default to `root:root` (`0755`), whereas `workspace-mcp` runs as UID/GID `1000:1000`. If enabling `outbox_dir: "/assets-outbox"`, initialize volume ownership first (or align Compose `user:`), otherwise `shared_assets(action="export")` fails with `EACCES`:
     ```bash
     docker run --rm -v <compose_project>_workspace_mcp_outbox:/assets-outbox:rw alpine:3.20 \
       chown -R 1000:1000 /assets-outbox
     ```
3. **Host output directory UID/GID readability**: `workspace-mcp` runs as non-root user `workspace` (UID/GID `1000:1000` by default). Ensure `/path/to/comfyui/output`, `/path/to/blender-output`, and generated files are readable by that UID/GID (or align `user:` in Compose); otherwise a root `shared_assets(action="list")` may silently hide unreadable subdirectories while `shared_assets(action="import")` (or an explicit `sub_dir`) fails with `EACCES`.
4. **Reaching host-side MCP servers from inside Docker (`host.docker.internal` + authenticated proxy)**:
   - When `blender-mcp` or `comfyui-mcp` runs on the Docker host, add `extra_hosts: ["host.docker.internal:host-gateway"]` to `workspace-mcp` as shown above and point `sideload.mcp_servers[].url` to `http://host.docker.internal:<port>/mcp`. `workspace-mcp` already recognizes `host.docker.internal` as a built-in local/private host—do **not** enable `allow_private_dns: true` for it (only enable `allow_private_dns: true` when using custom internal DNS hostnames).
   - When exposing the host Streamable HTTP MCP endpoint, enforce three security requirements:
     1. **Bind only to the Docker bridge gateway IP (matching `host.docker.internal`) or to the exact host private IP configured in `sideload.mcp_servers[].url`** (never expose directly on public interfaces);
     2. **Allow `Host: host.docker.internal:<port>`** (when using `mcp-proxy`, configure its allowed-host option for `host.docker.internal:<port>` per your proxy version);
     3. **Enforce Bearer token / API key authentication** at the proxy or fronting reverse proxy (e.g., Caddy/Nginx or the proxy's native auth flag) matching `workspace-mcp`'s `headers_env.Authorization` secret injected via environment variables (never commit tokens to Git or leave an unauthenticated MCP port open on the Docker bridge).
