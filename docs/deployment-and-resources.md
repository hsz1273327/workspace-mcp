# 部署指南与资源占用预估

本文档提供 `workspace-mcp` 在家庭服务器（如 NUC8 / NAS）部署时的量化资源预算、推荐调优参数、Cloudflare Zero Trust / OAuth 2.0 接入示例、可选共享素材收件箱 Sidecar 配置与完整部署步骤（支持 **Docker Compose + DinD Sidecar** 与 **宿主机原生 `systemd`** 两种完整支持 `.devcontainer` 的方案）。

## 1. 组件资源占用预估

| 组件 | 空闲 CPU | 空闲内存 (RSS) | 峰值内存 / 磁盘估算 | 说明 |
| --- | --- | --- | --- | --- |
| **`workspace-mcp`（Go 控制面）** | < 0.1% | 12 – 20 MiB | 约 35 – 180 MiB（调用 `devcontainer` CLI 时短暂升高） | 多阶段 `debian:bookworm-slim` 瘦身镜像（剔除 `npm`/`npx`/`yarn`/`corepack` 与 Node 头文件并裁剪 `tea` 体积；内置 `node`、`@devcontainers/cli`、`docker`/`buildx`/`compose`、`git`、`git-lfs`、`openssh-client`、`gh`、`tea`、`python3` 与 `ripgrep`） |
| **`dind` Sidecar（`docker:27-dind`）** | < 0.5% | 60 – 100 MiB | 视 Dev Container 数量与独立镜像卷大小而定 | Docker Compose 默认随控制面一同启动，隔离 AI 拉起的 Dev Container |
| **`cloudflared`（Cloudflare Tunnel，可选）** | < 0.5% | 25 – 45 MiB | 50 – 80 MiB | 负责出站 TLS 隧道与 Access 接入，无需公网开放端口 |
| **`rclone-sync` Sidecar（`rclone/rclone:1.68`，可选）** | < 0.1% | 10 – 25 MiB | 约 40 – 128 MiB（同步大文件时短暂升高） | `--profile assets-sync` 按需启用，隔离云盘 OAuth 凭据并通过共享卷向 `workspace-mcp` 提供只读素材收件箱 |
| **轻量 Dev Container（Go / Node / Python）** | < 1% | 150 – 500 MiB / 容器 | 1 – 2 GiB（构建/测试期） | 按需启动，默认闲置 `2h` 自动停止回收 |
| **重型构建（Rust / C++ / 多服务）** | 突发型 | 300 – 800 MiB / 容器 | 2 – 6 GiB | 建议配合 `max_bg_tasks` 控制并发数 |
| **任务日志目录（`task_log_dir`）** | — | — | 50 – 500 MiB | 受 `task_log_retention` 定期自动清理（默认 7 天） |

### 控制面内存上限公式

```text
控制面峰值内存 ≈ 20 MiB (Go 运行时与基础服务)
               + max_bg_tasks × 1 MiB              (活跃后台任务滑动内存窗口)
               + max_retained_bg_tasks × ≤1 MiB    (保留的已完成任务内存窗口)
               + 并发同步命令数 × ≤4 MiB           (同步命令内存上限)
               + devcontainer CLI 短暂峰值 (~100 MiB，仅冷启动期间)
```

- **默认配置（`max_bg_tasks: 8`、`max_retained_bg_tasks: 32`）**：日常控制面常驻内存约 **20 – 35 MiB**，建议 Compose 容器限制 `mem_limit: 512m` 为 Node.js `devcontainer` CLI 留足冷启动余量。
- **紧凑配置（适合 8 GB RAM NUC8 / NAS）**：设为 `max_bg_tasks: 4`、`max_retained_bg_tasks: 16`、`devcontainer_idle_ttl: "1h"`、`task_log_retention: "72h"`，既控制日志内存，也防止闲置 Dev Container 长期占内存。

## 2. 内置效率与资源优化机制

1. **有界内存滑动窗口**：同步命令（4 MiB）与后台任务（1 MiB）均设内存上限，完整日志流式落盘，杜绝长构建 OOM。
2. **任务历史淘汰 + 过期日志清理**：后台定期自动清理超过 `task_log_retention` 的历史 `.log` 文件（保留仍在运行的任务日志），并按 `max_retained_bg_tasks` 淘汰最旧已完成任务释放内存。
3. **按需拉起与空闲 Dev Container 回收**：首次调用带 `.devcontainer/devcontainer.json` 的仓库时按需执行 `devcontainer up`（同仓库单飞互斥防并发重复拉起）；默认 `runtime.devcontainer_idle_ttl` 为 `"2h"`（启用时最低允许 `"1h"`，设为 `"0s"` 可关闭）。存在运行中同步/后台任务的仓库自动豁免回收，命令结束与同仓库只读/轮询工具访问均会自动续期，彻底闲置超期后仅执行 `docker stop`（不删容器/缓存），下次调用秒级恢复。
4. **容器内孤儿进程清理**：每次 `devcontainer exec` 自动注入 `WORKSPACE_MCP_EXEC_ID`，在超时或 `kill_bg` 时自动清理容器内该次任务派生的残留子孙进程。
5. **代码检索加速**：镜像与宿主机安装 `rg`（ripgrep）时，`search_code` 自动走流式 `rg` 加速路径并在达到 `max_results` 时提前结束进程；未安装时透明回退到内置 Go 遍历器。

## 3. 部署模式选择

| 部署模式 | 路径映射要求 | 隔离性与运维特点 |
| --- | --- | --- |
| **Docker Compose（内置 DinD Sidecar，容器化推荐）** | 宿主机任意目录 -> `/workspaces`（零路径耦合） | 一条 `docker compose up -d` 开箱支持全部核心工具（含 `run_control_cli`、`read_image` 及 `git`/`git-lfs`/`openssh-client`/`gh`/`tea`/`python3`/`ripgrep`）及 `.devcontainer`；`workspace-mcp` 本体非 root 非特权；AI 拉起的 Dev Container 关在独立 `dind` 中，与宿主机 Gitea/NAS 等其他容器彻底隔离；升级 `workspace-mcp` 不会中断运行中的 Dev Container |
| **宿主机原生二进制 + `systemd`** | 直接使用宿主机真实路径 | 单二进制零侵入、内存开销最低、直接复用宿主机现有 Docker 镜像缓存；宿主机缺工具时直接报错，若已配置 SMTP 邮件通知则自动发送缺工具告警 |

> **为什么推荐 DinD Sidecar，而不是将 `docker:dind` 作为基镜像或直接挂载宿主机 `/var/run/docker.sock`（DooD）？**
> - **对比单容器 `FROM docker:dind`**：Sidecar 模式让 `workspace-mcp` 保持非特权单进程，升级/重启 `workspace-mcp` 时不会把 `dind` 里正在运行的 Dev Container 一起杀掉。
> - **对比宿主机 `/var/run/docker.sock`（DooD）**：挂载宿主机 Docker Socket 既要求宿主机与容器工作区路径 1:1 完全同名，又等价于把整台宿主机所有容器的 root 控制权暴露给控制面；DinD Sidecar 彻底解耦路径并隔离宿主机生产容器。

## 4. Docker Compose 完整部署指南

### 4.1 准备工作区目录（规范三段式布局）

`workspace-mcp` 统一采用 `<workspace.root>/<host>/<owner>/<repo>` 目录结构。先在宿主机任意位置准备好工作区父目录并克隆仓库，例如 `/srv/workspaces`：

```bash
mkdir -p /srv/workspaces/github.com/example-org
git clone https://github.com/example-org/demo.git /srv/workspaces/github.com/example-org/demo
```

### 4.2 配置 `.env` 与 `config.yaml`

在部署目录复制脱敏模板（切勿提交到 Git）：

```bash
cp .env.example .env
cp config.example.yaml config.yaml
```

1. **编辑 `.env`**：
   - 设置 `WORKSPACE_MCP_HOST_WORKSPACES=/srv/workspaces`（可指向宿主机任意目录，无需与容器内 `/workspaces` 同名）。
   - 如需在国内网络加速拉取镜像，可将 `WORKSPACE_MCP_IMAGE` 与 `DOCKER_DIND_IMAGE` 切换为对应镜像站前缀（如 `ghcr.nju.edu.cn/hsz1273327/workspace-mcp:latest`）。
   - `DOCKER_HOST` / `DOCKER_TLS_VERIFY` / `DOCKER_CERT_PATH` 已在 `docker-compose.example.yml` 中默认指向 `dind` Sidecar（并在 `.env.example` 中以注释列出默认值），一般无需修改。
2. **编辑 `config.yaml`**：
   - 容器内监听地址必须设为 `server.listen_addr: "0.0.0.0:8080"`（宿主机端口已在 `docker-compose.example.yml` 中限定仅绑定 `127.0.0.1:8080`）。
   - 保持 `workspace.root: "/workspaces"`。
   - 生产环境填写 `auth.cloudflare_access.team_domain` 与 `audience`（或配置 `auth.mode: "oauth"`，保持 `local_dev_bypass: false`）。
   - **本地免鉴权试跑提示**：安全校验强制禁止在 `0.0.0.0` 上开启 `auth.local_dev_bypass: true`（仅允许回环地址 `127.0.0.1` / `localhost`）。若尚未配置 Cloudflare Access，想在 Docker 中先做本地冒烟测试，可将 `listen_addr` 保持 `"127.0.0.1:8080"` + `local_dev_bypass: true` 并通过 `docker exec workspace-mcp` 在容器内访问 `http://127.0.0.1:8080/mcp`，或直接填写占位 `team_domain`/`audience` 验证 `401` 拦截后再接入真实 Access。
   - `runtime.devcontainer_idle_ttl` 默认为 `"2h"`（最低 `"1h"`，设为 `"0s"` 关闭），一般保持默认即可。
3. **可选：挂载宿主机 Git / SSH / `gh` / `tea` 凭据（供 `run_control_cli` 控制面复用）**：
   - `run_control_cli` 始终在 DevContainer 外的控制面直接以参数数组执行（不经 Shell），而 `run_bash` 与 `start_bg` 禁止直接调用 `gh` 和 `tea`，确保凭据仅保留在控制面边界内、不暴露给 DevContainer。
   - 如需通过 `run_control_cli` 执行 `git pull`/`git push`（SSH 私有仓库）或用 `gh`/`tea` 读写工单、PR 与里程碑，可在 `docker-compose.example.yml` 中取消注释 `~/.ssh`、`~/.gitconfig`、`~/.config/gh`、`~/.config/tea` 的只读挂载项（Compose 已默认设置 `HOME=/home/workspace`，即使覆盖 `user: "1000:1000"` 也能正确发现凭据），并可按需在 `config.yaml` 的 `execution.control_cli` 中自定义白名单/黑名单策略。
4. **可选：启用共享只读素材收件箱与 `rclone rcd` Sidecar（`--profile assets-sync`）**：
   - 未配置 `assets.inbox_dir` 时，MCP 不会注册 `list_inbox` / `import_asset` / `sync_inbox`，完全零负担。
   - 若希望让 AI 从网盘（Google Drive、OneDrive、S3/R2、WebDAV 等任意 rclone 后端）拉取美术/音频素材再导入具体项目：
     1. 先在宿主机通过 `rclone config` 生成 `rclone.conf` 并放至 `.env` 中 `WORKSPACE_MCP_RCLONE_CONFIG_DIR` 指定的目录（注意使用明确的绝对路径或相对路径，Docker Compose 不展开 `~`）。
     2. 在 `.env` 中设置强密码 `WORKSPACE_MCP_ASSETS_SYNC_PASSWORD`（启用 `--profile assets-sync` 时必填，未设置则 Sidecar 启动即 fail-fast 退出）。
     3. 在 `docker-compose.example.yml` 的 `workspace-mcp.volumes` 中取消注释 `- workspace_mcp_inbox:/assets-inbox:ro`。
     4. 在 `config.yaml` 中启用 `assets` 段：
        ```yaml
        assets:
          inbox_dir: "/assets-inbox"
          sync_url: "http://rclone-sync:5572/sync/copy"
          sync_payload: '{"srcFs":"gdrive:workspace-mcp-inbox","dstFs":"/assets-inbox"}'
          sync_basic_auth_user: "syncbot"
          sync_basic_auth_password_env: "WORKSPACE_MCP_ASSETS_SYNC_PASSWORD"
          sync_timeout: "30s"
        ```
     5. 使用 `docker compose -f docker-compose.example.yml --profile assets-sync up -d` 启动即可。云盘 OAuth Token 仅留在 `rclone-sync` Sidecar 中，`workspace-mcp` 对共享卷仅拥有只读权限。

### 4.3 启动服务

```bash
# 默认启动 workspace-mcp + DinD Sidecar（开箱支持 .devcontainer）
docker compose -f docker-compose.example.yml up -d

# 如需同时启动 Cloudflare Tunnel Sidecar：
docker compose -f docker-compose.example.yml --profile tunnel up -d

# 如需同时启动可选 rclone rcd 素材同步 Sidecar（可与 --profile tunnel 叠加）：
docker compose -f docker-compose.example.yml --profile tunnel --profile assets-sync up -d
```

### 4.4 部署后验收检查

```bash
# 1. 确认 dind 与 workspace-mcp 均处于 healthy 状态
docker compose -f docker-compose.example.yml ps

# 2. 检查控制面健康端点
curl -s http://127.0.0.1:8080/healthz

# 3. 确认 workspace-mcp 已通过 TLS 连通 dind 且常用 CLI 均就绪
docker exec workspace-mcp docker info --format '{{.ServerVersion}}'
docker exec workspace-mcp devcontainer --version
docker exec workspace-mcp sh -c 'python3 --version && git --version && git lfs version && gh --version | head -n1 && tea --version'
```

若第 3 步均正常输出版本号，即可向包含 `.devcontainer/devcontainer.json` 的仓库发起 `run_bash` 工具调用：首次调用会自动触发 `devcontainer up` 拉起容器（冷启动耗时取决于镜像拉取/构建时间），后续调用自动复用运行中容器。

### 4.5 Cloudflare Tunnel、Host 白名单与远端 MCP 客户端接入

1. **Cloudflare Tunnel 路由与 `server.allowed_hosts`（必读）**：
   - 在 Cloudflare Zero Trust → **Networks → Tunnels** 创建隧道并将 Token 填入 `.env` 的 `CLOUDFLARE_TUNNEL_TOKEN`（启用 `--profile tunnel` 启动）。
   - 添加 Public Hostname，例如 `mcp.example.com`，Service 指向 `http://workspace-mcp:8080`（若宿主机原生运行 `cloudflared`，指向 `http://127.0.0.1:8080`）。
   - **重要**：Go MCP SDK 默认开启 localhost 防 DNS Rebinding 保护。若未配置 `server.allowed_hosts`，Cloudflare Tunnel 透传的公网 `Host: mcp.example.com` 会被拦截并返回 `403 Forbidden: invalid Host header`。请在 `config.yaml` 中添加：
     ```yaml
     server:
       allowed_hosts:
         - "mcp.example.com"
     ```
     （或通过环境变量 `WORKSPACE_MCP_ALLOWED_HOSTS=mcp.example.com` 注入；替代方案是在 `cloudflared` / 控制台配置 `HTTP Host Header` 覆写为 `127.0.0.1:8080`）。
2. **模式 A：Cloudflare Access（适合支持自定义 Header 的客户端，如 CLI / IDE）**：
   - 在 **Access → Applications** 创建 Self-hosted Application，域名填 `mcp.example.com`。
   - 复制生成的 **Application Audience (AUD) Tag** 填入 `config.yaml` 的 `auth.cloudflare_access.audience`，并将 Team 域名（`https://<your-team>.cloudflareaccess.com`）填入 `team_domain`。
   - 为非交互式远端 MCP 客户端创建 **Service Token**，请求 `/mcp` 时由 Cloudflare Access 校验并向源站注入 `Cf-Access-Jwt-Assertion` 请求头：
     ```json
     {
       "mcpServers": {
         "workspace-mcp": {
           "url": "https://mcp.example.com/mcp",
           "headers": {
             "CF-Access-Client-Id": "<your-service-token-client-id>",
             "CF-Access-Client-Secret": "<your-service-token-client-secret>"
           }
         }
       }
     }
     ```
3. **模式 B：标准 MCP OAuth 2.0（推荐用于 Gemini 网页版等仅支持 OAuth 的远端连接器）**：
   - **注意**：Gemini 网页版自定义 MCP 连接器（`gemini.google.com/customize/connectors`）由 Google 后端发起请求，既不支持自定义 `CF-Access-*` 请求头，也不会携带浏览器中的 `CF_Authorization` Cookie；因此需使用标准 OAuth 2.0 模式（若同时需兼容 Service Token 客户端，可设 `auth.mode: "both"`，并在 Cloudflare Access 中为 `/.well-known/oauth-protected-resource*` 与 `/mcp` 配置 Bypass 策略让 `workspace-mcp` 自行验签）。
   - 以 **Google OAuth** 为例的配置示例：
     ```yaml
     server:
       allowed_hosts:
         - "mcp.example.com"
     auth:
       local_dev_bypass: false
       mode: "oauth"
       oauth:
         public_url: "https://mcp.example.com"
         issuer: "https://accounts.google.com"
         audience: "<your-google-oauth-client-id>.apps.googleusercontent.com"
         allowed_emails:
           - "you@gmail.com"
     ```
   - 在 Gemini 网页版连接器页面填写 MCP URL `https://mcp.example.com/mcp`，选择 **OAuth 2.0** 并填入同一组客户端 ID 与密钥、将页面提供的重定向 URI 添加到 Google Cloud OAuth 客户端白名单即可完成授权并调用全部工具（16 个常驻工具 + 按需启用的最多 3 个素材收件箱工具）。服务端会强制校验 `allowed_emails` / `allowed_subjects`，非白名单账号将返回 `403 Forbidden`。

### 4.6 日常运维与常见问题

- **仅升级 `workspace-mcp` 而不重启 `dind`（保持运行中的 Dev Container 不断线）**：
  ```bash
  docker compose -f docker-compose.example.yml pull workspace-mcp
  docker compose -f docker-compose.example.yml up -d --no-deps workspace-mcp
  ```
- **清理 DinD 内积累的构建缓存与旧镜像**：
  ```bash
  docker exec workspace-mcp docker system prune -f
  ```
- **UID / GID 写入权限对齐**：镜像默认启用 `GIT_SAFE_DIRECTORY_WILDCARD=true`（安全加固自构建可通过 `--build-arg GIT_SAFE_DIRECTORY_WILDCARD=false` 关闭），默认非 root 用户 `workspace`（UID `10001`）可直接执行 `git_status` 与只读检索；若宿主机 `/srv/workspaces` 属主为 `1000:1000` 且工具需要写入文件，可在 `docker-compose.example.yml` 中取消注释 `user: "1000:1000"`。
- **同步超时与后台任务边界**：`run_bash` / `run_python` 默认同步超时为 `30s`、硬上限默认 `45s`（对齐主流 MCP 宿主单次 RPC 超时窗口，避免 `DEADLINE_EXCEEDED`）；对于预计超过 15–20s 的操作（如大仓库克隆、依赖安装、首次 `.devcontainer` 冷启动预热或构建测试），请直接使用 `start_bg` 或 `clone_repo`（设置 `background: true`）。
- **`direct` 与 `devcontainer` 隔离边界**：`direct` 模式下 `run_bash` 直接在控制面宿主机/容器内执行，依赖文件系统权限而非容器边界（可访问同级工作区目录）；需要强隔离的项目请配置 `.devcontainer/devcontainer.json`（`runtime.default_mode: "auto"` 会自动路由至独立 Dev Container）。

## 5. 宿主机原生部署（systemd）

宿主机原生发布包仅包含 `workspace-mcp` 单一静态二进制，**不会自动向宿主机安装任何第三方工具**。请按需在宿主机自行安装：
- **基础推荐**：`git`、`git-lfs`、`openssh-client`、`python3`、`ripgrep`（`rg`）
- **平台协作与 DevContainer**：`gh`（GitHub CLI）、`tea`（Gitea CLI）、Docker 与 `@devcontainers/cli`（`npm i -g @devcontainers/cli`）

当调用工具时若宿主机缺少对应可执行文件（如 `git`、`python3`、`devcontainer` 或脚本返回 `exit_code: 127`），服务会返回明确报错；若已在 `config.yaml` 中启用 `notifications.email`，还会自动向通知收件箱发送缺工具告警邮件。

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
# 仅存放敏感环境变量（如 WORKSPACE_MCP_SMTP_PASSWORD、WORKSPACE_MCP_ASSETS_SYNC_PASSWORD）；
# 务必限制权限为 0600（chmod 600 /etc/workspace-mcp/env），切勿提交到任何 Git 仓库。
EnvironmentFile=-/etc/workspace-mcp/env
Restart=on-failure
RestartSec=5s
MemoryMax=256M
CPUQuota=200%

[Install]
WantedBy=multi-user.target
```
