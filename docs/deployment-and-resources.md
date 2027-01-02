# 部署指南与资源占用预估

[English](deployment-and-resources.en.md) | **简体中文**

本文档提供 `workspace-mcp` 在家庭服务器（如 NUC8 / NAS）部署时的量化资源预算、推荐调优参数、**默认零第三方内置 OAuth 2.0 接入**、**外接第三方 IdP / Cloudflare Access 配置**、可选共享素材收件箱 Sidecar 配置与完整部署步骤（支持 **Docker Compose + DinD Sidecar** 与 **宿主机原生 `systemd`** 两种完整支持 `.devcontainer` 的方案）。

## 1. 组件资源占用预估

| 组件 | 空闲 CPU | 空闲内存 (RSS) | 峰值内存 / 磁盘估算 | 说明 |
| --- | --- | --- | --- | --- |
| **`workspace-mcp`（Go 控制面）** | < 0.1% | 12 – 20 MiB | 约 35 – 180 MiB（调用 `devcontainer` CLI 时短暂升高） | 多阶段 `debian:bookworm-slim` 瘦身镜像（剔除 `npm`/`npx`/`yarn`/`corepack` 与 Node 头文件并裁剪 `tea` 体积；内置 `node`、`@devcontainers/cli`、`docker`/`buildx`/`compose`、`git`、`git-lfs`、`openssh-client`、`gh`、`tea`、`python3` 与 `ripgrep`） |
| **`dind` Sidecar（`docker:27-dind`）** | < 0.5% | 60 – 100 MiB | 视 Dev Container 数量与独立镜像卷大小而定 | Docker Compose 默认随控制面一同启动，隔离 AI 拉起的 Dev Container |
| **`cloudflared`（Cloudflare Tunnel，可选）** | < 0.5% | 25 – 45 MiB | 50 – 80 MiB | 负责出站 TLS 隧道，无需公网开放端口（亦可替换为 Nginx / Caddy / Tailscale Funnel 等任意 HTTPS 反向代理） |
| **`rclone-sync` Sidecar（`rclone/rclone:1.68`，可选）** | < 0.1% | 10 – 25 MiB | 约 40 – 128 MiB（同步大文件时短暂升高） | `--profile assets-sync` 按需启用，隔离云盘 OAuth 凭据并通过共享卷向 `workspace-mcp` 提供只读素材收件箱 |
| **`valkey-preview` Sidecar（`valkey/valkey:8-alpine`，可选）** | < 0.1% | 8 – 15 MiB | ≤ 512 MiB（硬上限，LRU 淘汰） | `--profile preview` 按需启用，纯内存（`--save "" --appendonly no`）缓存过程产物并提供短期签名预览链接 |
| **轻量 Dev Container（Go / Node / Python）** | < 1% | 150 – 500 MiB / 容器 | 1 – 2 GiB（构建/测试期） | 按需启动，默认闲置 `2h` 自动停止回收 |
| **重型构建（Rust / C++ / 多服务）** | 突发型 | 300 – 800 MiB / 容器 | 2 – 6 GiB | 建议配合 `max_bg_tasks` 控制并发数 |
| **任务日志目录（`task_log_dir`）** | — | — | 50 – 500 MiB | 严禁与 `workspace.root` 重叠；受 `task_log_retention` 定期自动清理（默认 7 天） |

### 控制面内存上限公式

```text
控制面峰值内存 ≈ 20 MiB (Go 运行时与基础服务)
               + max_bg_tasks × 1 MiB              (活跃后台任务滑动内存窗口)
               + max_retained_bg_tasks × ≤1 MiB    (保留的已完成任务内存窗口)
               + max_sync_tasks × ≤4 MiB           (同步命令并发与内存上限，默认 16)
               + 并发侧载子代理数 × ~100–130 MiB   (review_code / dispatch_subagent，如 pi Node.js 进程)
               + devcontainer CLI 短暂峰值 (~100 MiB，仅冷启动期间)
```

- **默认配置（无并发子代理 / 仅 Go 控制面）**：日常控制面常驻内存约 **20 – 35 MiB**，若只跑控制面工具与偶尔的 `devcontainer` CLI 冷启动，`mem_limit: 512m` 勉强够用。
- **启用 `review_code` / `dispatch_subagent` 侧载子代理（推荐）**：每个 `pi`（Node.js）子进程约占 **100 – 130 MiB**；线上实测 3 路并发即可将容器内存推至 **~429 MiB / 512 MiB（83.7%）**（接近 OOM 且会拖慢调度）。
  - 单路串行：建议至少 `mem_limit: 1g`；
  - 2–3 路及以上跨仓库并发审查：建议 `mem_limit: 2g` 起步，并配合后续版本或上层调度的全局并发上限避免内存打满。
- **紧凑配置（适合 8 GB RAM NUC8 / NAS）**：设为 `max_sync_tasks: 8`、`max_bg_tasks: 4`、`max_retained_bg_tasks: 16`、`devcontainer_idle_ttl: "1h"`、`task_log_retention: "72h"`，既控制日志内存，也防止闲置 Dev Container 长期占内存。

## 2. 内置效率与资源优化机制

1. **有界内存滑动窗口**：同步命令（4 MiB）与后台任务（1 MiB）均设内存上限，完整日志流式落盘，杜绝长构建 OOM。
2. **任务历史淘汰 + 过期日志清理**：后台定期自动清理超过 `task_log_retention` 的历史 `.log` 文件（保留仍在运行的任务日志），并按 `max_retained_bg_tasks` 淘汰最旧已完成任务释放内存。
3. **按需拉起与空闲 Dev Container 回收**：首次调用带 `.devcontainer/devcontainer.json` 的仓库时按需执行 `devcontainer up`（同仓库单飞互斥防并发重复拉起）；默认 `runtime.devcontainer_idle_ttl` 为 `"2h"`（启用时最低允许 `"1h"`，设为 `"0s"` 可关闭）。存在运行中同步/后台任务的仓库自动豁免回收，命令结束与同仓库只读/轮询工具访问均会自动续期，彻底闲置超期后仅执行 `docker stop`（不删容器/缓存），下次调用秒级恢复。
4. **容器内孤儿进程清理**：每次 `devcontainer exec` 自动注入 `WORKSPACE_MCP_EXEC_ID`，在超时或 `bg_task(action="kill")` 时自动清理容器内该次任务派生的残留子孙进程。
5. **代码检索加速**：镜像与宿主机安装 `rg`（ripgrep）时，`search_code` 自动走流式 `rg` 加速路径并在达到 `max_results` 时提前结束进程；未安装时透明回退到内置 Go 遍历器。
6. **子代理 / 审查 JSONL 日志精简落盘**：生产模式（`logging.level` 非 `"debug"`）下，`review_code` 与 `dispatch_subagent` 的后台任务日志在完成凭据脱敏后自动过滤高频流式增量碎片（`message_update` / `tool_execution_update` 等）并裁剪重复的历史全量快照（如 `agent_end`、`turn_end.toolResults` 与大体积工具输出），保留 `session_id`、最终审查结论（单条输出上限 `1 MiB`）与错误信息（`error` 事件及 `errorMessage` 在 `64 KiB` 内原样保留，超长截断至 `64 KiB` 并记录 `original_bytes`）；单行缓冲上限为 `8 MiB`（大行处理完毕立即释放缓冲内存），极端超过 `8 MiB` 的异常单行触发 OOM 熔断并落盘极简截断存根（不含原错误正文）；如需排查原始事件流，将 `logging.level` 设为 `"debug"` 即可保留未过滤原始流。

## 3. 部署模式选择

| 部署模式 | 路径映射要求 | 隔离性与运维特点 |
| --- | --- | --- |
| **Docker Compose（内置 DinD Sidecar，容器化推荐）** | 宿主机任意目录 -> `/workspaces`（零路径耦合） | 一条 `docker compose up -d` 开箱支持全部核心工具（含 `git_workflow`、`forge_workflow`、`read_media` 及 `git`/`git-lfs`/`openssh-client`/`gh`/`tea`/`python3`/`ripgrep`）及 `.devcontainer`；`workspace-mcp` 本体非 root 非特权；AI 拉起的 Dev Container 关在独立 `dind` 中，与宿主机 Gitea/NAS 等其他容器彻底隔离；升级 `workspace-mcp` 不会中断运行中的 Dev Container |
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
   - **配置默认内置 OAuth 2.0 密钥（零第三方服务）**：使用 `openssl rand -base64 32` 生成强随机值并填入：
     - `WORKSPACE_MCP_OAUTH_CLIENT_SECRET`（在 Gemini 等客户端填写的客户端密钥）
     - `WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD`（在浏览器登录授权页输入的管理员密码；也可填入 `sha256:<hex>` 或 `pbkdf2-sha256:<iter>$<salt_b64>$<dk_b64>` 哈希）
     - `WORKSPACE_MCP_OAUTH_SIGNING_SECRET`（用于签发 HS256 Access Token，固定此值可避免重启服务后已签发 Token 失效）
   - 如需在国内网络加速拉取镜像，可将 `WORKSPACE_MCP_IMAGE` 与 `DOCKER_DIND_IMAGE` 切换为对应镜像站前缀（如 `ghcr.nju.edu.cn/hsz1273327/workspace-mcp:latest`）。
   - `DOCKER_HOST` / `DOCKER_TLS_VERIFY` / `DOCKER_CERT_PATH` 已在 `docker-compose.example.yml` 中默认指向 `dind` Sidecar（并在 `.env.example` 中以注释列出默认值），一般无需修改。
2. **编辑 `config.yaml`**：
   - 容器内监听地址必须设为 `server.listen_addr: "0.0.0.0:8080"`（宿主机端口已在 `docker-compose.example.yml` 中限定仅绑定 `127.0.0.1:8080`）。
   - 在 `server.allowed_hosts` 中填入公网访问域名（如 `"mcp.example.com"`）。
   - 保持 `workspace.root: "/workspaces"`。
   - **保持安全默认鉴权**：`auth.local_dev_bypass: false`、`auth.mode: "oauth"`、`auth.oauth.provider: "builtin"`，填写 `auth.oauth.public_url: "https://mcp.example.com"`，并配置 `auth.oauth.builtin.allowed_redirect_uri_prefixes`（推荐，如 `https://oauth-redirect.googleusercontent.com/r/`，支持多客户端且无需复制随机后缀后重启）或 `auth.oauth.builtin.allowed_redirect_uris`（精确回调地址），同时建议将 `auth.oauth.builtin.state_file` 设为 `"/var/lib/workspace-mcp/oauth-state.json"` 使 Refresh Token 跨重启持久化（仅保存 SHA-256 哈希，权限 `0600`）。
   - **本地免鉴权试跑（仅显式 Opt-In，非默认）**：因为本服务面向个人机器公网暴露，**绝不会默认跳过鉴权**。若仅在纯本机调试，需手动将 `auth.local_dev_bypass` 改为 `true` 且 `server.listen_addr` 保持回环地址（`127.0.0.1:8080` / `localhost:8080`）；在 `0.0.0.0` 上开启 `local_dev_bypass: true` 会被启动校验直接拒绝。
   - `runtime.devcontainer_idle_ttl` 默认为 `"2h"`（最低 `"1h"`，设为 `"0s"` 关闭），一般保持默认即可。
3. **配置控制面 `git` / `gh` / `tea` 实例级凭据（推荐启动配置；宿主机挂载仅作本地开发回退）**：
   - `git_workflow` 与 `forge_workflow` 始终在 DevContainer 外的控制面以强类型参数数组直接执行（不经 Shell），而 `run_bash`、`run_python` 与 `start_bg` 禁止且不会接触控制面凭据，确保 Token 与密钥严格留在控制面边界内、不暴露给 DevContainer。
   - **推荐方式（生产默认）：在 `config.yaml` 中配置 `credentials:` + `.env` 注入最小权限凭据**
     - 直接挂载宿主机 `~/.ssh`、`~/.config/gh`、`~/.config/tea` 等同于把宿主机控制人的全量个人身份暴露给 MCP 实例，既违背最小权限原则，也破坏“一人一实例”的多实例隔离。
     - 建议为每个 `workspace-mcp` 实例单独签发仅覆盖 `workspace.allowed_projects` 范围的 Fine-grained PAT / Gitea Token（以及可选的专用 SSH deploy key），在 `config.yaml` 中配置 `credentials:`（所有密钥仅通过 `*_env` 引用环境变量，严禁明文写入 YAML）：
       ```yaml
       credentials:
         git:
           user_name: "Workspace Bot"
           user_email: "bot@example.com"
           # 可选：专用 SSH 私钥绝对路径（非宿主机个人 ~/.ssh）
           # ssh_key_path: "/run/secrets/git_id_ed25519"
           # 可选：多平台共存时按 Git Host 分别覆写提交作者与 SSH 私钥（支持 host 或 host:port，未填字段回退上方全局默认）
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
           # host: "github.com" # GitHub Enterprise Server 可改为自建域名
         gitea:
           mygitea:
             url: "https://gitea.example.com"
             token_env: "WORKSPACE_MCP_GITEA_TOKEN"
             user: "workspace-bot"
             default: true
       ```
     - **默认隔离与防泄漏保障**：
       - 一旦配置了 `credentials.git` / `credentials.github` / `credentials.gitea`，`workspace-mcp` 会自动隔离对应的宿主机配置（`GIT_CONFIG_GLOBAL=/dev/null`、独立 `GH_CONFIG_DIR`、私有 `0700` 目录下 `0600` 权限的运行时 `tea/config.yml`、以及按主机名严格匹配的无密钥静态 `GIT_ASKPASS` 脚本），防止宿主机配置串号。
       - 凭据同时作用于 `git_workflow`（`git`）与 `forge_workflow`（`gh` / `tea`），并自动对 CLI 输出及落盘日志中的 Token 做 `[REDACTED]` 脱敏；启动时若引用的环境变量为空或 `ssh_key_path` 不可读，服务会直接 fail-closed 拒绝启动。
       - 同时可按需在 `config.yaml` 的 `execution.control_cli` 中调整 `allowlist` / `denylist` 策略。
   - **可选兼容（仅限本机单人开发）：宿主机配置挂载回退**
     - 当 `credentials.git` / `credentials.github` / `credentials.gitea` 对应项**留空未配置**时，仍兼容通过在 `docker-compose.example.yml` 中只读挂载宿主机配置目录到 `/home/workspace/` 下供 `git_workflow` 与 `forge_workflow` 复用（Docker Compose 不展开 `~`，须使用显式绝对路径）：

     | 工具 / 用途 | 容器内挂载目标路径 | Linux 宿主机路径 | macOS 宿主机路径 | Windows 宿主机路径（Git Bash / WSL2 / Compose） |
     | --- | --- | --- | --- | --- |
     | **`git` 全局配置** | `/home/workspace/.gitconfig:ro` | `~/.gitconfig` | `~/.gitconfig` | `~/.gitconfig`（或 `C:\Users\<用户名>\.gitconfig`） |
     | **`git` SSH 私钥与 `known_hosts`** | `/home/workspace/.ssh:ro` | `~/.ssh` | `~/.ssh` | `~/.ssh`（或 `C:\Users\<用户名>\.ssh`） |
     | **`git` HTTPS 凭据存储（可选）** | `/home/workspace/.git-credentials:ro` | `~/.git-credentials` | 推荐改用 `credentials.github`（macOS 默认在 Keychain） | `~/.git-credentials`（或改用 `credentials.github`） |
     | **`gh`（GitHub CLI）登录态** | `/home/workspace/.config/gh:ro` | `~/.config/gh` | `~/.config/gh` | `%AppData%\GitHub CLI`（Git Bash/WSL 下常为 `~/.config/gh`） |
     | **`tea`（Gitea CLI）登录态** | `/home/workspace/.config/tea:ro` | `~/.config/tea` | `~/Library/Application Support/tea`（部分版本亦读取 `~/.config/tea`） | `%AppData%\tea`（部分版本亦读取 `~/.config/tea`） |

4. **可选：为工作区全部仓库侧载共享只读空间（4 种标准接入范式）**：
   - **MCP 工具按协议能力自动启用（统一通过 `shared_assets` 暴露）**：
     - 未配置 `sideload.assets.inbox_dir` 与 `sideload.assets.outbox_dir`：不暴露 `shared_assets`（零上下文负担）。
     - 仅配置 `sideload.assets.inbox_dir`、**留空 `sideload.assets.sync_url`**（适用于 NFS/SMB 原生卷、Syncthing/本地直挂等实时或直通挂载）：注册 `shared_assets` 并仅启用 `list` 与 `import` 动作，**不启用 `sync`**。
     - 同时配置 `sideload.assets.inbox_dir` 与 `sideload.assets.sync_url`（适用于 `rclone-sync` 侧载的网盘 / S3 / WebDAV 等需要按需触发同步的协议）：`shared_assets` 启用 `list`、`import` 与 `sync`（`target="inbox"`）。
   - **统一挂载边界**：无论底层接什么存储，`workspace-mcp` 始终只挂载只读共享卷（取消注释 `- workspace_mcp_inbox:/assets-inbox:ro`，或直接 `:ro` bind mount 宿主机同步目录），不持有任何外部云盘/S3 凭据。
   - **四大主流接入范式速查**：

     | 接入范式 | 覆盖网盘 / 存储 | 是否需要 `rclone-sync` Sidecar | `shared_assets(action="sync")` |
     | --- | --- | --- | --- |
     | **范式一：OAuth 网盘（`rclone.conf`）** | Google Drive、OneDrive、Dropbox、iCloud Drive、pCloud、Box、MEGA | 需要（`--profile assets-sync`） | 自动暴露（配置 `sync_url`） |
     | **范式二：S3 通用协议（纯环境变量，免 `rclone.conf`）** | MinIO、Cloudflare R2、AWS S3、阿里云 OSS、腾讯云 COS、Backblaze B2、Garage、SeaweedFS | 需要（`--profile assets-sync`） | 自动暴露（配置 `sync_url`） |
     | **范式三：WebDAV 通用协议（纯环境变量，免 `rclone.conf`）** | Nextcloud、OwnCloud、坚果云、NAS WebDAV，以及 **OpenList / Alist**（聚合阿里云盘、夸克、百度、115、123 等国内网盘） | 需要（`--profile assets-sync`） | 自动暴露（配置 `sync_url`） |
     | **范式四：原生挂载 / 实时同步（免 Sidecar）** | 局域网 NAS（Docker 原生 **NFS / SMB** 卷）、**Syncthing** / Resilio Sync / 宿主机本地目录 | **不需要** | **不暴露**（`sync_url` 留空） |

   - **范式一～三（`rclone-sync` Sidecar 通用步骤）**：
     1. **凭据准备（三选一）**：
        - *OAuth 网盘*：在宿主机执行 `rclone config` 生成 `rclone.conf`，放入 `.env` 中 `WORKSPACE_MCP_RCLONE_CONFIG_DIR` 指定的目录（须使用明确绝对/相对路径，Docker Compose 不展开 `~`）。
        - *S3 / MinIO / R2（免 `rclone.conf`）*：在 `.env` 与 `docker-compose.example.yml` 的 `rclone-sync.environment` 中取消注释 `RCLONE_CONFIG_S3INBOX_*` 变量（`TYPE=s3`、`PROVIDER`、`ENDPOINT`、`REGION`、`ACCESS_KEY_ID`、`SECRET_ACCESS_KEY`）。
        - *WebDAV / Nextcloud / 坚果云 / OpenList·Alist（免 `rclone.conf`）*：在 `.env` 与 `docker-compose.example.yml` 的 `rclone-sync.environment` 中取消注释 `RCLONE_CONFIG_WEBDAVINBOX_*` 变量（`TYPE=webdav`、`URL`、`VENDOR`、`USER`、`PASS`；注意 `rclone` 要求 `PASS` 使用 `rclone obscure <明文密码>` 混淆）。
     2. 在 `.env` 中设置强密码 `WORKSPACE_MCP_ASSETS_SYNC_PASSWORD`（启用 `--profile assets-sync` 时必填，未设置则 Sidecar 启动即 fail-fast 退出）。
     3. 在 `docker-compose.example.yml` 的 `workspace-mcp.volumes` 中取消注释 `- workspace_mcp_inbox:/assets-inbox:ro`。
     4. 在 `config.yaml` 中启用 `sideload.assets` 段（按所用范式替换 `sync_payload` 中的 `srcFs`）：
        ```yaml
        sideload:
          assets:
            inbox_dir: "/assets-inbox"
            sync_url: "http://rclone-sync:5572/sync/copy"
            # 可选：显式指定状态查询地址；留空时若 sync_url 以 /sync/copy 或 /sync/sync 结尾会自动推导 /job/status
            sync_status_url: ""
            # 推荐启用 "_async": true 避免同步大图/音视频等大文件时触发 MCP RPC 超时：
            # OAuth 网盘示例: '{"srcFs":"gdrive:workspace-mcp-inbox","dstFs":"/assets-inbox","_async":true}'
            # S3/MinIO 示例: '{"srcFs":"s3inbox:my-bucket/inbox","dstFs":"/assets-inbox","_async":true}'
            # WebDAV 示例:   '{"srcFs":"webdavinbox:/inbox","dstFs":"/assets-inbox","_async":true}'
            sync_payload: '{"srcFs":"gdrive:workspace-mcp-inbox","dstFs":"/assets-inbox","_async":true}'
            sync_basic_auth_user: "syncbot"
            sync_basic_auth_password_env: "WORKSPACE_MCP_ASSETS_SYNC_PASSWORD"
            sync_timeout: "30s"
        # 大资源异步同步标准调用顺序：
        # shared_assets(action="sync") -> 拿到 job_id -> shared_assets(action="sync", job_id=...) 确认 finished: true (且无 error) -> shared_assets(action="list") -> shared_assets(action="import")
        ```
     5. 使用 `docker compose -f docker-compose.example.yml --profile assets-sync up -d` 启动即可。
   - **范式四（NFS / SMB 原生卷或 Syncthing 直挂，免 Sidecar）**：
     1. 无需 `--profile assets-sync`：在 `docker-compose.example.yml` 底部将 `workspace_mcp_inbox` 声明为 Docker 原生 `driver: local` 的 `nfs` 或 `cifs` 卷（参见文件内注释），或直接将宿主机 Syncthing/共享目录以 `- /srv/shared-inbox:/assets-inbox:ro` 挂载给 `workspace-mcp`。
     2. 在 `config.yaml` 中仅配置 `inbox_dir` 并保持 `sync_url: ""`（`shared_assets` 将自动仅启用 `list` 与 `import`，不启用 `sync`）：
        ```yaml
        sideload:
          assets:
            inbox_dir: "/assets-inbox"
            sync_url: ""
        ```
   - **可选：启用受控共享发件箱（`outbox_dir`，跨仓库产物中转 + 可选云端回传）**：
     - **物理隔离 + 统一读视图**：`sideload.assets.inbox_dir` 继续保持只读挂载（`:ro`）防止 LLM 误改人类素材，另行挂载独立可写卷 `workspace_mcp_outbox:/assets-outbox:rw` 供 `shared_assets(action="export")` 原子写入。开启 `sideload.assets.outbox_dir` 后，`shared_assets(action="list")` 会自动合并展示只读收件箱与虚拟前缀 `outbox/<path>`，`shared_assets(action="import")` 亦直接识别 `outbox/<path>`——仓库 A 导出后仓库 B 可本地零往返直接拉取，无需等待云端同步。
     - **单容器复用 `rclone-sync`（防双向冲突）**：同一个 `rclone-sync` 容器将 `workspace_mcp_inbox:/assets-inbox`（云端 → 本地拉取）与 `workspace_mcp_outbox:/assets-outbox:ro`（本地 → 云端推送）分目录挂载。仅当同时配置 `sideload.assets.outbox_dir` 与 `sideload.assets.outbox_sync_url` 时才启用 `shared_assets(action="sync", target="outbox")`（认证与 `status_url` 留空时自动复用 `sync_*` 配置）。
     - **按客户端 RBAC 默认拒绝**：在 `auth.oauth.builtin.clients` 多客户端模式下，`shared_assets(action="export")` 与 `shared_assets(action="sync", target="outbox")` 对所有客户端（含 `developer` 角色）**默认拒绝**；必须为指定客户端显式开启 `allow_shared_space_write: true`（不可与 `role: "reviewer"` 组合，且 `denied_tools` 优先级最高）。

### 4.3 启动服务

```bash
# 默认启动 workspace-mcp + DinD Sidecar（开箱支持 .devcontainer 与内置 OAuth 2.0）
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

# 2. 检查控制面健康端点与内置 OAuth 元数据端点
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/.well-known/oauth-protected-resource
curl -s http://127.0.0.1:8080/.well-known/oauth-authorization-server

# 3. 确认未携带 Token 的 /mcp 请求被 401 拦截并返回 RFC 9728 WWW-Authenticate
curl -i -X POST http://127.0.0.1:8080/mcp -d '{}'

# 4. 确认 workspace-mcp 已通过 TLS 连通 dind 且常用 CLI 均就绪
docker exec workspace-mcp docker info --format '{{.ServerVersion}}'
docker exec workspace-mcp devcontainer --version
docker exec workspace-mcp sh -c 'python3 --version && git --version && git lfs version && gh --version | head -n1 && tea --version'
```

### 4.5 公网接入与鉴权模式配置（默认零第三方 + 可选第三方服务）

无论选择哪种鉴权模式，通过反向代理（Nginx / Caddy / Cloudflare Tunnel / Tailscale Funnel）暴露公网域名时，都请先在 `config.yaml` 中配置 `server.allowed_hosts`（否则 Go MCP SDK 默认的 DNS Rebinding 防护会拦截非 localhost 的 `Host` 头并返回 `403`）：

```yaml
server:
  allowed_hosts:
    - "mcp.example.com"
```

#### 模式一（默认推荐，零第三方服务）：内置自部署 OAuth 2.0（`auth.oauth.provider: "builtin"`）

适合所有个人家庭服务器用户，**不依赖任何第三方 IdP（无需注册 Auth0 / Google Cloud / Keycloak）**，直接对接 Gemini 网页版等标准 MCP OAuth 客户端：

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
      # 精确回调白名单（适合固定回调 URL 的客户端，与下方前缀白名单二选一或并用）
      allowed_redirect_uris: []
      # 推荐：受信任回调前缀白名单（部署一次即可无需复制随机后缀再重启）
      allowed_redirect_uri_prefixes:
        - "https://oauth-redirect.googleusercontent.com/r/"
      # 可选：多客户端模式（按 client_id 配置独立密钥、回调白名单与按客户端 RBAC 策略；auth.mode: "both" 下同样自动传递 client_id）
      # clients:
      #   gemini-web:
      #     client_secret_env: "WORKSPACE_MCP_OAUTH_GEMINI_SECRET"
      #     allowed_redirect_uri_prefixes:
      #       - "https://oauth-redirect.googleusercontent.com/r/"
      #     role: "developer"              # 可选预设: developer（全实例至多 1 个写端）| reviewer（只读，可多个）
#     allow_shared_space_write: true # 显式授予 shared_assets(action="export"|"sync", target="outbox")（默认拒绝，含 developer）
      #   chatgpt-web:
      #     client_secret_env: "WORKSPACE_MCP_OAUTH_CHATGPT_SECRET"
      #     allowed_redirect_uri_prefixes:
      #       - "https://chatgpt.com/connector_platform_oauth_redirect/"
      #     role: "reviewer"               # 只读审阅（可多端并存）；tools/list 动态隐藏写工具，tools/call 强制 fail-closed 拦截
      #     denied_tools: ["shared_assets"]   # 显式黑名单始终优先
      #     allowed_projects:              # 与全局 workspace.allowed_projects 取交集（省略表示不限；显式 [] 表示全拒绝）
      #       - "github.com/your-org/public-repo"
      access_token_ttl: "1h"
      refresh_token_ttl: "720h"
      state_file: "/var/lib/workspace-mcp/oauth-state.json"
```

**Gemini 网页版连接器接入步骤（零重启）**：
1. 在 `config.yaml` 中提前配置 `allowed_redirect_uri_prefixes`（如 `https://oauth-redirect.googleusercontent.com/r/`）并启动 `workspace-mcp`；如需严格锁定单一连接器，也可改用 `allowed_redirect_uris` 填写完整回调地址。
2. 打开 Gemini 网页版自定义 MCP 连接器设置，填写 MCP 服务器地址 `https://mcp.example.com/mcp`，鉴权方式选择 **OAuth 2.0**，填入与 `config.yaml` / `.env` 一致的 `client_id` 与 `WORKSPACE_MCP_OAUTH_CLIENT_SECRET`，点击连接。
3. 浏览器会自动跳转至你自己的 `https://mcp.example.com/oauth/authorize` 授权确认页；输入 `WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD` 点击授权后即完成 PKCE `S256` 换票与 Refresh Token 轮换（后续由 30 天 Refresh Token 无感续期）。
   > 若同时经过 Cloudflare Tunnel + Cloudflare Access，请确保在 Cloudflare Access 中为 `/.well-known/oauth-*`、`/oauth/*` 与 `/mcp` 配置 Bypass 策略，避免 Access 拦截标准 OAuth 流程。

#### 模式二（可选第三方服务）：外接第三方 OIDC / OAuth 2.0 IdP（`auth.oauth.provider: "external"`）

如果你希望复用已有企业/个人第三方身份提供商，可将 `auth.oauth.provider` 设为 `"external"`。服务端同时兼容两类第三方 IdP：

1. **JWT 型 IdP（Auth0、Keycloak、Authentik、Okta、Logto 等）**：
   - 自动从 `<issuer>/.well-known/openid-configuration` 发现 `jwks_uri` 进行本地 RS256/ES256 验签；
   - 必须配置 `allowed_emails`（强制要求 `email_verified: true`）或 `allowed_subjects` 单人白名单，非白名单用户将返回 `403 Forbidden`。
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
2. **不透明 Access Token 型 IdP（如 Google OAuth `ya29.xxx`）**：
   - Google OAuth 签发的 `access_token` 是非 JWT 不透明字符串（`ya29.xxx`）。当 `opaque_token_mode` 为 `"auto"`（默认）或 `"userinfo"` 时，`workspace-mcp` 会自动识别非 JWT Token：
     - 自动从 OIDC 发现文档拉取 `userinfo_endpoint`（或使用显式配置的 `userinfo_url`）校验用户身份与 `email_verified == true`；
     - 对 `https://accounts.google.com` 自动启用 `https://oauth2.googleapis.com/tokeninfo`（通过 `Authorization: Bearer` 头传票，不走 URL Query），强制校验 `aud`/`azp` 与 `audience` 一致，防止其他应用签发的 Google Token 跨站复用（Confused Deputy 防护）；
     - 校验结果按 Token 的 SHA-256 哈希做短周期内存缓存（默认 `opaque_cache_ttl: "60s"`，上限 `"5m"`）。
   ```yaml
   auth:
     local_dev_bypass: false
     mode: "oauth"
     oauth:
       provider: "external"
       public_url: "https://mcp.example.com"
       issuer: "https://accounts.google.com"
       audience: "<your-google-oauth-client-id>.apps.googleusercontent.com"
       opaque_token_mode: "auto"
       opaque_cache_ttl: "60s"
       allowed_emails:
         - "you@gmail.com"
       scopes_supported:
         - "openid"
         - "email"
   ```

#### 模式三（可选第三方服务）：Cloudflare Access（`auth.mode: "cloudflare_access"` 或 `"both"`）

适合支持自定义请求头的 CLI / IDE MCP 客户端（通过 Cloudflare Access Service Token 注入 `Cf-Access-Jwt-Assertion`）。若同时需要支持 Gemini 网页版（OAuth）与 CLI Service Token，可将 `auth.mode` 设为 `"both"`（同时兼容 `builtin` 与 `external` OAuth，此时需一并配置 `auth.oauth`）：

```yaml
auth:
  local_dev_bypass: false
  mode: "cloudflare_access" # 或 "both"
  public_origin: "https://mcp.example.com"
  cloudflare_access:
    team_domain: "https://<your-team>.cloudflareaccess.com"
    audience: "<your-cf-access-aud-tag>"
```

对应远端 CLI / IDE 客户端配置示例：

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

#### 统一鉴权来源、Fail-Closed CSRF 边界与 Cloudflare Tunnel 前置不变量

- **公网 Origin 基准（`auth.public_origin`）**：所有非 `local_dev_bypass` 部署（含纯 `cloudflare_access`、`both` 与 `oauth`）启动时必须解析出有效的公网 `Origin`（优先读取无路径的 `auth.public_origin` / `WORKSPACE_MCP_AUTH_PUBLIC_ORIGIN`，未配置时回退至 `auth.oauth.public_url` 的 origin，两者同时配置且不一致时启动 fail-fast 报错）。`local_dev_bypass: true` 未显式配置 origin 时，自动按监听端口派生同端口回环集合 `{http://localhost:<port>, http://127.0.0.1:<port>, http://[::1]:<port>}`。
- **集中式 Fail-Closed CSRF 边界**：全部核心 HTTP 路由（含 `/mcp`、OAuth 端点、Tasks 面板、图标路由、`/healthz`、`review_http` 与 `preview.Service.RegisterRoutes`）统一经 `registerRoute` 挂载，并在受保护路由（`/mcp`、`<tasks-path>`、`<tasks-path>/api/...`、`POST <tasks-path>/logout`、`POST <tasks-path>/login`、`POST /oauth/authorize`）按 `auth -> CSRF -> handler` 顺序执行校验（独立侧载模块按 `SideloadModule` 生命周期合约接入）：
  - 进入 CSRF 守卫后的受保护路由对 `TRACE` 返回 `405`（未鉴权请求先由外层鉴权返回 `401`/跳转），对 `GET`/`HEAD`/`OPTIONS` 放行；
  - 在 `oauth` / `both` 模式的鉴权路由（`/mcp` 与 Dashboard 路由）上，合法 `Authorization: Bearer` 与显式白名单放行的 CF Edge Service Token 豁免 CSRF，无效、畸形或重复的 `Authorization` 头直接返回 `401`（绝不回退 Cookie）；纯 `cloudflare_access` 模式拒绝一切 `Authorization` 头（返回 `401`）；无鉴权表单路由（`POST <tasks-path>/login`、`POST /oauth/authorize`）不消费 `Authorization`，始终强制同源 CSRF 头校验；
  - `auth.mode: "both"` 下，Dashboard 路由（`<tasks-path>`、`<tasks-path>/api/...`、`POST <tasks-path>/logout`）中内置 Dashboard 会话 Cookie 优先级严格高于 Cloudflare Access，内置会话无效或过期时直接返回 `401`（不静默回退 CF）；`/mcp` 则由 `MultiAuthVerifier` 执行 `Bearer > CF` 校验，内置会话 Cookie 仅作为浏览器来源标记用于强制 CSRF（不作为 `/mcp` 鉴权凭证）；
  - 浏览器会话与内置登录/授权表单（`POST <tasks-path>/login`、`POST /oauth/authorize`）强制校验 `Origin`（精确匹配预期 origin）与 `Sec-Fetch-Site: same-origin`（拒绝重复头或双头同时缺失，双头并存须同时满足；旧版依赖 `X-Requested-With` 的调用脚本须迁移至同源头或 Bearer Token）；
  - `local_dev_bypass: true` 仅对同时省略 `Origin` 与 `Sec-Fetch-Site` 的本地 CLI/脚本请求免 CSRF；一旦携带任一头即触发对应头的严格校验（存在 `Origin` 时须匹配显式配置的 origin，未显式配置时匹配同端口回环集合；存在 `Sec-Fetch-Site` 时须为 `same-origin`）；
  - 非浏览器协议与公开/签名端点（`POST /oauth/token`、`/.well-known/*`、`/healthz`、图标路由、`sideload.subagent.review_http.path` 及签名公开预览路由）显式豁免 `Origin`/`Sec-Fetch-Site` 校验。
- **Cloudflare Access Service Token CSRF 豁免与直连防护前置不变量**：
  - 默认 `auth.cloudflare_access.allow_service_token_csrf_bypass: false`（即便通过 `Cf-Access-Jwt-Assertion` 鉴权也视为浏览器会话并强制 CSRF）。
  - 若无头 CLI/CI 需通过 CF Service Token 免 CSRF 访问 `POST /mcp`，须同时显式开启 `allow_service_token_csrf_bypass: true`（`WORKSPACE_MCP_AUTH_CF_ALLOW_SERVICE_TOKEN_CSRF_BYPASS`）并配置非空白名单 `allowed_service_token_ids`（`WORKSPACE_MCP_AUTH_CF_ALLOWED_SERVICE_TOKEN_IDS`，精确匹配 JWT `common_name` 声明，空列表启动 fail-fast 拒绝）；当走 CF Service Token 鉴权（未携带 `Authorization` 头）时，请求一旦附带任意 `CF_Authorization` 或内置会话 Cookie，仍无条件强制 CSRF。
  - **前置部署不变量**：使用 Cloudflare Access 模式时，**严禁将 `workspace-mcp` 监听端口直接暴露在公网 IP 上绕过 Cloudflare Tunnel / 边缘防火墙**（建议仅监听回环 `127.0.0.1:8080` 或受控内网并由 `cloudflared` 转发，同时配置 `server.allowed_hosts`），以确保所有外部流量均经过 Cloudflare Access 边缘鉴权与 JWKS 校验。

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
- **UID / GID 写入权限与任意非 root UID 兼容**：镜像默认**关闭** `GIT_SAFE_DIRECTORY_WILDCARD=false`（`git_workflow` 会按仓库注入受限 `safe.directory`，仅在确需放宽任意非 root UID 直接调用宿主机 `git` 时可通过 `--build-arg GIT_SAFE_DIRECTORY_WILDCARD=true` 显式开启）；若宿主机 `/srv/workspaces` 或挂载的 `.ssh` / `.config/gh` / `.config/tea` 属主为其他 UID/GID，可在 `docker-compose.example.yml` 中设置对应的 `user: "<uid>:<gid>"`（如 `user: "1000:1000"` 或 `user: "1001:1001"`）——容器启动脚本会自动检测 `id -u -n` 并在无特权（`no-new-privileges:true`）下通过 `libnss-wrapper` 生成临时 `/tmp` 账号映射，避免 `Command failed: id -u -n`。
- **控制面与 DevContainer 交叉读写 UID 对齐**：控制面容器（默认 `1000:1000`）、宿主机工作区目录与项目 DevContainer 镜像的用户 UID/GID 建议保持对齐（通常统一使用 `1000:1000`，或在项目 `.devcontainer/devcontainer.json` 中开启 `"updateRemoteUserUID": true`）；若各侧非 root UID 不一致，控制面与 DevContainer 交叉修改或创建工作区文件时可能出现权限不足。
- **同步超时与后台任务边界**：`run_bash` / `run_python` 默认同步超时为 `30s`、硬上限默认 `45s`（对齐主流 MCP 宿主单次 RPC 超时窗口，避免 `DEADLINE_EXCEEDED`）；当同步调用实际耗时达到慢调用阈值（默认 `>= 25s`，或 `max_sync_timeout` 的 60% 取较小值）或触发超时时，MCP 返回体会自动附带只读 `hint` 字段建议改用 `start_bg` + `bg_task(action="wait")`（仅当调用方同时拥有 `start_bg` 与 `bg_task` 有效授权时附带；常规快命令及内部子代理桥接调用严格省略）。对于预计超过 15–20s 的操作（如大仓库克隆、拉取、推送、依赖安装、首次 `.devcontainer` 冷启动预热或构建测试），请直接使用 `start_bg` 或 `git_workflow(action=clone|fetch|pull|push, background=true)`。
- **`direct` 与 `devcontainer` 隔离边界**：`direct` 模式下 `run_bash` 直接在控制面宿主机/容器内执行，依赖文件系统权限而非容器边界（可访问同级工作区目录）；需要强隔离的项目请配置 `.devcontainer/devcontainer.json`（`runtime.default_mode: "auto"` 会自动路由至独立 Dev Container）。

## 5. 宿主机原生部署（systemd）

宿主机原生发布包仅包含 `workspace-mcp` 单一静态二进制，**不会自动向宿主机安装任何第三方工具**。请按需在宿主机自行安装：
- **基础推荐**：`git`、`git-lfs`、`openssh-client`、`python3`、`ripgrep`（`rg`）
- **平台协作与 DevContainer**：`gh`（GitHub CLI，需 `>= v2.73.0` 以避免编辑 PR 时触发已弃用的 Projects (classic) GraphQL 报错；官方 Docker 镜像已内置固定版本）、`tea`（Gitea CLI）、Docker 与 `@devcontainers/cli`（`npm i -g @devcontainers/cli`）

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
# 仅存放敏感环境变量（如 WORKSPACE_MCP_OAUTH_CLIENT_SECRET、WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD、
# WORKSPACE_MCP_OAUTH_SIGNING_SECRET、WORKSPACE_MCP_SMTP_PASSWORD、WORKSPACE_MCP_ASSETS_SYNC_PASSWORD）；
# 务必限制权限为 0600（chmod 600 /etc/workspace-mcp/env），切勿提交到任何 Git 仓库。
EnvironmentFile=-/etc/workspace-mcp/env
Restart=on-failure
RestartSec=5s
MemoryMax=256M
CPUQuota=200%

[Install]
WantedBy=multi-user.target
```

### 可插拔过程产物短期预览（`--profile preview` + Valkey/Redis Sidecar）

当你在开发调试过程中需要让网页端对话用户直接试听音频/MIDI、查看渲染截图或下载中间产物，又不希望污染仓库 Git 或写入公共共享网盘时，可按需启用可插拔的短期预览能力：

- **零依赖默认行为**：`preview.redis_url` 留空时，控制面不会连接 Redis，也不会在 MCP 中暴露 `create_preview_link` 工具。
- **启用方式**：
  1. 在 `config.yaml` 中配置 `preview.redis_url: "redis://valkey-preview:6379/0"`（如需密码，配合 `preview.redis_password_env: "WORKSPACE_MCP_PREVIEW_REDIS_PASSWORD"`，禁止将密码写进 URL）；`preview.public_url` 留空时会自动复用 `auth.oauth.public_url`；`preview.signing_secret_env` 留空时会自动生成进程级临时随机密钥（重启后旧链接失效，不再复用 OAuth 密钥；若显式配置该环境变量名，则值须不少于 32 字节，为空或过短时服务会 fail-closed 拒绝启动）。
  2. 使用 `docker compose -f docker-compose.example.yml --profile preview up -d` 启动纯内存 `valkey/valkey:8-alpine` Sidecar（默认 `--maxmemory 512mb --maxmemory-policy allkeys-lru --save "" --appendonly no`，自动限容与 LRU 淘汰，零磁盘持久化）。
- **DevContainer `/tmp` 无侵入提取**：Agent 可在容器内把调试产物直接写到 `/tmp/demo.mp3`，无需修改 `.devcontainer/devcontainer.json` 或新增任何挂载点；需要给用户试听/评审时调用 `create_preview_link(work_dir="ws_...", container_path="/tmp/demo.mp3")` 即可按需拉取并签发短期 HTTPS 预览链接。
- **零 CDN 嵌入式 3D 模型预览（`.glb`/`.gltf`/`.stl`/`.obj`）**：
  - **支持格式与限制**：`.glb`（`model/gltf-binary`）、`.gltf`（`model/gltf+json`，仅 2.x 且所有 buffer/image 须内嵌 `data:` URI）、`.stl`（`model/stl`，支持二进制与 ASCII）与 `.obj`（`model/obj`，禁止 `mtllib` 外联材质）会在存储成功后额外返回 `viewer_url`（指向零外链 `//go:embed` 纯 JS WebGL 查看器）；`.blend`（`application/x-blender`）以及含外联 URI、WASM 压缩扩展（如 Draco/Meshopt）或 `mtllib` 的模型仅提供原始下载链接 `url`（不生成 `viewer_url`）。
  - **安全隔离边界**：既有 `/preview/<id>` 与零脚本对比画廊 `GalleryCSP` 保持完全不变（且不返回 `Access-Control-Allow-Origin`）。3D 查看器路由 `/preview/view3d/<id>`（HTML 页面）与 `/preview/view3d/<id>/model`（原始模型流，支持 HTTP `Range` 分片读取）采用域分离 HMAC 签名（`view3d:<id>:<exp>`，与 `/preview/<id>` 不可互换），查看器页面强制执行沙箱不透明源 CSP（`sandbox allow-scripts allow-downloads`、零内联脚本/样式、零 WASM/Worker、`script-src`/`style-src` 仅限 `<viewer-base>/preview/assets/`、`connect-src` 仅限 `<viewer-base>/preview/view3d/`），仅 `/preview/view3d/*` 与 `/preview/assets/*` 返回 `Access-Control-Allow-Origin: *`（绝不返回 `Access-Control-Allow-Credentials`）。
  - **Cloudflare Access Bypass 规则示例**：若经 Cloudflare Access 暴露服务，请按实际 `<viewer-base>`（`preview.public_url`）放行 3D 查看器与内嵌静态资源路径：
    - 无反代路径前缀：`https://mcp.example.com/preview/view3d/*`、`https://mcp.example.com/preview/assets/*`（以及已有 `https://mcp.example.com/preview/*`）
    - 带反代路径前缀（如 `/mcp-prefix`）：`https://proxy.example.com/mcp-prefix/preview/view3d/*`、`https://proxy.example.com/mcp-prefix/preview/assets/*`（以及 `https://proxy.example.com/mcp-prefix/preview/*`）

### 可插拔外挂子代理（`pi`：`review_code`、`dispatch_subagent` 与可选 `POST /v1/review`）

`workspace-mcp` 支持在不污染基础镜像的前提下外挂 [`pi`](https://github.com/earendil-works/pi) 编码/审查子代理（默认关闭，`sideload.subagent.enabled: false` 时不注册相关工具且零额外开销）：

- **两种运行模式（`sideload.subagent.runtime`）**：
  - `runtime: "docker"`（容器化推荐）：由 `workspace-mcp` 按需在现有 `dind` Sidecar 中拉起加固容器（`review` 使用一次性 `--read-only` 单仓只读容器，`dispatch` 按仓库隔离容器并以 `sideload.subagent.container.name_prefix` 命名），关闭或空闲时自动清理。
  - `runtime: "direct"`（宿主机原生部署）：直接调用宿主机已安装的 `pi` 可执行文件（`binary: "pi"`）。在 Linux 宿主机上会强制套用 fail-closed 的 Linux Landlock 文件系统沙箱（`review` 为目标仓只读，`dispatch` 仅放行目标仓或角色白名单路径，并隔离临时 `HOME`）；但在非 Linux 宿主机上无内核级 Landlock 约束，且进程环境仍持有已配置的 LLM API Key，生产或多客户端部署仍推荐使用 `runtime: "docker"`。
- **凭据与隔离边界**：
  - 仅通过 `sideload.subagent.api_key_envs`（如 `["WORKSPACE_MCP_SUBAGENT_API_KEY"]`）向子代理注入目标模型 API Key，并强制剥离 `GH_TOKEN`/`GITEA_TOKEN` 等控制面 Forge 凭据；所有 Prompt 经 `stdin` 传递，避免进程命令行泄漏。
  - 多客户端 RBAC 下 `review_code` 与 `dispatch_subagent` **默认拒绝**，需按客户端分别显式开启 `allow_subagent_review: true`（只读）与 `allow_subagent_dispatch: true`（写入型，计入单实例写者上限，不可与 `reviewer` 角色组合）。
- **代码审查（MCP `review_code` 纯异步 + 可选 HTTP `POST /v1/review` 同步）**：
  - 支持 `diff`（差异审查，默认）、`full`（全量/子树审计）、`security`（可利用安全漏洞专项审计，自动抑制非安全风格 Nit）与 `arch`（架构与权衡审查）四种模式（`security`/`arch` 传入 `base_ref` 时按 diff 审查，省略时按仓库/路径清单审计），并支持可选 `exclude_paths`（同时过滤 git 清单/diff 采集与 Prompt 抑制）、`exclude_categories`、`min_severity`（`nit`/`medium`/`blocker`）与 `serial_modules`（面向 `full`/`diff`/`security`/`arch` 的模块目录串行分片，按分片应用 `timeout_sec` 并统一汇总报告与通知）；自动在 `<workspace.root>/.workspace-mcp-review/` 下创建只读 detached git worktree（冷启动 CI 自动克隆白名单仓库），结束后自动清理。
  - `config.example.yaml` 已预填 `review_prompt` 与 `full_review_prompt` 默认模板，用于自定义 `diff`/`full` 模式（可直接在 YAML 中微调或通过 `review_prompt_file` / `full_review_prompt_file` 外挂文件覆盖）；`security` 与 `arch` 模式使用内置专用 Prompt 模板（不受 `review_prompt`/`full_review_prompt` 覆盖）。
  - `diff` 模式默认自动注入 `--name-status`/`--stat` 摘要及有界 unified diff 补丁（`git diff -M -C`，`sideload.subagent.review_max_diff_bytes`，默认 `65536` = 64 KiB、`0` 使用默认值、上限 `524288` = 512 KiB，可通过 `WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES` 覆盖），超出时安全截断并提示模型按需 `read`/`grep`；同时在补丁后处理层自动检测搬移代码块并输出有界 `Relocated / Unchanged Code Blocks` 清单与同包 Go 符号级二次 diff（仅使用标准库 `go/parser` + `go/ast`，跨包搬移与搬移+修改保持全量审查，超限或解析失败自动回退）。
  - 如需在 GitHub/Gitea Actions 中调用，可显式开启 `sideload.subagent.review_http.enabled: true` 并配置独立环境变量 `sideload.subagent.review_http.bearer_token_env`（如 `WORKSPACE_MCP_REVIEW_HTTP_TOKEN`），仅暴露 `POST /v1/review`（绝不暴露 HTTP 任务派发接口）。
- **纯异步任务派发（`dispatch_subagent`）**：
  - 始终以异步后台任务方式运行并立即返回 `task_id`，不阻塞远端 Agent 会话；支持 `title`（人类可读任务标题）与 `session_id`（续跑已有会话）。
  - 任务结束时自动解析 `pi --mode json` 输出，将结构化摘要（`Session ID`、`Stop Reason`、`Tool Calls`、`Final Output`、`Error`）追加到 `bg_task(action="wait")` 输出，并同时推送给已启用的完成通知渠道：SMTP 邮件（配合 Gemini 邮件触发器自动唤醒会话）、可选 HTTP Webhook（`notifications.webhook`，支持 Bearer 令牌与 HMAC-SHA256 `X-Workspace-MCP-Signature-256` 签名，适合 IM/手机推送或下游自动化），支持通过 `notifications.always_notify_kinds`（默认 `["review", "subagent", "clone", "git", "devcontainer"]`）、`notifications.min_bg_duration`（默认 `30s` 过滤短命 `bg`/`shell` 告警）与 `start_bg(notify=true|false)` 按任务类型和耗时精细控制告警），以及内置 `/tasks` 异步任务状态看板（默认开启 `server.tasks_ui_enabled: true`，使用 `client_id` + 管理员密码登录，支持浏览器桌面提醒与可配 `execution.bg_task_retention` 默认 `48h` 保留）。

### Tool 级结构化审计日志与多平台用量统计

每次 MCP `tools/call` 调用都会输出一条 `msg: "mcp tool call"` 的结构化 JSON `slog.Info` 日志（不记录任何密钥、原始 Bearer Token、文件内容或命令载荷），便于自托管用户按平台（如 `gemini-web` / `chatgpt-web` / CLI）做审计与用量统计：

| 字段 | 类型 | 说明 |
|---|---|---|
| `msg` | string | 固定为 `"mcp tool call"` |
| `client_id` | string | 内置 OAuth 鉴权客户端 ID（Cloudflare Access / 外部 IdP / 本地开发绕过模式为空字符串） |
| `tool_name` | string | 调用的 MCP 工具名（如 `read_file`、`run_bash`、`git_workflow`、`forge_workflow`） |
| `project` | string | 解析后的规范仓库 ID（`<host>/<owner>/<repo>`，仅在适用时出现，例如 `list_workspaces` 等全局工具不输出此字段） |
| `status` | string | 调用结果：`ok`（成功）、`denied`（被 RBAC 拒绝）或 `error`（执行/参数报错） |
| `duration_ms` | integer | 本次工具调用耗时（毫秒） |
| `error_kind` | string | 仅在 `status` 为 `denied` 或 `error` 时输出；低基数错误分类枚举（`authz_denied`、`invalid_input`、`not_found`、`patch_parse_error`、`patch_context_mismatch`、`policy_blocked`、`conflict_busy`、`timeout`、`upstream_error`、`internal_error`） |
| `error_summary` | string | 仅在 `status` 为 `denied` 或 `error` 时输出；单行脱敏诊断摘要，长度上限 160 字节（自动剥离凭据与 `apply_patch` 源码片段） |

常用 `jq` 聚合查询示例（基于 `docker compose logs --no-log-prefix workspace-mcp`）：

```bash
# 1. 按客户端统计工具调用总次数
docker compose logs --no-log-prefix workspace-mcp   | jq -Rs 'split("\n") | map(fromjson? | select(.msg == "mcp tool call")) | group_by(.client_id) | map({client_id: .[0].client_id, calls: length})'

# 2. 按客户端 + 工具名统计调用次数与平均耗时
docker compose logs --no-log-prefix workspace-mcp   | jq -Rs 'split("\n") | map(fromjson? | select(.msg == "mcp tool call")) | group_by([.client_id, .tool_name]) | map({client_id: .[0].client_id, tool: .[0].tool_name, calls: length, avg_ms: ((map(.duration_ms) | add) / length | round)})'

# 3. 排查被 RBAC 拒绝（denied）或执行报错（error）的调用
docker compose logs --no-log-prefix workspace-mcp   | jq -R 'fromjson? | select(.msg == "mcp tool call" and (.status == "denied" or .status == "error")) | {time, client_id, tool_name, project, status, error_kind, error_summary, duration_ms}'
```


### 部署加固：可选 Rootless DinD 与 Sidecar 资源限额

在生产环境或多项目长期自托管部署中，可按以下方式进一步收紧 DinD 与 Sidecar 容器的宿主机隔离和资源边界：

1. **可选 Rootless DinD（`docker:27-dind-rootless`）**：
   - 在 `.env` 中设置 `DOCKER_DIND_IMAGE=docker:27-dind-rootless`，让嵌套 Docker 守护进程运行在无特权用户命名空间（rootless userns）内，而非容器内 UID 0。
   - **前提与权衡**：
     - 宿主机 Linux 内核需启用非特权 user namespace，并支持 `fuse-overlayfs` 或原生 rootless `overlay2`。
     - `/workspaces` 挂载目录的 UID/GID 会经由 rootless subuid 映射（`dind-rootless` 内的 UID `1000` 对应嵌套容器内 `root`），需同步对齐宿主机 `./workspaces` 权限与 `workspace-mcp` 的 `user:` 设置。
     - Compose 外层 DinD 容器仍需 `privileged: true`（或显式放行 seccomp/apparmor 与 `/dev/fuse`），但能显著降低嵌套容器内 root 权限的暴露面。
2. **Sidecar 资源限额（`mem_limit`、`cpus`、`pids_limit`）**：
   - `docker-compose.example.yml` 已为 `workspace-mcp`（`512m` / `2.0` / `512`）、`cloudflared`（`128m` / `0.5` / `128`）、`rclone-sync`（`128m` / `0.5` / `128`）与 `valkey-preview`（`640m` / `0.5` / `128`）配置了明确的内存、CPU 与进程数上限。
   - 建议取消注释并按宿主机规格为 `dind` 服务配置 `mem_limit`、`cpus` 与 `pids_limit`（如 `4g` / `4.0` / `1024`），防止失控编译或 fork 炸弹拖垮宿主机。
3. **鉴权与接口默认加固**：
   - 显式配置 `auth.oauth.builtin.signing_secret_env` 时长度不得少于 **32 字节**（256 bit），否则启动直接报错退出；管理员密码若短于 12 字符或命中常见占位符（如 `changeme`），启动会输出告警日志。
   - 可选 `POST /v1/review` 接口在 Bearer 令牌校验**之前**即执行单 IP 滑动窗口限流 `sideload.subagent.review_http.rate_limit_per_min`（默认 `10/min`，超限返回 `429`，直接拦截未认证暴力探测），并内置可配并发上限 `sideload.subagent.review_http.max_concurrent`（默认 `2`，超限返回 `503`）。
4. **Landlock 信号/网络隔离与宿主机 `yama.ptrace_scope`**：
   - 在 Linux >= 6.12（Landlock ABI >= 6）上，控制面 `DirectExecutor` 沙箱会自动启用 `LANDLOCK_SCOPE_SIGNAL` 与 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`，阻断沙箱子进程向 PID 1（`workspace-mcp`）发送信号或连接抽象 Unix Socket。
   - 如控制面直跑命令无需访问外部网络，可在 Linux >= 6.7（Landlock ABI >= 4）上开启 `execution.sandbox.block_tcp: true`（或环境变量 `WORKSPACE_MCP_SANDBOX_BLOCK_TCP=true`），在内核层拦截沙箱进程发起的一切出站 TCP 连接（防止对 `rclone`/`valkey`/`dind` 等内网 Sidecar 的 SSRF）。
   - **裸机 Linux `systemd` 部署建议**：在非容器化宿主机上建议确认 `kernel.yama.ptrace_scope >= 1`（例如在 `/etc/sysctl.d/99-workspace-mcp.conf` 中写入 `kernel.yama.ptrace_scope = 1` 并执行 `sysctl --system`），防止同 UID 沙箱子进程通过 `ptrace` 附加父进程 `workspace-mcp`。

## 6. 接入外部 Blender / ComfyUI MCP 服务（`sideload.mcp_servers`）

`workspace-mcp` 运行时**不硬编码** Blender 或 ComfyUI。请将它们作为独立的 Streamable HTTP MCP 服务部署，再通过 `sideload.mcp_servers` 桥接，支持 `"direct"`（按 `<tool_prefix>_<tool>` 逐个暴露）或 `"action"` 聚合模式（单个 `<tool_prefix>` 工具 + 内置只读 `action="describe"` 内省 + 可选 `compact_descriptions: true` 紧凑描述）。

1. 启动外部 MCP 服务并仅绑定回环或私网地址（例如 Blender MCP 监听 `http://127.0.0.1:8765/mcp`，ComfyUI MCP 监听 `http://127.0.0.1:8766/mcp`），通过环境变量注入 Bearer Token 鉴权。
2. 在 `config.yaml` 中添加脱敏的 `sideload.mcp_servers` 配置（严禁硬编码明文 Token，统一通过 `headers_env` 引用环境变量）：

```yaml
sideload:
  mcp_servers:
    - name: "blender"
      enabled: true
      url: "http://127.0.0.1:8765/mcp"
      tool_prefix: "blender"
      expose_mode: "direct"        # "direct"（默认）| "action"
      compact_descriptions: false  # true 启用紧凑描述 / 单行签名速查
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
      expose_mode: "action"        # 推荐对工具较多的服务启用 action 聚合模式，降低上下文占用
      compact_descriptions: true
      required: false
      headers_env:
        Authorization: "COMFYUI_MCP_AUTH_HEADER"
      read_only_tools: ["list_models", "get_queue"]
      trust_readonly_hint: false
      timeout: "30s"
      max_concurrent: 2
```

3. 在 `auth.oauth.builtin.clients.<id>.sideload_allowed_tools` 中按规范键 `<prefix>_<action>` 显式授权（例如 `["blender_get_scene_info", "comfyui_list_models"]`）——在 `"direct"` 与 `"action"` 之间切换 `expose_mode` 无需修改客户端权限表。`trust_readonly_hint` 默认为 `false`，未列入 `read_only_tools` 的工具一律按**写工具**处理，仅允许 `developer` 客户端经 `AuthorizeSideloadWrite` 调用。在 `"action"` 模式下，审计日志保持 `tool_name="<prefix>"` 并额外记录低基数 `action_key`（`<prefix>_<action>` 或 `<prefix>/describe`）。
4. 确认满足 `timeout + 1s <= server.write_timeout`，并在运行环境（如 `.env` 或 systemd `EnvironmentFile`）中导出 `BLENDER_MCP_AUTH_HEADER` / `COMFYUI_MCP_AUTH_HEADER`。
5. 由于工具发现严格在启动期执行一次，下游增删工具后需重启 `workspace-mcp`；暴露名与规范 RBAC 键任一命名空间与内置工具、固定侧载工具、`custom_api_tools` 或其他 MCP 服务冲突时，均在启动期直接 fail-fast 报错。在 `"action"` 模式下，远端存在字面名为 `"describe"` 的工具、过滤后剩余 0 个可用工具、或上游 `inputSchema` 超出 `internal/schema` 安全子集时，该服务发现失败（`required: true` 阻断启动，`required: false` 跳过并告警）。

### 产物回流与预览闭环（经 `/assets-inbox/<tool>:ro` 对接 `shared_assets` 与 `create_preview_link`）

外部独立部署的 ComfyUI / Blender MCP 通常将图片、渲染帧或 `.glb`/`.stl`/`.obj` 导出文件写入宿主机输出目录；而容器内的 `workspace-mcp`（含 `create_preview_link` 的零 CDN 3D 模型查看器与 `read_media`）仅允许访问 `/workspaces/<host>/<owner>/<repo>/...` 或 DevContainer 内部文件，且不应把宿主机绝对路径暴露给远端模型。

#### 前提条件

- **配置开启**：在 `config.yaml` 中配置 `sideload.assets.inbox_dir: "/assets-inbox"`（如需使用 outbox 导出，同时配置 `sideload.assets.outbox_dir: "/assets-outbox"`、为目标客户端开启 `allow_shared_space_write: true`，并按下方第 2 条初始化 outbox 卷属主）；
- **写权限客户端**：`shared_assets(action="import")` 会写入目标仓库工作区，受 `AuthorizeBuiltinWrite` 门控（`reviewer` 等只读客户端仅可 `list`、无法 `import`）；
- **短期预览（可选）**：只要配置非空 `preview.redis_url` 即会注册 `create_preview_link`（使用内置 Sidecar 时需启动 `--profile preview`；若已配置 `preview.redis_url` 但 Redis/Valkey 不可达，服务启动会直接 fail-fast；未配置时仍可使用常驻只读的 `read_media` 检视 2D 图片/音频）。

推荐的标准桥接方式是在既有 `docker-compose.example.yml` 的 `workspace-mcp` 服务定义中追加以下片段（保留原有 `config.yaml`、`/workspaces`、`dind_certs_client` 等挂载），将外部工具输出目录以 **只读子目录绑定挂载** 进 `workspace-mcp` 容器（**严禁挂载进 `rclone-sync` 容器**）：

```yaml
# 以下为追加挂载片段，请合并进 docker-compose.example.yml 的 workspace-mcp 服务定义
services:
  workspace-mcp:
    extra_hosts:
      - "host.docker.internal:host-gateway" # 仅当外部 MCP 服务运行在宿主机时需要
    volumes:
      - workspace_mcp_inbox:/assets-inbox:ro
      - /path/to/comfyui/output:/assets-inbox/comfyui:ro
      - /path/to/blender-output:/assets-inbox/blender:ro
      - workspace_mcp_outbox:/assets-outbox:rw # 可选：仅启用 outbox_dir 时需要
```

#### 标准调用闭环

1. 外部 ComfyUI / Blender MCP 将生成图、渲染帧或 `.glb`/`.stl`/`.obj` 产物写入各自宿主机输出目录；
2. 模型调用 `shared_assets(action="list")` 发现 `comfyui/<file>` 或 `blender/<file>`（`list` 默认 `max_depth=2`；若产物位于更深子目录如 `comfyui/batch1/frame.png`，需显式传入 `sub_dir="comfyui"` 或增大 `max_depth`，最高支持 `5`），再调用 `shared_assets(action="import")` 将产物导入目标仓库工作区；
3. 模型调用 `create_preview_link`（2D 图片/多图对比画廊或零 CDN 3D 查看器）或 `read_media` 完成预览与视觉验收。

#### 生产部署注意事项与安全边界

1. **桥接产物不进入网盘同步**：当 `sync_payload` 配置为云端到收件箱的单向拉取（如 rclone `/sync/copy`）且宿主机输出目录仅以 `:ro` 绑定挂载在 `workspace-mcp` 容器中时，宿主机桥接出来的产物内容不会进入 `rclone-sync` 可见的共享卷（`rclone-sync` 仅能看到卷内预建的空挂载点目录），不会将桥接工具产物误传网盘或误删。
   - **命名空间遮蔽提醒**：子目录挂载会遮蔽 `workspace_mcp_inbox` 卷内同名的顶层目录；若云盘同步内容中可能出现 `comfyui/` 或 `blender/`，请改用专用保留前缀（如 `/assets-inbox/host-tools/comfyui`）。
2. **只读父卷子挂载点预建（Docker / `runc` 踩坑）**：当父卷 `workspace_mcp_inbox:/assets-inbox:ro` 以只读方式挂载时，`runc` 在启动容器阶段无法自动 `mkdir` 嵌套子目录挂载点，会直接报错：
   `create mountpoint for /assets-inbox/blender mount: read-only file system`。
   注意 `docker-compose.example.yml` 中 `workspace_mcp_inbox` 未设置顶层 `name:`，Compose 实际创建的卷名为 `<compose_project>_workspace_mcp_inbox`。首次部署前须先在**实际 Compose 卷的可写侧**预建空挂载点目录，例如：
   ```bash
   # 方式 A：在 --profile assets-sync 启动后、启动/重启 workspace-mcp 前执行（若 rclone-sync 以非 root 运行请改用方式 B）
   docker exec <rclone-sync-container> mkdir -p /assets-inbox/comfyui /assets-inbox/blender

   # 方式 B（通用推荐）：按当前 Compose 项目名（-p / COMPOSE_PROJECT_NAME，默认目录名）确定卷名（或先由 Compose 建卷后核对），再用一次性临时容器初始化挂载点
   docker volume ls --filter name=workspace_mcp_inbox
   docker run --rm -v <compose_project>_workspace_mcp_inbox:/assets-inbox:rw alpine:3.20 \
     mkdir -p /assets-inbox/comfyui /assets-inbox/blender
   ```
   - **可选 `workspace_mcp_outbox` 卷属主初始化**：首次部署创建的新命名卷默认属主为 `root:root`（`0755`），而 `workspace-mcp` 以 UID/GID `1000:1000` 运行；若启用 `outbox_dir: "/assets-outbox"`，请先初始化该卷属主（或对齐 Compose `user:`），否则 `shared_assets(action="export")` 会报 `EACCES`：
     ```bash
     docker run --rm -v <compose_project>_workspace_mcp_outbox:/assets-outbox:rw alpine:3.20 \
       chown -R 1000:1000 /assets-outbox
     ```
3. **宿主机输出目录权限对齐**：`workspace-mcp` 默认以非 root 用户 `workspace`（UID/GID `1000:1000`）运行；请确保宿主机 `/path/to/comfyui/output` 与 `/path/to/blender-output` 目录及产物文件对该 UID/GID 具备读权限（或按需在 Compose 中对齐 `user:`），否则根目录 `shared_assets(action="list")` 可能静默隐藏不可读子目录，而 `shared_assets(action="import")`（或显式指定 `sub_dir`）会报 `EACCES`。
4. **容器内访问宿主机 MCP 服务（`host.docker.internal` + 鉴权代理）**：
   - 若 `blender-mcp` / `comfyui-mcp` 运行在宿主机，按上方 Compose 片段为 `workspace-mcp` 配置 `extra_hosts: ["host.docker.internal:host-gateway"]`，并在 `config.yaml` 中将 `sideload.mcp_servers[].url` 设为 `http://host.docker.internal:<port>/mcp`。`workspace-mcp` 已将 `host.docker.internal` 内置识别为本机/私网地址，**无需**为它开启 `allow_private_dns: true`（仅当使用自定义内网 DNS 域名时才需要开启 `allow_private_dns: true`）。
   - 宿主机侧暴露 Streamable HTTP MCP 端点时，须满足三项安全要求：
     1. **仅监听 Docker 网桥网关 IP（与 `host.docker.internal` 对应），或监听 `sideload.mcp_servers[].url` 中显式填写的宿主机私网 IP**（禁止直接暴露到公网网卡）；
     2. **放行 `Host: host.docker.internal:<port>`**（若使用 `mcp-proxy`，按所用版本文档配置其允许 Host 白名单选项放行 `host.docker.internal:<port>`）；
     3. **强制校验 Bearer Token / API Key**：在代理层或前置反代（如 Caddy / Nginx，或代理自身鉴权参数）校验 `Authorization` 请求头，与 `workspace-mcp` 的 `headers_env.Authorization`（经环境变量注入，严禁硬编码或提交到 Git）保持一致，切勿在网桥上裸奔无鉴权 MCP 端口。
