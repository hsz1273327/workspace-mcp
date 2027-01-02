# workspace-mcp

[English](README.md) | **简体中文**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

基于 Go 编写的自建远程工程控制面 MCP（Model Context Protocol）服务，面向个人开发与家庭服务器（如 NUC8 / NAS）场景。**默认内置零第三方依赖的自部署 OAuth 2.0 授权服务器**（安全兜底，开箱直连 Gemini 网页版等远端连接器），同时兼容外接第三方 OIDC/OAuth IdP 与 Cloudflare Access。

## 核心特性

- **安全默认 + 内置自部署 OAuth 2.0（零第三方服务依赖）与可选隔离内网监听器**：本服务涉及个人开发机公网暴露，**默认强制开启鉴权**（`auth.local_dev_bypass: false`、`auth.mode: "oauth"`、`auth.oauth.provider: "builtin"`）。`workspace-mcp` 内置 `/.well-known/oauth-protected-resource`、`/.well-known/oauth-authorization-server`（RFC 8414）、`/oauth/authorize`（强制 PKCE `S256`、支持多组 `clients` 独立客户端密钥与回调白名单及按 `client_id` 用量日志统计、精确 `allowed_redirect_uris` 与免重启 `allowed_redirect_uri_prefixes` 列表及防穿越校验、CSRF 与按 IP 防爆破限流）及 `/oauth/token`（HS256 JWT + Refresh Token 轮换），无需任何第三方账号即可直接接入 Gemini 网页版、ChatGPT 等远端客户端。关闭校验（`local_dev_bypass: true`）仅允许用户显式开启且严格限定在回环地址；同时也支持外接第三方 IdP（`provider: "external"`，兼容 JWKS RS256/ES256 JWT 与 Google OAuth `ya29.xxx` 不透明 Token）或 Cloudflare Access（`mode: "cloudflare_access"` / `"both"`）。如需在保留公网强鉴权的同时接入本机或局域网 MCP 客户端，可按需启用隔离的副监听器（`server.internal_listener`，默认关闭）：仅允许绑定独立非零端口的回环/RFC1918/ULA/CGNAT 地址并配置独立鉴权策略（默认 `bearer` SHA-256 常量时间静态环境变量 Token，非回环与通配绑定强制要求 `bearer`；`bypass` 免鉴权严格限定在回环地址），叠加 `RemoteAddr` 与反代转发头（`CF-Connecting-IP`/`X-Forwarded-For`/`X-Forwarded-Host`/`Forwarded`）纵深防御护栏以及严格 `Host` 与 CSRF `Origin` 白名单，主公网监听器始终 100% 受 `auth.mode` 强制保护。
- **规范 `<host>/<owner>/<repo>` 布局、无点号别名与可配置原子编辑（`apply_patch` / `edit_file`）**：所有仓库统一存放在 `<workspace.root>/<host>/<owner>/<repo>` 下（例如 `github.com/example-org/demo`、`gitea.example.com/team/demo`），并提供确定性的无点号工作区别名（`ws_<repo>_<hash>`），规避远端 MCP 宿主层的 URL/域名拦截；支持通过结构化免 URL 参数的 `git_workflow(action=clone|fetch|pull|push)`（大仓库可设 `background: true`）自动拉取与推送仓库，并支持通过 `workspace.edit_tool_mode`（`WORKSPACE_MCP_EDIT_TOOL_MODE`）互斥切换纯 Go 进程内原子多文件编辑工具：默认 `"apply_patch"`（标准 Git `diff --git` 统一差异补丁，自动重算 `@@` hunk 行数并支持唯一上下文块偏移重定位）或 `"edit_file"`（结构化搜索替换/新建/删除），两者 100% 复用同一套 `PathGuard` + `os.OpenRoot` 原子落盘管线、`dry_run` 预览与 `.git/` / 符号链接逃逸防护。
- **控制面与运行时解耦**：统一挂载工作区父目录，`run_bash`/`start_bg` 按需检测并复用项目级 `.devcontainer/devcontainer.json`（`devcontainer up` / `devcontainer exec`），并在 `auto` 模式下提供防静默降级保护（若 `.devcontainer/devcontainer.json` 被事后删除则拒绝回退控制面直跑），同时对所有控制面 `DirectExecutor` 命令（`run_python` 及直跑模式下的 `run_bash`/`start_bg`）默认启用 Linux Landlock LSM 沙箱隔离（文件系统隔离、Linux >= 6.12 自动启用 ABI v6 信号与抽象 Unix Socket 作用域隔离，并支持通过 `execution.sandbox.block_tcp: true` 在 Linux >= 6.7 上阻断出站 TCP；可通过 `execution.sandbox.mode: "off"` 显式放行）与 `git_workflow` / `forge_workflow` 始终在 DevContainer 外的控制面执行；支持 `devcontainer_control`（`status`/`up`/`rebuild`/`stop`，支持 `background: true` 异步拉取镜像与构建）、空闲容器自动回收（默认 `2h`、最低 `1h`）、容器内孤儿进程精准清理与内置的 DinD Sidecar 容器化编排。控制面容器（默认 `1000:1000`）、宿主机工作区目录与项目 DevContainer 镜像的用户 UID/GID 建议保持对齐（通常统一使用 `1000:1000`，或在项目 `.devcontainer/devcontainer.json` 中开启 `"updateRemoteUserUID": true`）；若各侧非 root UID 不一致，控制面与 DevContainer 交叉修改或创建工作区文件时可能出现权限不足。
- **多模态视觉/音频自检（`read_media`）与可选共享素材空间（`shared_assets`）**：常驻只读工具 `read_media` 按魔数自动识别光栅图片（原生 MCP `ImageContent`，PNG/JPEG/WebP/GIF，上限 5 MiB）或音频（原生 MCP `AudioContent`，WAV/MP3/OGG/FLAC/M4A/AAC/WebM，上限 5 MiB），同时支持仓库路径与 DevContainer 内部路径（如 `/tmp/shot.png`、`/tmp/demo.mp3`），让远端 Agent 在不污染 Git 的前提下完成“截图/音频生成 → 自检 → 迭代”闭环；按需配置 `sideload.assets.inbox_dir` 和/或 `sideload.assets.outbox_dir`（及 `sideload.assets.sync_url` / `sideload.assets.outbox_sync_url`）后动态注册统一的 `shared_assets(action="list" | "import" | "export" | "sync", ...)` 工具，配合解耦且网盘厂商中立的 `rclone rcd` Sidecar（`--profile assets-sync`）完成素材同步，不在 `workspace-mcp` 内塞入网盘 CLI 或云盘凭据。写操作（`import`、`sync` inbox）受写权限门控，共享空间写操作（`export`、`sync` outbox）在多客户端 RBAC 下默认拒绝（需显式开启 `allow_shared_space_write: true`），并在 `list`/`import` 中通过统一虚拟前缀 `outbox/<rel>` 支持跨仓库本地零往返互取产物。
- **可插拔过程产物短期预览链接（`create_preview_link`）**：遵循与共享收件箱一致的插拔原则——不配 `preview.redis_url` 时单机零依赖且不暴露工具；按需挂入轻量 Valkey/Redis Sidecar（`--profile preview`，启用 `--maxmemory` + `allkeys-lru` 纯内存淘汰）后自动注册 `create_preview_link`，支持直接从仓库路径或 DevContainer 内部 `/tmp`（无需修改 `.devcontainer/devcontainer.json`）拉取单个过程产物或最多 20 项混合产物（`items`，渲染纯静态零 CDN 并排对比画廊，支持图片网格对比、音视频同页切换播放与独立下载），签发带 HMAC-SHA256、HTTP `Range` 流式播放与严格防 XSS CSP 响应头的短期 HTTPS 直链，既不污染 Git 也不污染公共共享空间。
- **可插拔外挂子代理（`pi`）：代码审查与纯异步任务派发（`review_code`、`dispatch_subagent` 与可选 `POST /v1/review`）**：按需开启 `sideload.subagent.enabled: true` 即可在 `docker`（DinD 托管容器）或 `direct` 模式下外挂 [`pi`](https://github.com/earendil-works/pi) 子代理，不污染默认基础镜像。条件注册两个受独立 RBAC 默认拒绝开关控制的 MCP 工具：只读审查 `review_code`（`allow_subagent_review`，支持 `diff` 差异审查（自动注入 `--name-status`/`--stat` 摘要与有界 unified diff 补丁，可通过 `sideload.subagent.review_max_diff_bytes` 配置上限，默认 64 KiB、最大 512 KiB，并内置 `Anti-Patterns` 与 `Why: Dispositions` 结构化审查项）、`full` 全量/子树审计、`security` 安全漏洞审计（内置专用 Prompt，涵盖结构化白名单替代黑名单过滤红线并自动抑制非安全风格 Nit）与 `arch` 架构与权衡审查模式（内置专用 Prompt，聚焦模块边界、单一规范外部契约与跨边界不变量，在 `design/*` 分支按分支前缀自动启用设计文档范围围栏；开启 `execution.workflow_guidance.enabled: true` 时在 `review_code`/`bg_task`/完成邮件中输出独立 `workflow_guidance`，并支持按 `execution.workflow_guidance.review_lesson_reminder_interval`（默认 `4`、`0` 关闭）在同一分支每累计 N 轮 `diff`/`full` 审查时输出根因归类与经验总结提醒）——四类内置 Prompt 均遵循目标语言原生注释语法下的行内显式 `Why:`、`Non-goal:` 与 `Security boundary:` 范围边界注释，不就明确排除的非目标项阻断审查，同时不抑制真实缺陷或边界违规，并在 `Summary` 中简要提示新增或收窄的边界注释——并支持可选 `exclude_paths`（同时过滤 git 清单/diff 采集与 Prompt 抑制）、`exclude_categories` 与 `min_severity` 及 `serial_modules`（面向 `full`/`diff`/`security`/`arch` 模式的确定性模块目录串行分片，按分片应用 `timeout_sec` 并将总截止时间按分片数缩放至 `execution.max_bg_timeout` 上限，仅输出一份汇总报告与完成通知）过滤、独立 detached git worktree 隔离与可自定义 `diff`/`full` 审查 Prompt）与纯异步写入型派发 `dispatch_subagent`（`allow_subagent_dispatch`，永不阻塞会话、支持 `title` 语义标签、`session_id` 会话续跑、`sideload.subagent.roles` 多角色异构模型路由与三层硬防越权 + 越界改动自动快照回滚、可选 `sideload.subagent.dispatch_exec_mode_prefer: "devcontainer"` 控制面隔离桥接将编译/测试路由至目标仓库 DevContainer 且零凭据泄漏与 fail-closed 防降级，并在任务完成时解析 `pi --mode json` 生成结构化摘要写入 `bg_task(action="wait")` 与完成邮件通知）；并可按需单独开启面向 CI 的 `POST /v1/review` HTTP 接口（默认关闭、独立常量时间 Bearer 鉴权，绝不暴露 HTTP 任务派发接口）。
- **声明式自定义 HTTP API 侧载工具（`sideload.custom_api_tools`）**：无需编写 Go 代码，通过 YAML/JSON 声明宿主机可达的内部或外部 HTTP 服务并动态注册为强类型 MCP 工具。启动期一次性编译无外联 Draft 2020-12 `path_schema`/`query_schema`/`body_schema`，执行 All-or-Nothing 读写 RBAC（`sideload_allowed_tools` + `AuthorizeSideloadWrite`），鉴权头仅通过 `headers_env` 按需从环境变量读取（缺失/为空 fail-closed 返回 `missing_secret_env` 并全链路脱敏），共享全局 `execution.max_sync_tasks` 与每工具 `max_concurrent` 并发预算并接入优雅停机取消，全量出站请求经 `httpx` SSRF/IP 锁定、默认禁重定向、超时与有界响应体上限保护。
- **Streamable HTTP MCP 服务桥接（`sideload.mcp_servers`）**：接入外部独立部署的 Streamable HTTP MCP 服务（如 Blender、ComfyUI MCP 服务），支持 `"direct"`（按 `<prefix>_<tool>` 逐个暴露）与 `"action"`（单 `<prefix>` 聚合工具 + 按调用方权限裁剪的 `action` 枚举与内置只读 `describe` 内省 + 启动期预编译 `internal/schema` 本地参数校验与 Schema 自愈错误提示）两种暴露模式，以及可选 `compact_descriptions` 紧凑描述压缩。启动期执行暴露名与规范 RBAC 键 `<prefix>_<action>` 双命名空间 fail-fast 冲突校验；客户端 RBAC（`sideload_allowed_tools` / `denied_tools` 使用规范 `<prefix>_<action>` 键）与服务级远端工具白名单/只读表（`allowed_tools` / `read_only_tools` 使用远端工具名）在切换 `expose_mode` 时均无需修改，审计日志输出低基数 `action_key`，共享全局 `execution.max_sync_tasks` 与每服务 `max_concurrent` 预算，全量流量经 `httpx` SSRF/IP 锁定、密钥环境变量头注入与优雅停机取消保护。Blender 与 ComfyUI 接入教程见 [`docs/deployment-and-resources.md`](docs/deployment-and-resources.md)。
- **配置外置（Configuration Over Code）**：所有路径映射、主机别名、运行环境路由策略、超时限制、侧载能力配置（`sideload.assets`、`sideload.subagent`、`sideload.custom_api_tools`、`sideload.mcp_servers`——Blender/ComfyUI 仅通过 `sideload.mcp_servers` 接入；`v0.5.x` 升级注意：旧顶层 `assets:` / `subagent:` 配置块已移除并在启动时 fail-fast 报错，需迁移至 `sideload:` 下）、邮件通知与鉴权参数均通过配置文件和环境变量注入，仓库内仅保留脱敏模板（`config.example.yaml`、`docker-compose.example.yml`、`.env.example`）。
- **多层安全边界**：支持 `server.allowed_hosts` 全路由 Host 头白名单防 DNS Rebinding，并支持 `server.trusted_proxies` / `server.client_ip_header`（如 `CF-Connecting-IP`）在反向代理与 Cloudflare Tunnel 后按真实客户端 IP 精准限流，强制内置 OAuth 签名密钥 >= 32 字节、`/tasks` 看板逐请求 CSP Nonce 与登出 CSRF 防护，以及 `POST /v1/review` 并发与限流保护；所有文件与工作目录访问严格限制在允许的工作区根目录与白名单内；以两个强类型、严格锁定目标仓库的控制面工作流工具取代自由参数 CLI：`git_workflow`（覆盖 `status`、`clone`、`diff`/`log`/`show`/`branch_*`/`switch`（`switch` 与 `branch_create` 支持按需开启的 `execution.workflow_guidance.enabled` 软护栏：已接入全部 6 类受管分支（`design/`、`feature/`、`fix/`、`review/`、`doc/` 与 `assets/`）双动作文案（`branch_create` 因创建即切入同时返回初始化引导与持续规则，`switch` 返回持续规则）、两档 `execution.workflow_guidance.confirmation_mode`（默认 `"owner_check"`，可选 `"auto_run"` 且 `design/` 始终锁定 `"owner_check"`，合并/发版/`review/` 拆工单/豁免型 `Why:` 注释硬门禁永不降级；支持 `WORKSPACE_MCP_WORKFLOW_GUIDANCE_CONFIRMATION_MODE` 覆盖）及 `design/`/`feature/`/`fix/`/`review/` 分支的 `docs/design/*.md` 文件名发现）/`add`/`commit`（支持 `execution.control_cli.git_commit_policy` 门禁）/`restore`/`reset`（仅 soft/mixed）/`stash`/`merge`/`cherry_pick`/`revert`/`tag_*`/`rm`/`mv`/`fetch`/`pull --no-rebase`/`push`（锁定 `origin`、禁止 `--force`），**永久不支持 `git rebase`**）与 `forge_workflow`（覆盖 `list_milestones`/`list_issues`/`create_milestone`/`milestone_edit`/`milestone_close`/`create_issue`/分级证据 `check_item`/`verify_gate`/双语 `create_release`，以及结构化 `pr_*`、`issue_*`（含 `issue_edit` 与 `issue_reopen`）、`run_*`、`release_*`、`auth_status`，并支持可选 `execution.control_cli.forge_workflow.pr_gate_enabled` / `require_verified_evidence` PR 门禁：`pr_create` 仅校验关联工单存在性以支持提前创建早期/草稿 PR，`pr_merge` 强制校验全量检查点与验证证据）并复用挂载至 `/home/workspace/` 的宿主机 `git`/`gh`/`tea` 凭据（跨平台挂载路径见 [部署指南](docs/deployment-and-resources.md)），`run_bash`/`start_bg` 禁止直接调用 `gh`/`tea`；输出自动截断落盘并防敏感环境变量泄漏。
- **同步、后台、控制面自观测与长任务自动唤醒**：支持有界同步命令执行（默认 `30s`、默认硬上限 `45s`）、基于 `start_bg` 与 `bg_task(action="list" | "wait" | "read_log" | "kill")` 的进程组（Process Group）级后台任务管理（支持可配 `default_bg_wait_timeout` / `max_bg_wait_timeout`、按客户端 `max_bg_wait_timeout` 软上限、基于 `bg_wait_progress_interval` 的周期性 MCP `notifications/progress` 进度心跳、`wait_timeout_sec=0` 即时轮询、`tail_bytes` 尾部读取、`total_bytes` 日志总字节元数据、`output_mode="summary"|"rendered"` 剥离 `review`/`subagent` 任务 `thinking_delta` JSONL 噪声输出紧凑摘要，默认自动清洗 ANSI 转义与 `\r` 进度条；`read_log` 支持对 `bg-*` 后台任务日志与截断后落盘的 `cli-*`/`sync-*`/`clone-*` 日志按 `log_id` 进行 offset/tail 分页读取或 RE2 正则检索 `pattern`/`context_lines`/`max_matches`（单次输出上限 `256 KiB`、单行上限 `2 MiB`、正则扫描上限 `32 MiB`、pattern 上限 `512` 字节、落盘索引保留最近 `256` 条））、基于 `runtime_ops(action="diagnostics" | "gc")` 的远程只读自观测与白名单安全回收（cgroup v2/v1 水位、goroutine/僵尸进程、孤儿 review worktree、sidecar 健康摘要，默认 `dry_run: true` 且严守 `activeLifecycle` 锁与写权限 RBAC）、任务历史与过期日志自动清理，以及可同时启用的 SMTP 完成邮件通知（配合 Gemini 邮件触发器自动唤醒）与 HTTP Webhook 完成通知（`notifications.webhook`，支持可选 Bearer 鉴权与 HMAC-SHA256 签名，经 `MultiNotifier` 并发分发），支持按任务类型与耗时阈值过滤短命后台任务告警（`notifications.always_notify_kinds` 默认 `["review", "subagent", "clone", "git", "devcontainer"]`，`notifications.min_bg_duration` 默认 `30s` 仅过滤短命 `bg`/`shell` 任务而不误伤异步审查/子代理/Git/DevContainer 通知）及 `start_bg(notify=true|false)` 逐任务覆盖，以及内置零外部 CDN 的 `/tasks` 异步任务状态看板（`server.tasks_ui_enabled: true`，使用 `client_id` + 管理员密码登录，支持浏览器桌面完成提醒与可配 `execution.bg_task_retention` 默认 `48h` 保留）。

## 目录结构

```text
.
├── .devcontainer/
│   └── devcontainer.json           # 本仓库自带的 Go 1.25 DevContainer 开发环境配置
├── .github/workflows/
│   ├── feature-test.yml            # 功能分支测试、Lint、编译与按需 Docker 构建校验（仅 feature 前缀分支触发）
│   ├── release.yml                 # Release 触发的跨平台交叉编译与产物发布
│   └── docker-release.yaml         # Release 触发的多架构容器镜像发布（GHCR + 可选 Docker Hub）
├── cmd/workspace-mcp/              # 服务入口、鉴权装配、定期清理循环与优雅退出
├── docs/
│   ├── architecture.md             # 架构设计、安全边界与工具参数速查表（14 个常驻 + 可选 shared_assets、预览与子代理工具）
│   └── deployment-and-resources.md # 资源占用预估、内置与第三方 OAuth 接入、Docker Compose（DinD/rclone/Valkey）与 systemd 指南
├── internal/
│   ├── config/                     # 外置配置加载、环境变量覆盖与启动校验
│   ├── mcp/                        # MCP Streamable HTTP 协议层、Host 白名单与 OAuth 端点
│   ├── notify/                     # 可选 SMTP 邮件与 HTTP Webhook（HMAC-SHA256）完成通知器及 MultiNotifier
│   ├── preview/                    # 可插拔 Redis/Valkey RESP2 存储与 HMAC 签名短期预览 HTTP 处理器
│   ├── procutil/                   # 零内部依赖的进程组、环境标签孤儿清理、退出码与 ReapGuard 原语
│   ├── runtime/                    # Direct / DevContainer 执行器、路由、生命周期控制、孤儿与空闲回收
│   ├── security/                   # 内置 OAuth 2.0 授权服务器、第三方 JWT/不透明 Token 验签、CF Access、路径/别名守卫与输出清洗
│   ├── subagent/                   # 外挂 pi 子代理引擎（docker/direct）、独立 git worktree 审查与 JSONL 结构化摘要解析
│   ├── task/                       # 同步执行、git_workflow、forge_workflow、devcontainer_control 与后台任务
│   ├── workflow/                   # 按需开启的分支阶段软护栏注册表与 docs/design/*.md 发现
│   └── workspace/                  # <host>/<owner>/<repo> 发现、list_dir、文件/图片/音频读取、素材收件箱、ripgrep 检索与 Git 状态
├── Dockerfile                      # 多阶段 debian:bookworm-slim 镜像（内置 docker/buildx/compose、@devcontainers/cli、git、git-lfs、openssh-client、gh、tea、python3、ripgrep）
├── docker-compose.example.yml      # 脱敏 Docker Compose 编排模板（内置 DinD + 可选 cloudflared、rclone-sync 与 valkey-preview Sidecar）
├── config.example.yaml             # 脱敏配置模板（默认开启零第三方内置 OAuth 2.0）
├── .env.example                    # 脱敏环境变量模板
├── README.md                       # 英文说明文档
└── go.mod
```

## 快速开始

### 方式一：Docker Compose（推荐，内置 DinD Sidecar + 零第三方内置 OAuth 2.0）

```bash
cp .env.example .env
cp config.example.yaml config.yaml
# 1. 在 .env 中设置 WORKSPACE_MCP_HOST_WORKSPACES 以及内置 OAuth 密钥环境变量：
#    WORKSPACE_MCP_OAUTH_CLIENT_SECRET、WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD、WORKSPACE_MCP_OAUTH_SIGNING_SECRET
# 2. 在 config.yaml 中将 server.listen_addr 改为 "0.0.0.0:8080"，在 server.allowed_hosts 中加入公网域名，
#    填写 auth.oauth.public_url，并配置 auth.oauth.builtin.allowed_redirect_uri_prefixes（或精确 allowed_redirect_uris）
docker compose -f docker-compose.example.yml up -d
```

### 方式二：预编译 Release 二进制（宿主机原生运行）

```bash
# 从 GitHub Releases 下载并解压对应平台的压缩包
cp config.example.yaml config.yaml
# 注入内置 OAuth 密钥环境变量，修改 config.yaml 中的 workspace.root、auth.oauth.public_url 与 allowed_redirect_uri_prefixes（或 allowed_redirect_uris）后启动：
./workspace-mcp -config ./config.yaml
```

完整部署步骤（**默认零第三方内置 OAuth 2.0**、**外接第三方 IdP（Auth0/Keycloak/Google OAuth 不透明 Token）**、**Cloudflare Access**、DinD Sidecar、可选 `rclone rcd` 素材收件箱 Sidecar、可选 Valkey 短期预览 Sidecar、验收命令与宿主机 `systemd` 部署）请参阅 [docs/deployment-and-resources.md](docs/deployment-and-resources.md)。

## 开发与发布规范

1. **工单驱动的分支策略**：所有开发与审计工作均需先创建 Issue，并从 `master` 切出符合控制面白名单前缀的分支（`["design/", "feature/", "fix/", "review/", "doc/"]`，与 `execution.control_cli.git_commit_policy.allowed_branch_prefixes` 保持一致）：
   - **`feature/<slug>` 与 `fix/<slug>`（交互式开发）**：聚焦于交付目标功能或缺陷修复并通过功能/单元测试，不引入无边界的全仓审查蔓延。
   - **`review/<slug>`（交互式全范围审计加固）**：专用于风险收敛与安全加固的独立分支，执行自主异构双向审查循环（`修复 -> 推送 -> CI -> 独立 review_code` + 自查）；多轮迭代期间保持 PR 开启，仅当双方均报告清零（**0 Blocker 且 0 Major**）且全部 CI 通过时退出（内置有界震荡熔断机制）。
   - **`doc/<slug>` / `design/<slug>`**：纯文档与里程碑开篇设计分支，在控制面与源码改动严格隔离（`enforce_doc_branch_only` / `enforce_design_branch_only`），并对超过 `design_doc_max_bytes`（默认 `25600` 字节 / 25 KiB）的 `docs/design/*.md` 输出非阻塞 `warnings` 提示。
   - **无人值守 `v0.6.0`（`#131`）**：控制面 `IssueRunner` 按单工单严格运行 `mode="diff"` 差异审查循环，不执行无边界全仓审计。
2. **分支 CI 校验矩阵**：`.github/workflows/feature-test.yml` 在推送 `feature*`、`fix*`、`review*` 分支（或手动触发）时自动运行，执行 `go vet`、`go test -race`、`golangci-lint`、跨平台编译与按需 Docker 构建校验。
3. **合并与发布**：CI 全部通过后通过 Pull Request 合并至 `master`；开启 `git_commit_policy.enabled` 后，`git_workflow(action="tag_create")` 与 `forge_workflow(action="create_release")` 会在打 Tag/发版前自动拦截残留的 `docs/design/*.md`（`block_release_with_design_docs`）以及全仓孤儿双语文档或顶部缺失/损坏的语言切换链接。发布 GitHub Release 时自动触发 `.github/workflows/release.yml`（跨平台二进制 + `checksums.txt`）与 `.github/workflows/docker-release.yaml`（`linux/amd64` + `linux/arm64` 多架构容器镜像）。

## 许可证

本项目采用 **MIT + NO CLAUDE License (MITNC-1.0)**（`LicenseRef-MITNC-1.0`）许可协议，详见 [LICENSE](LICENSE)。
