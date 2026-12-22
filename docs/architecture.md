# workspace-mcp 架构设计

[English](architecture.en.md) | **简体中文**

## 1. 目标与技术栈

- **语言**：Go（1.25+），静态单二进制交叉编译，原生支持 `context` 超时取消与进程组管理；内置 OAuth 2.0 授权服务器与 JWT/不透明 Token 验签全部基于 Go 标准库实现，零额外重型安全框架依赖。
- **MCP SDK**：官方 [`github.com/modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk)，采用无状态 Streamable HTTP 传输协议（`/mcp`），配合反向代理（如 Cloudflare Tunnel / Nginx / Caddy）对外暴露，默认启用内置自部署 OAuth 2.0（RFC 9728 + RFC 8414），同时兼容外接第三方 OIDC/OAuth IdP 与 Cloudflare Access。
- **配置外置**：所有部署与运行时差异均通过外部 YAML/JSON 配置文件及环境变量注入，代码与仓库中绝不硬编码敏感信息或宿主机私有路径。

## 2. 模块职责划分

| 模块 | 职责 |
| --- | --- |
| `cmd/workspace-mcp` | 命令行参数解析、配置加载、鉴权中间件装配（默认 `oauth` + `builtin`，可选 `external` / `cloudflare_access` / `both`）、HTTP 服务启动、动态巡检清理循环（过期日志与空闲 Dev Container 回收）及基于 `ShutdownOrchestrator`（`shutdown.go`）的四阶段 `SIGINT`/`SIGTERM` 优雅退出（停止接入 -> 取消活跃进程与有界 HTTP 停机 -> 并发有界排空任务与子代理 -> 严格 LIFO 逆序销毁共享资源，且 `RequireDrained` 资源仅在全部子进程排空后释放）。 |
| `internal/config` | 加载 YAML/JSON 配置与环境变量覆盖，执行严格启动校验（默认强制开启内置 OAuth 2.0，严禁默认跳过鉴权；仅当显式开启 `local_dev_bypass: true` 且监听回环地址时允许本地调试绕过；校验 `server.allowed_hosts`、`auth.oauth`（`builtin` 精确 `allowed_redirect_uris` / 非根路径 `allowed_redirect_uri_prefixes` 白名单、TTL、环境变量名与 `external` OIDC/不透明 Token 参数）、`workspace.host_aliases`、`assets.*`、`devcontainer_idle_ttl`、`execution.control_cli` 策略与 SMTP 邮件头防 CR/LF 注入）。 |
| `internal/procutil` | 零内部依赖的跨平台进程组与退出码原语（Layer 0）：提供 `ConfigureProcessGroup`（`Setpgid: true`、默认有界 `WaitDelay` 保留显式配置与 `cmd.Cancel == nil` 选择退出、并避免主进程自然退出与子进程残留竞态误报取消错误）、`KillProcessGroup`（`sig <= 0` fail-closed）、Linux `/proc` 环境标签孤儿进程清理 `KillTaggedProcesses`、`ExtractExitCode`（处理 `exec.ErrWaitDelay` 回退 `ProcessState.ExitCode()`）与并发安全的 `ReapGuard`，统一承载 `task`/`subagent`/`workspace`/`runtime` 全部子进程生命周期操作。 |
| `internal/security` | 按领域模块化拆分为 `oauth_builtin*.go`（`oauth_builtin.go`/`oauth_builtin_authorize.go`/`oauth_builtin_token.go`/`oauth_builtin_ratelimit.go`）与 `auth*.go`（`auth.go`/`auth_cf.go`/`auth_oauth.go`/`auth_jwks.go`）：1) **内置自部署 OAuth 2.0 授权服务器（`BuiltinOAuthServer`）**：RFC 8414 元数据、`/oauth/authorize`（无外部 CDN 登录确认页、严格 `default-src 'none'; frame-ancestors 'none'` CSP（按行业惯例移除 `form-action` 以兼容 Chromium 跨源多跳回调）、支持多组 `clients`（独立 `client_id`/密钥/回调白名单及 `client_id` 上下文透传与用量日志）、精确与前缀回调白名单及防穿越校验、CSRF Cookie + 隐藏字段、有界按 IP 滑动窗口防爆破限流、常量时间密码比对支持明文/`sha256:`/`pbkdf2-sha256:`、强制 PKCE `S256`、60s 一次性授权码）、`/oauth/token`（`authorization_code` + `refresh_token` 严格轮换、RFC 6749 §2.3.1 URL 编码 Basic Auth 兼容、可选 `0600` 仅存哈希的 `state_file`）与 HS256 Bearer JWT 验签；2) **外接第三方 IdP 验证器（`OAuthVerifier`）**：支持 RS256/ES256 JWT（JWKS 自动发现）与非 JWT 不透明 Token（如 Google `ya29.xxx`，经 OIDC `userinfo_endpoint` + `tokeninfo` `aud`/`azp` 防 Confused Deputy 校验、SHA-256 哈希键短 TTL 缓存）及 `email_verified=true` + `allowed_emails`/`allowed_subjects` 白名单；3) **Cloudflare Access JWT** 中间件与 `MultiAuthVerifier`（`both` 模式同时兼容 `builtin` 与 `external`）；4) 基于 `<host>/<owner>/<repo>` 与无点号 `ws_<repo>_<hash>` 别名的路径规范化、软链接逃逸防护与多段白名单匹配；5) **FD 钉扎安全只读文件系统（`SafeRoot` / `OpenReadOnlyInRoot` / `ReadFileInRoot`）**（Linux `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)` + `ENOSYS`/`EPERM`/`EOPNOTSUPP` 逐段 `openat(O_NOFOLLOW)` 回退、`O_NONBLOCK` 防 FIFO 阻塞、普通文件与硬链接校验、`.git` 元数据与 `.git/config` 同 inode 防护）、**fail-closed 相对路径 Glob 匹配与重叠检测（`globpolicy`）**及**确定性环境变量合并原语（`MergeEnvPairs` / `SetEnvPairs`）**；6) 命令输出截断落盘、终端 ANSI/`\r` 清洗（`CleanTerminalOutput`）与敏感环境变量过滤。 |
| `internal/workspace` | 扫描 `<root>/<host>/<owner>/<repo>` 发现允许的仓库（含 `alias`/`host`/`owner`/`repo` 元数据）、只读目录浏览（`list_dir`）、有界文本读取（10 MiB 上限）、纯 Go 进程内原子补丁修改（`apply_patch`，`os.OpenRoot` 防软链接逃逸与 `.git/` 保护）、魔数自动识别图片/音频读取（`read_media`，图片 PNG/JPEG/WebP/GIF、音频 WAV/MP3/OGG/FLAC/M4A/AAC/WebM，上限 5 MiB）、按职责拆分的共享素材空间（`assets.go`/`assets_inbox.go`/`assets_shared.go`/`assets_sync.go`，`shared_assets` 统一覆盖 `list`/`import`/`export`/`sync`）、流式 `ripgrep` 加速代码检索与只读 Git 状态查询（自动注入受限 `safe.directory`）。 |
| `internal/preview` | 可插拔短期预览链接服务（零第三方 Go 依赖，标准库原生 RESP2 客户端支持 `redis://` 与 `rediss://`）：原子单键存储元数据与二进制正文，签发 HMAC-SHA256 短期直链（`/preview/<id>?exp=...&sig=...`），通过 `http.ServeContent` 原生支持浏览器音视频 `Range` 拖拽，并对 `.html`/`.svg`/`.js` 等强制 `attachment` + 沙箱 CSP 杜绝同源 XSS。 |
| `internal/runtime` | 统一 `Executor` 接口，依据项目配置与 `.devcontainer/devcontainer.json` 自动路由至宿主机直接执行（`DirectExecutor`）或按需拉起/复用的 Dev Container（`DevContainerExecutor`），支持单飞冷启动、POSIX `sh` 精简镜像回退、容器状态查询/重建/停止（`devcontainer_control`）、容器内孤儿进程清理与空闲 TTL 自动回收。 |
| `internal/subagent` | 可插拔外挂子代理引擎（按职责拆分为 `driver.go`/`driver_pi.go`/`engine.go`/`runner_direct.go`/`runner_docker.go`、`review.go`/`review_git.go`/`review_modes.go` 与 `roles_policy.go`/`roles_snapshot.go`/`roles_rollback.go`）：通过 `AgentDriver` 接缝（默认 `PiDriver`）隔离具体 CLI 参数构造与输出解析（`FormatParsedSummary`/`Engine.FormatSummary`），支持 `docker` DinD 托管容器与 `direct` Landlock 本机模式（经 `stdin` 传 Prompt、仅注入目标 API Key 并强制剥离 `GH_TOKEN`/`GITEA_TOKEN`）、多角色三层硬防越权与基线回滚、有界优雅停机契约（`BeginShutdown`/`Drain(ctx)`），以及独立 detached git worktree 代码审查（`diff`/`full`/`security`/`arch` 四模式、`diff`/`full` 可自定义 Prompt、`security`/`arch` 内置专用 Prompt，以及 `exclude_paths`/`exclude_categories`/`min_severity` 过滤）。 |
| `internal/task` | 按职责模块化拆分为 `manager.go`/`buffer.go`/`repo_locks.go`/`sync_exec.go`/`supervisor.go`/`bg_watch.go`/`bg_ops.go`/`lifecycle.go`：提供同步命令执行（`run_bash` 按路由策略、`run_python` 限定在控制面执行；默认 `30s`、默认硬上限 `45s`）、强类型控制面工作流引擎（`git_workflow` 与 `forge_workflow`，涵盖受控免 URL `clone`、`fetch`/`pull`/`push` 的 `background: true` 异步执行及只读/写分级 RBAC 门禁）、Dev Container 生命周期控制（`devcontainer_control`）与统一异步后台任务监督器（`supervisor.go`/`lifecycle.go` 收口 `StartBG`/`StartExternalBG`/DevContainer 生命周期、异步 `clone` 与异步 `git_workflow` `fetch`/`pull`/`push` 五条启动路径，统一槽位预留、`shutdownCtx` 派生、启动前双门控、原子交接与 `BeginShutdown`/`CancelActiveRuns`/`Drain(ctx)` 生命周期契约，且不越权关闭外部注入凭据）：支持由 `work_dir` 自动推导并校验规范项目 ID、独立进程组（`Setpgid: true`）、`run_bash`/`start_bg` 禁止直接调用 `gh`/`tea` 守卫、有界滑动内存窗口、并发上限、活跃任务回收豁免、可配等待上限与按客户端软上限的 `WaitBGWithOptions`（带 `bg_wait_progress_interval` 周期性 MCP 进度心跳）、历史任务淘汰、过期日志清理及支持按任务类型/耗时阈值过滤（`notifications.always_notify_kinds` / `notifications.min_bg_duration`）与逐任务 `notify` 覆盖的异步完成/缺工具通知钩子。 |
| `internal/notify` | 基于 Go 标准库的可选异步任务完成通知层：支持强制 TLS 1.2+/STARTTLS 的 SMTP 邮件通知（自定义标题前缀触发远端 Agent 唤醒）、无重定向 HTTP Webhook POST 通知（结构化 JSON 载荷、可选 Bearer 鉴权与 HMAC-SHA256 `X-Workspace-MCP-Signature-256` 签名），以及互不阻塞的 `MultiNotifier` 多通道分发。 |
| `internal/mcp` | 按职责拆分为 `server.go`/`server_types.go`/`server_tools.go`/`server_http.go`/`server_rbac.go` 与 `tasks_ui.go`（HTML 模板外置为 `//go:embed templates/tasks_login.html templates/tasks_dashboard.html`）：基于官方 Go MCP SDK 注册 16 个常驻强类型工具（及按 `assets.*`、`preview.redis_url`、`subagent.enabled` 条件注册的最多 4 个可选工具：`shared_assets`、`create_preview_link`、`review_code`、`dispatch_subagent`，总上限 20 个），挂载 `/mcp` Streamable HTTP 处理器（`serverInfo.icons` PNG 优先 + SVG 回退）、免鉴权跨域静态图标端点（`/favicon.ico`、`/icon.png`、`/icon.svg`、`/apple-touch-icon.png`）、`/preview/` 签名预览端点、`/.well-known/oauth-protected-resource*`、`/.well-known/oauth-authorization-server`、`/oauth/authorize`、`/oauth/token`、零外部 CDN 异步任务状态看板（`/tasks`、`/tasks/login`、`/tasks/api`，复用 `client_id` + 管理员密码并按客户端 RBAC 过滤项目与 `bg_task` 终止权限）、全路由 `Host` 白名单中间件与 `/healthz` 健康检查。 |

## 3. 安全边界设计

1. **安全默认与鉴权/Host 强制兜底**：本服务面向个人机器公网暴露场景，默认开启 `auth.mode: "oauth"` + `auth.oauth.provider: "builtin"` 且 `auth.local_dev_bypass: false`（零第三方依赖即可安全运行，缺少鉴权配置时启动 fail-closed）。内置 OAuth 强制要求 PKCE `S256`、`redirect_uri` 白名单校验（支持精确白名单 `allowed_redirect_uris` 与非根路径前缀白名单 `allowed_redirect_uri_prefixes`，禁止通配符 `*`、拦截 `..`/`%2e` 穿越、域名伪造与协议降级，杜绝开放重定向，支持按 `clients` 隔离不同平台客户端密钥、回调白名单与 `client_id` 审计日志，`/oauth/authorize` 启用 `default-src 'none'; frame-ancestors 'none'` 防 XSS/点击劫持）、常量时间凭据比对、CSRF 防护、有界按 IP 滑动窗口防爆破限流、一次性授权码与 Refresh Token 轮换；外接第三方 IdP 模式强制要求 `allowed_emails`/`allowed_subjects` 白名单与 `email_verified: true`，并在校验 Google 等不透明 Token 时通过 `tokeninfo` 核验 `aud`/`azp` 防 Confused Deputy 跨站复用。配置 `server.allowed_hosts` 时在 HTTP mux 外层对全路由校验 `Host` 头以防 DNS Rebinding；仅当用户显式设置 `auth.local_dev_bypass: true` 且监听回环地址（`127.0.0.1` / `localhost`）时允许本地调试跳过校验。
2. **工作区路径与别名隔离**：所有传入的路径与工作目录在解析后必须位于 `workspace.root` 之下（同时兼容无点号 `ws_...` 别名与规范 `<host>/<owner>/<repo>` 路径）；启用 `allowed_projects` 白名单时严禁越权访问非白名单仓库或父目录，阻止 `..` 路径穿越与软链接逃逸；`git_workflow(action=clone)` 仅允许从合法远端目标推导 `<host>/<owner>/<repo>`，命中白名单且目录不存在时才允许克隆（带原子锁防并发竞争）。
3. **控制面与 DevContainer 职责边界**：控制面不再暴露自由参数的原始 CLI 执行入口，而是通过两个强类型结构化工具 `git_workflow` 与 `forge_workflow` 在 DevContainer 外复用控制面凭据并以参数数组直接执行（不经过 Shell），且强制校验 `.git/config` 安全性及所有远端 URL 与规范项目一致（fail-closed）：`git_workflow` 永久不支持 `git rebase`、`git reset --hard` 与 `git push --force`，并在 `commit` 时执行可选的纯 Go 静态门禁（`execution.control_cli.git_commit_policy`）；`forge_workflow` 锁定 `--repo <owner>/<repo>`，并在 `pr_create`（校验关联工单存在性或豁免分支，允许早期/草稿 PR）与 `pr_merge`（仅 `merge`/`squash`，不支持 `rebase`，强制校验全量工单检查点与验证证据）上分层执行 PR 门禁；`run_python` 始终在 DevContainer 外的控制面执行；`run_bash` 与 `start_bg` 在存在 `.devcontainer` 时路由至容器内执行，并禁止直接调用 `gh` 和 `tea`。
4. **多模态图片/音频与共享素材空间隔离**：`read_media` 严格通过魔数自动识别并放行白名单媒体格式（图片仅 PNG/JPEG/WebP/GIF，音频仅 WAV/MP3/OGG/FLAC/M4A/AAC/WebM，上限 5 MiB，拒绝 SVG/HTML 等脚本格式），且使用 `container_path` 时强制拒绝 `direct` 模式仓库以防越权读取宿主机路径；`shared_assets` 仅在管理员配置 `assets.inbox_dir` 或 `assets.outbox_dir` 时动态注册，收件箱挂载为只读目录，过滤隐藏文件与 `*.partial` 同步中临时文件；`action="import"` 将父目录解析与末端 `Lstat` 分离并在 `MkdirAll` 后与落盘前二次校验路径边界（拒绝软链接目标，`overwrite=false` 时使用内核级原子 `os.Link` 防 TOCTOU 覆盖）；`action="export"` 与 `action="sync"`（`target="outbox"`）受 `allow_shared_space_write: true` 默认拒绝门控；`action="sync"` 仅向管理员静态配置的 `assets.sync_url` / `assets.outbox_sync_url` 发起无重定向、有界超时 HTTP POST，禁止 URL 内嵌凭据，所有同步凭据仅从环境变量读取，云盘 OAuth Token 完全隔离在外部 `rclone rcd` Sidecar 中。
5. **资源、输出与凭据防回显**：同步和异步任务均强制执行默认与最大超时上限、最大并发数、滑动内存窗口与单次返回输出字节上限；超长输出完整写入 `logging.task_log_dir`；子进程执行前按 `redact_env_keys` 过滤宿主机敏感环境变量；OAuth 密钥、SMTP 与同步密码仅从环境变量读取，严禁明文写入配置或日志。

## 4. 已实现的工具清单

### 常驻工具（16 个）

| 工具名 | 分类 | 必填参数 | 可选参数 | 用途说明 |
| --- | --- | --- | --- | --- |
| `list_workspaces` | 工作区 | 无 | 无 | 扫描 `<root>/<host>/<owner>/<repo>`，返回允许访问的仓库及其无点号 `alias`（`ws_...`）、`host`/`owner`/`repo`、Git 与 Dev Container 标记（只读） |
| `devcontainer_control` | 运行时控制 | `work_dir`、`action` | `project`、`background`、`timeout_sec` | 查询状态（`status`）、预热/启动（`up`）、重建（`rebuild`）或停止（`stop`）指定仓库的 Dev Container；`up`/`rebuild` 支持 `background: true` 异步执行并通过 `bg_task(action="wait")` 跟踪进度（有活跃任务时拒绝并发启动/重建/停止） |
| `list_dir` | 工作区 | `dir` | `max_depth`（默认 1，上限 5）、`include_hidden`、`max_entries`（默认 200，上限 1000） | 只读列举仓库或子目录结构（自动跳过 `.git`/`node_modules`/`vendor`/`.venv`） |
| `read_file` | 工作区 | `path` | `start_line`（默认 1）、`max_lines`（默认 200，上限 1000） | 按行范围安全读取仓库内文本文件（源文件上限 10 MiB，只读） |
| `apply_patch` | 工作区写入 | `work_dir`、`patch` | `dry_run`（默认 `false`） | 纯 Go 进程内原子应用标准 Unified Diff（支持单/多文件新建、局部修改与删除）；先全量内存校验上下文匹配再落盘，受 `PathGuard` + `os.OpenRoot` 与写权限 RBAC 保护，拒绝软链接逃逸与 `.git/` 元数据修改（上限 2 MiB 补丁 / 50 文件 / 5 MiB 单文件） |
| `read_media` | 多模态只读 | `path` 或（`work_dir` + `container_path`） | 无 | 安全读取仓库或 DevContainer 内部（如 `/tmp/shot.png`、`/tmp/demo.mp3`）光栅图片（PNG/JPEG/WebP/GIF）或音频（WAV/MP3/OGG/FLAC/M4A/AAC/WebM），上限 5 MiB；按魔数自动识别并返回元数据 JSON 与原生 MCP `ImageContent` / `AudioContent` |
| `search_code` | 工作区 | `dir`、`pattern` | `max_results`（默认 50，上限 200） | 在指定目录执行正则检索（优先流式 `rg`，缺失时回退 Go 遍历，只读） |
| `git_workflow` | 控制面工作流 | `action`、`work_dir`（`clone` 时改为 `provider`/`host`+`owner`+`repo`） | `branch`、`ref`、`paths`、`message`、`background` 等强类型参数 | 强类型控制面 Git 工作流（只读：`status`/`diff`/`log`/`show`/`branch_list`/`tag_list`/`rev_parse`；写门禁：`clone`/`switch`/`branch_*`/`add`/`commit`/`restore`/`reset`（仅 soft/mixed）/`stash`/`merge`/`cherry_pick`/`revert`/`tag_create`/`rm`/`mv`/`fetch`/`pull --no-rebase`/`push`（锁定 `origin` 无 `--force`；`clone`/`fetch`/`pull`/`push` 均支持 `background: true` 异步执行与每仓库写锁互斥）；永久禁用 `rebase`） |
| `forge_workflow` | 工作流门禁 | `action`、`work_dir` | `platform`（省略时 `github.com` / 已配置 GitHub Host 走 `github`，其余自建域名默认走 `gitea`）、`state`、`limit`、`title`、`description`、`background`、`scope`、`checkpoints`、`milestone`、`labels`、`issue_number`、`item_index`、`evidence_id`、`note`、`evidence_source`（默认 `control_plane`，可选 `external`）、`tag`、`zh`、`en`、`dry_run` 等 | 统一适配 GitHub（`gh`）与 Gitea（`tea`）：只读精简 JSON 列表（`list_milestones`/`list_issues`）与双平台原生 JSON 详情查看（`issue_view`/`pr_view`，GitHub 显式指定 `--json` 字段白名单避开已弃用 `projectCards` 及无界 `comments`/`reviews`，Gitea 使用 `--output json`，超出内联上限时显式返回 `truncated`/`log_path`）、模板化创建里程碑/工单（`create_milestone`/`create_issue`）、分级证据检查点勾选（`check_item`：默认 `control_plane` 校验本机 `start_bg`/`review_code`/`docs` 并标注 `[verified]`，显式 `evidence_source="external"` 允许携带外部 CI/终端摘要并标注 `external:`）、门禁核验（`verify_gate`，默认放行并显式列出 `external_evidence`，可选 `require_verified_evidence: true` 严格拦截）与固定中英双语模板发布（`create_release`） |
| `run_bash` | 同步执行 | `work_dir`、`script` | `project`、`timeout_sec` | 在仓库内同步执行短 Shell 脚本（默认 `30s`、默认硬上限 `45s`；存在 `.devcontainer` 时在容器内执行，无 `bash` 时回退 `sh`；禁止直接调用 `gh`/`tea`） |
| `run_python` | 同步执行 | `work_dir`、`script` | `project`、`timeout_sec` | 在 DevContainer 外的控制面同步执行短 `python3` 脚本（默认 `30s`、默认硬上限 `45s`） |
| `start_bg` | 后台任务 | `work_dir`、`command` | `project`、`timeout_sec`、`notify`（可选布尔值，覆盖全局通知过滤策略） | 启动独立进程组后台命令并落盘完整日志，返回任务 `id`（存在 `.devcontainer` 时在容器内执行；禁止直接调用 `gh`/`tea`） |
| `bg_task` | 后台任务 | `action`（`list` \| `wait` \| `read_log` \| `kill`） | `id`（任务 ID 或截断响应返回的 `log_id`）、`offset`、`max_bytes`（默认 32768）、`tail_bytes`（从日志末尾读取最后 N 字节，与 `offset > 0` 互斥）、`pattern`（Go RE2 正则，用于 `read_log` 检索，与 `offset > 0` / `tail_bytes > 0` 互斥）、`context_lines`（默认 3、上限 20）、`max_matches`（默认 50、上限 200）、`output_mode`（`default` \| `summary` \| `rendered`，为 `review`/`subagent` 任务剥离 `thinking_delta` JSONL 噪声并返回紧凑摘要）、`wait_timeout_sec`（`0` 等价即时轮询；省略默认按 `execution.default_bg_wait_timeout` 为 `25s`，上限按 `execution.max_bg_wait_timeout` 为 `60s` 并受客户端级 `max_bg_wait_timeout` 软上限收敛）、`raw_output` | 统一管理后台任务与落盘日志：`list` 列出所有任务（含 `total_bytes`）、`wait` 等待或轮询增量/尾部/紧凑摘要输出并返回 `total_bytes` 与 `next_offset`（默认清洗 ANSI 与 `\r` 进度条，调用方携带 MCP `progressToken` 时定期推送 `notifications/progress` 心跳防超时）、`read_log` 按 `id`/`log_id` 对 `bg-*` 与截断落盘的 `cli-*`/`sync-*`/`clone-*` 日志进行分页/尾部读取或 RE2 正则检索（受项目级 RBAC 与无符号链接打开保护；上限：输出 `256 KiB`、单行 `2 MiB`、正则扫描 `32 MiB`、pattern `512` 字节、保留最近 `256` 条落盘索引、`max_matches=0` 默认 `50`）、`kill` 强杀进程组并清理 DevContainer 内子孙进程（`kill` 需要写权限） |
| `runtime_ops` | 运维自观测 | `action`（`diagnostics` \| `gc`） | `dry_run`（`gc` 默认 `true`）、`scopes`（`idle_devcontainers` \| `orphan_review_worktrees` \| `expired_logs` \| `docker_dangling`） | `diagnostics`（只读）汇报 cgroup v2/v1 PIDs/CPU/内存水位、goroutine、僵尸进程、日志与孤儿 review worktree 统计及 sidecar 健康摘要；`gc`（写权限门控，默认 `dry_run: true`）按白名单安全回收，严守 `activeLifecycle` 锁 |

### 条件注册工具（可选，最多 4 个）

未配置对应能力时以下工具**不会出现在 MCP `tools/list` 中**，零上下文负担：

| 工具名 | 注册条件 | 必填参数 | 可选参数 | 用途说明 |
| --- | --- | --- | --- | --- |
| `shared_assets` | 配置 `assets.inbox_dir` 或 `assets.outbox_dir` | `action`（`list` \| `import` \| `export` \| `sync`） | `sub_dir`、`max_depth`、`max_entries`、`source`、`dest`、`overwrite`、`target`（`inbox` \| `outbox`）、`job_id` | 统一管理共享素材空间：`list`（只读浏览收件箱与虚拟 `outbox/`）、`import`（需写权限，原子导入至仓库）、`export`（需 `outbox_dir` 与 `allow_shared_space_write: true`）、`sync`（按 `target` 触发/轮询 `rclone rcd` 异步同步，`outbox` 需 `allow_shared_space_write: true`） |
| `create_preview_link` | 配置 `preview.redis_url` | `path` 或 (`work_dir` + `container_path`) 或 `items`（最多 20 项） | `filename`、`title`、`ttl_minutes` | 从工作区路径或 DevContainer 内部路径（如 `/tmp/demo.mp3`）拉取单文件或多产物对比画廊（纯静态零 CDN、严格 CSP + HTML 转义，支持图片并排对比、音视频同页播放与独立下载）存入 Valkey/Redis，返回带 HMAC-SHA256 签名的短期 HTTPS 直链 |
| `review_code` | 配置 `subagent.enabled: true`（多客户端 RBAC 下默认拒绝，需显式开启 `allow_subagent_review: true`） | `project` | `mode`（`diff` / `full` / `security` / `arch`）、`work_dir`、`base_ref`、`head_ref`、`paths`、`exclude_paths`、`exclude_categories`、`min_severity`、`focus`、`title`、`fetch`、`model`、`provider`、`timeout_sec` | 纯异步在独立只读 detached git worktree 中调度外挂 `pi` 执行差异审查（`diff`，自动注入 `--name-status`/`--stat` 摘要及受 `subagent.review_max_diff_bytes` [默认 64 KiB、上限 512 KiB] 约束的 unified diff 补丁）、全量/子树审计（`full`）、安全漏洞专项审计（`security`，抑制非安全风格 Nit）或架构与权衡审查（`arch`；`security`/`arch` 传入 `base_ref` 时按 diff 审查，省略时按仓库/路径清单审计），并支持可选 `exclude_paths`（同时过滤 git 清单/diff 采集与 Prompt 抑制）及 `exclude_categories`/`min_severity` 抑制过滤（`review_prompt`/`full_review_prompt` 用于自定义 `diff`/`full`，`security`/`arch` 使用内置专用 Prompt），立即返回 `task_id` 不阻塞会话并在完成后生成结构化摘要；可选配合 `subagent.review_http.enabled: true` 暴露面向 CI 的**同步** `POST /v1/review` HTTP 接口（Bearer 鉴权） |
| `dispatch_subagent` | 配置 `subagent.enabled: true`（多客户端 RBAC 下默认拒绝，需显式开启 `allow_subagent_dispatch: true`；计入单实例写者上限，不可与 `reviewer` 组合） | `work_dir`、`prompt` | `project`、`title`、`role`、`writable_paths`、`session_id`、`model`、`provider`、`exec_mode`（`subagent` / `devcontainer`）、`timeout_sec` | 纯异步在目标仓库工作目录派发写入型 `pi` 子代理任务，立即返回 `task_id` 不阻塞会话；支持 `subagent.roles` 多角色异构模型路由与三层硬防越权（策略校验 + Landlock + 基线快照事后 Diff 越界自动回滚并上报 `policy_violation: true`）及 `subagent.dispatch_exec_mode_prefer: "devcontainer"` 控制面隔离桥接（零凭据泄漏、fail-closed）；任务完成后自动解析 JSONL 输出并在 `bg_task(action="wait")` 与完成邮件通知中附带结构化摘要 |

### Breaking Changes 迁移映射（`v0.4.5` → `v0.5.0`）

| 原工具名（已移除） | 新工具及参数映射 |
| --- | --- |
| `list_bg` | `bg_task(action="list")` |
| `poll_bg` | `bg_task(action="wait", id=..., wait_timeout_sec=0, ...)` |
| `wait_bg` | `bg_task(action="wait", id=..., wait_timeout_sec=..., ...)` |
| `kill_bg` | `bg_task(action="kill", id=...)` |
| `read_image`、`read_audio` | `read_media(path=...)` 或 `read_media(work_dir=..., container_path=...)` |
| `list_inbox` | `shared_assets(action="list", ...)` |
| `import_asset` | `shared_assets(action="import", source=..., dest=..., overwrite=...)` |
| `export_asset` | `shared_assets(action="export", source=..., dest=..., overwrite=...)` |
| `sync_inbox` | `shared_assets(action="sync", target="inbox", job_id=...)` |
| `sync_outbox` | `shared_assets(action="sync", target="outbox", job_id=...)` |

> 若 `config.yaml` 中 `auth.oauth.builtin.clients.*.allowed_tools` 或 `denied_tools` 配置了上述旧工具名，请同步迁移为 `bg_task`、`read_media`、`shared_assets`。

> 所有仓库路径参数（`path`、`dir`、`work_dir`、`dest`）均推荐使用 `list_workspaces` 返回的无点号别名（如 `ws_demo_a1b2c3/assets/bg.png`），同时向下兼容规范 `<host>/<owner>/<repo>/...` 路径；`project` 省略时由 `work_dir` 自动推导。

## 5. DevContainer 生命周期与 UID 对齐

- **异步预热与重建**：`devcontainer_control` 支持 `status`、`up`、`rebuild`、`stop`；当基础镜像冷启动拉取或构建耗时较长时，建议为 `up` 或 `rebuild` 传入 `background: true`，随后通过 `bg_task(action="wait")` 跟踪日志与完成状态。
- **UID 对齐注意事项**：控制面容器（默认 `1000:1000`）、宿主机工作区目录与项目 DevContainer 镜像的用户 UID/GID 建议保持对齐（通常统一使用 `1000:1000`，或在项目 `.devcontainer/devcontainer.json` 中开启 `"updateRemoteUserUID": true`）；若各侧非 root UID 不一致，控制面与 DevContainer 交叉修改或创建工作区文件时可能出现权限不足。

## 6. GitHub Actions 自动化与部署

- **功能分支验证（`.github/workflows/feature-test.yml`）**：仅在推送 `feature` 前缀分支（或手动触发）时执行 `go vet`、`go test -race`、`golangci-lint`、编译检查及按需单架构 Docker 构建验证，合并到 `master` 时不触发。
- **二进制发布（`.github/workflows/release.yml`）**：发布 GitHub Release 时交叉编译 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64` 产物，生成 `checksums.txt` 并上传为 Release 附件。
- **多架构容器镜像发布（`.github/workflows/docker-release.yaml`）**：发布 GitHub Release 时构建并推送 `linux/amd64` 与 `linux/arm64` 镜像至 GHCR，配置 Docker Hub Secret 时自动双推。
