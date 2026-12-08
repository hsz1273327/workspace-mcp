# workspace-mcp 架构设计

## 1. 目标与技术栈

- **语言**：Go（1.25+），静态单二进制交叉编译，原生支持 `context` 超时取消与进程组管理。
- **MCP SDK**：官方 [`github.com/modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk)，采用无状态 Streamable HTTP 传输协议（`/mcp`），配合反向代理（如 Cloudflare Tunnel）对外暴露，兼容 Cloudflare Access 与标准 MCP OAuth 2.0 Protected Resource（RFC 9728）。
- **配置外置**：所有部署与运行时差异均通过外部 YAML/JSON 配置文件及环境变量注入，代码与仓库中绝不硬编码敏感信息或宿主机私有路径。

## 2. 模块职责划分

| 模块 | 职责 |
| --- | --- |
| `cmd/workspace-mcp` | 命令行参数解析、配置加载、鉴权中间件装配（`cloudflare_access` / `oauth` / `both`）、HTTP 服务启动、动态巡检清理循环（过期日志与空闲 Dev Container 回收）及 `SIGINT`/`SIGTERM` 优雅退出。 |
| `internal/config` | 加载 YAML/JSON 配置与环境变量覆盖，执行严格启动校验（非本地开发模式禁止关闭鉴权；开启 `local_dev_bypass` 时强制绑定回环地址；`server.allowed_hosts`、`auth.oauth`、`workspace.host_aliases`、`assets.*`（含禁止内嵌 URL 凭据）、`devcontainer_idle_ttl`（默认 `2h`、启用时最低 `1h`）、`execution.control_cli` 策略与 SMTP 邮件头防 CR/LF 注入）。 |
| `internal/security` | 1) Cloudflare Access JWT（RS256）与标准 OAuth 2.0 / OIDC JWT（RS256/ES256、OIDC JWKS 自动发现、有界过期宽限与 fail-closed、`email_verified=true` 与 `allowed_emails`/`allowed_subjects` 白名单）中间件；2) 基于 `<host>/<owner>/<repo>` 与无点号 `ws_<repo>_<hash>` 别名的路径规范化、软链接逃逸防护与多段白名单匹配；3) 命令输出截断落盘、终端 ANSI/`\r` 清洗（`CleanTerminalOutput`）与敏感环境变量过滤。 |
| `internal/workspace` | 扫描 `<root>/<host>/<owner>/<repo>` 发现允许的仓库（含 `alias`/`host`/`owner`/`repo` 元数据）、只读目录浏览（`list_dir`）、有界文本读取（10 MiB 上限）、魔数校验图片读取（`read_image`，PNG/JPEG/WebP/GIF，5 MiB 上限）、可选共享只读素材收件箱（`list_inbox`、`import_asset` 原子落盘与 `sync_inbox` 内网触发）、流式 `ripgrep` 加速代码检索与只读 Git 状态查询（自动注入受限 `safe.directory`）。 |
| `internal/runtime` | 统一 `Executor` 接口，依据项目配置与 `.devcontainer/devcontainer.json` 自动路由至宿主机直接执行（`DirectExecutor`）或按需拉起/复用的 Dev Container（`DevContainerExecutor`），支持单飞冷启动、POSIX `sh` 精简镜像回退、容器状态查询/重建/停止（`devcontainer_control`）、容器内孤儿进程清理与空闲 TTL 自动回收。 |
| `internal/task` | 同步命令执行（`run_bash` 按路由策略、`run_python` 限定在控制面执行；默认 `30s`、默认硬上限 `45s`）、受限控制面 CLI（`run_control_cli`）、受控仓库克隆（`clone_repo`，支持免 URL 结构化参数与 `background: true` 后台克隆）、Dev Container 生命周期控制（`devcontainer_control`）与异步后台任务管理器：支持由 `work_dir` 自动推导并校验规范项目 ID、独立进程组（`Setpgid: true`）、`run_bash`/`start_bg` 禁止直接调用 `gh`/`tea` 守卫、有界滑动内存窗口、并发上限、活跃任务回收豁免、短等待 `WaitBG`、历史任务淘汰、过期日志清理及异步完成/缺工具邮件通知钩子。 |
| `internal/notify` | 基于 Go 标准库 `net/smtp` 与 `crypto/tls`（强制 TLS 1.2+ / STARTTLS）的可选任务完成与缺工具邮件通知器，支持自定义标题前缀以触发远端 Agent 自动唤醒。 |
| `internal/mcp` | 基于官方 Go MCP SDK 注册 16 个常驻强类型工具（及按 `assets.*` 条件注册的最多 3 个素材收件箱工具），挂载 `/mcp` Streamable HTTP 处理器、`/.well-known/oauth-protected-resource*` 元数据端点、全路由 `Host` 白名单中间件与 `/healthz` 健康检查。 |

## 3. 安全边界设计

1. **鉴权与 Host 强制兜底**：生产模式必须开启 `cloudflare_access`、`oauth` 或 `both` 鉴权（`oauth` 模式强制要求配置 `allowed_emails` 或 `allowed_subjects` 白名单并校验 `email_verified: true`，防止其他账号越权）；配置 `server.allowed_hosts` 时在 HTTP mux 外层对全路由校验 `Host` 头以防 DNS Rebinding；仅当显式启用 `auth.local_dev_bypass: true` 且监听回环地址时允许本地调试绕过。
2. **工作区路径与别名隔离**：所有传入的路径与工作目录在解析后必须位于 `workspace.root` 之下（同时兼容无点号 `ws_...` 别名与规范 `<host>/<owner>/<repo>` 路径）；启用 `allowed_projects` 白名单时严禁越权访问非白名单仓库或父目录，阻止 `..` 路径穿越与软链接逃逸；`clone_repo` 仅允许从合法远端目标推导 `<host>/<owner>/<repo>`，命中白名单且目录不存在时才允许克隆（带原子锁防并发竞争）。
3. **控制面与 DevContainer 职责边界**：`run_control_cli` 默认仅允许白名单内的 `gh`、`tea`、`git` 并以参数数组直接执行（不经过 Shell），始终在 DevContainer 外复用控制面凭据；支持通过 `execution.control_cli` 自定义 `allowlist`/`denylist` 策略，同时内置不可删减的强制黑名单（`-C`、`-c`、`--git-dir`、`--work-tree`、`--config-env`、`--exec-path` 及 `git config` 子命令）；`run_python` 始终在 DevContainer 外的控制面执行，确保无 `python3` 的精简 DevContainer 或 `.devcontainer.json` 损坏时仍可正常读写修复；`run_bash` 与 `start_bg` 在存在 `.devcontainer` 时路由至容器内执行，并禁止直接调用 `gh` 和 `tea`。
4. **多模态图片与共享素材收件箱隔离**：`read_image` 仅通过魔数校验放行 PNG/JPEG/WebP/GIF（拒绝 SVG 等文本/脚本格式，5 MiB 上限）；共享收件箱仅在管理员配置 `assets.inbox_dir` 时动态注册工具，挂载为只读目录，过滤隐藏文件与 `*.partial` 同步中临时文件；`import_asset` 将父目录解析与末端 `Lstat` 分离并在 `MkdirAll` 后与落盘前二次校验路径边界（拒绝软链接目标，`overwrite=false` 时使用内核级原子 `os.Link` 防 TOCTOU 覆盖）；`sync_inbox` 仅向管理员静态配置的 `assets.sync_url` 发起无重定向、有界超时 HTTP POST，禁止 URL 内嵌凭据，所有同步凭据仅从环境变量读取，云盘 OAuth Token 完全隔离在外部 `rclone rcd` Sidecar 中。
5. **资源、输出与凭据防回显**：同步和异步任务均强制执行默认与最大超时上限、最大并发数、滑动内存窗口与单次返回输出字节上限；超长输出完整写入 `logging.task_log_dir`；子进程执行前按 `redact_env_keys` 过滤宿主机敏感环境变量；SMTP 与同步密码仅从环境变量读取，严禁明文写入配置或日志。

## 4. 已实现的工具清单

### 常驻工具（16 个）

| 工具名 | 分类 | 必填参数 | 可选参数 | 用途说明 |
| --- | --- | --- | --- | --- |
| `list_workspaces` | 工作区 | 无 | 无 | 扫描 `<root>/<host>/<owner>/<repo>`，返回允许访问的仓库及其无点号 `alias`（`ws_...`）、`host`/`owner`/`repo`、Git 与 Dev Container 标记（只读） |
| `clone_repo` | 工作区 | `provider`/`host` + `owner` + `repo`（或 `url`） | `protocol`、`branch`、`depth`、`background`、`timeout_sec` | 在控制面克隆远端仓库至规范 `<host>/<owner>/<repo>` 并返回 `alias`；推荐免 URL 结构化参数，大仓库可设 `background=true` 转为后台任务 |
| `devcontainer_control` | 运行时控制 | `work_dir`、`action` | `project`、`timeout_sec` | 查询状态（`status`）、重建（`rebuild`）或停止（`stop`）指定仓库的 Dev Container（有活跃任务时拒绝重建/停止） |
| `list_dir` | 工作区 | `dir` | `max_depth`（默认 1，上限 5）、`include_hidden`、`max_entries`（默认 200，上限 1000） | 只读列举仓库或子目录结构（自动跳过 `.git`/`node_modules`/`vendor`/`.venv`） |
| `read_file` | 工作区 | `path` | `start_line`（默认 1）、`max_lines`（默认 200，上限 1000） | 按行范围安全读取仓库内文本文件（源文件上限 10 MiB，只读） |
| `read_image` | 工作区 | `path` | 无 | 安全读取仓库内光栅图片（PNG/JPEG/WebP/GIF，上限 5 MiB），返回元数据 JSON 与原生 MCP `ImageContent`（只读） |
| `search_code` | 工作区 | `dir`、`pattern` | `max_results`（默认 50，上限 200） | 在指定目录执行正则检索（优先流式 `rg`，缺失时回退 Go 遍历，只读） |
| `git_status` | 工作区 | `dir` | 无 | 返回指定仓库当前分支与工作区变更状态（只读） |
| `run_control_cli` | 控制面 CLI | `work_dir`、`cli`、`args` | `project`、`timeout_sec` | 在 DevContainer 外的控制面直接执行白名单 CLI（`gh`、`tea`、`git`），以参数数组传参不经 Shell，复用控制面凭据与 `safe.directory` |
| `run_bash` | 同步执行 | `work_dir`、`script` | `project`、`timeout_sec` | 在仓库内同步执行短 Shell 脚本（默认 `30s`、默认硬上限 `45s`；存在 `.devcontainer` 时在容器内执行，无 `bash` 时回退 `sh`；禁止直接调用 `gh`/`tea`） |
| `run_python` | 同步执行 | `work_dir`、`script` | `project`、`timeout_sec` | 在 DevContainer 外的控制面同步执行短 `python3` 脚本（默认 `30s`、默认硬上限 `45s`） |
| `start_bg` | 后台任务 | `work_dir`、`command` | `project`、`timeout_sec` | 启动独立进程组后台命令并落盘完整日志，返回任务 `id`（存在 `.devcontainer` 时在容器内执行；禁止直接调用 `gh`/`tea`） |
| `poll_bg` | 后台任务 | `id` | `offset`、`max_bytes`（默认 32768）、`raw_output` | 按字节偏移拉取后台任务增量输出与最新状态（默认清洗 ANSI 与 `\r` 进度条，只读） |
| `wait_bg` | 后台任务 | `id` | `offset`、`max_bytes`、`wait_timeout_sec`（默认 25，上限 60）、`raw_output` | 短等待后台任务结束并返回最新状态与增量输出（默认清洗 ANSI 与 `\r` 进度条，只读） |
| `kill_bg` | 后台任务 | `id` | 无 | 强杀后台任务进程组（DevContainer 模式下同步清理容器内子孙进程） |
| `list_bg` | 后台任务 | 无 | 无 | 列出内存中追踪的所有后台任务及其生命周期状态（只读） |

### 条件注册工具（可选，最多 3 个）

未配置 `assets.inbox_dir` 时以下工具**不会出现在 MCP `tools/list` 中**，零上下文负担：

| 工具名 | 注册条件 | 必填参数 | 可选参数 | 用途说明 |
| --- | --- | --- | --- | --- |
| `list_inbox` | 配置 `assets.inbox_dir` | 无 | `sub_dir`、`max_depth`（默认 2，上限 5）、`max_entries`（默认 200，上限 1000） | 只读浏览全局共享只读素材收件箱（自动跳过隐藏文件与 `*.partial` 同步中文件） |
| `import_asset` | 配置 `assets.inbox_dir` | `source`、`dest` | `overwrite`（默认 `false`） | 将共享收件箱中的单个素材原子复制到目标仓库路径（受 `max_import_bytes` 默认 50 MiB 限制，拒绝软链接目标） |
| `sync_inbox` | 同时配置 `assets.inbox_dir` 与 `assets.sync_url` | 无 | 无 | 向管理员配置的内网地址（如 `rclone rcd` Sidecar）发送有界超时 HTTP POST，立即触发一次云盘到共享收件箱的同步 |

> 所有仓库路径参数（`path`、`dir`、`work_dir`、`dest`）均推荐使用 `list_workspaces` 返回的无点号别名（如 `ws_demo_a1b2c3/assets/bg.png`），同时向下兼容规范 `<host>/<owner>/<repo>/...` 路径；`project` 省略时由 `work_dir` 自动推导。

## 5. GitHub Actions 自动化与部署

- **功能分支验证（`.github/workflows/feature-test.yml`）**：仅在推送 `feature` 前缀分支（或手动触发）时执行 `go vet`、`go test -race`、`golangci-lint`、编译检查及按需单架构 Docker 构建验证，合并到 `master` 时不触发。
- **二进制发布（`.github/workflows/release.yml`）**：发布 GitHub Release 时交叉编译 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64` 产物，生成 `checksums.txt` 并上传为 Release 附件。
- **多架构容器镜像发布（`.github/workflows/docker-release.yaml`）**：发布 GitHub Release 时构建并推送 `linux/amd64` 与 `linux/arm64` 镜像至 GHCR，配置 Docker Hub Secret 时自动双推。

部署步骤与资源占用预估请参阅 [docs/deployment-and-resources.md](deployment-and-resources.md)。
