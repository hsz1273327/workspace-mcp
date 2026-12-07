# workspace-mcp 架构设计

## 1. 目标与技术栈

- **语言**：Go（1.25+），静态单二进制交叉编译，原生支持 `context` 超时取消与进程组管理。
- **MCP SDK**：官方 [`github.com/modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk)（v1.9.0），采用无状态 Streamable HTTP 传输协议（`/mcp`），配合反向代理（如 Cloudflare Tunnel）对外暴露。
- **规范工作区布局**：统一采用 `<workspace.root>/<host>/<owner>/<repo>` 三段式目录结构（例如 `github.com/example-org/demo`、`gitea.example.com/team/demo`），天然与 Git URL 1:1 映射并避免多平台同名仓库冲突。
- **配置外置**：所有部署与运行时差异均通过外部 YAML/JSON 配置文件及环境变量注入，代码与仓库中绝不硬编码敏感信息或宿主机私有路径。

## 2. 模块职责划分

| 模块 | 职责 |
| --- | --- |
| `cmd/workspace-mcp` | 命令行参数解析、配置加载、HTTP 服务启动、动态巡检清理循环（过期日志与空闲 Dev Container 回收）及 `SIGINT`/`SIGTERM` 优雅退出。 |
| `internal/config` | 加载 YAML/JSON 配置与环境变量覆盖，执行严格启动校验（非本地开发模式禁止关闭鉴权；开启 `local_dev_bypass` 时强制绑定回环地址；`devcontainer_idle_ttl` 默认 `2h` 且启用时最低 `1h`；`execution.control_cli` 策略模式与裸二进制名校验；SMTP 邮件头防 CR/LF 注入）。 |
| `internal/security` | 1) Cloudflare Access JWT 中间件（JWKS 缓存/刷新、有界过期宽限与 fail-closed、RS256 验签及 `iss`/`aud`/`exp`/`nbf` 校验）；2) 基于 `<host>/<owner>/<repo>` 的路径规范化、软链接逃逸防护与多段白名单匹配；3) 命令输出截断落盘与敏感环境变量过滤。 |
| `internal/workspace` | 扫描 `<root>/<host>/<owner>/<repo>` 发现允许的仓库（含 `host`/`owner`/`repo` 元数据）、有界文件读取（10 MiB 源文件上限）、流式 `ripgrep` 加速代码检索（自动回退 Go 内置遍历）与只读 Git 状态查询（自动注入受限 `safe.directory`）。 |
| `internal/runtime` | 统一 `Executor` 接口，依据项目配置与 `.devcontainer/devcontainer.json` 自动路由至宿主机直接执行（`DirectExecutor`）或按需拉起/复用的 Dev Container（`DevContainerExecutor`），支持单飞冷启动、POSIX `sh` 精简镜像回退、容器状态查询/重建/停止（`devcontainer_control`）、容器内孤儿进程清理与空闲 TTL 自动回收。 |
| `internal/task` | 同步命令执行（`run_bash` 按路由策略、`run_python` 限定在控制面执行）、受限控制面 CLI（`run_control_cli`）、受控仓库克隆（`clone_repo`）、Dev Container 生命周期控制（`devcontainer_control`）与异步后台任务管理器：支持由 `work_dir` 自动推导并校验规范项目 ID（`<host>/<owner>/<repo>`）、独立进程组（`Setpgid: true`）、`run_bash`/`start_bg` 禁止直接调用 `gh`/`tea` 守卫、有界滑动内存窗口、并发上限、活跃任务回收豁免、短等待 `WaitBG`、历史任务淘汰（`max_retained_bg_tasks`）、过期日志清理（`task_log_retention`）及异步完成/缺工具邮件通知钩子。 |
| `internal/notify` | 基于 Go 标准库 `net/smtp` 与 `crypto/tls`（强制 TLS 1.2+ / STARTTLS）的可选任务完成与缺工具邮件通知器，支持自定义标题前缀以触发远端 Agent 自动唤醒。 |
| `internal/mcp` | 基于官方 Go MCP SDK 注册 14 个强类型工具，挂载 `/mcp` Streamable HTTP 处理器与 `/healthz` 健康检查。 |

## 3. 安全边界设计

1. **鉴权强制兜底**：生产模式必须开启 Cloudflare Access JWT 校验，拒绝缺失或无效 `Cf-Access-Jwt-Assertion` 的请求；仅当配置显式启用 `auth.local_dev_bypass: true` 且监听地址为 `127.0.0.1` / `localhost` 时允许本地调试绕过。
2. **工作区路径隔离**：所有传入的路径与工作目录在解析后必须位于 `workspace.root` 之下；启用 `allowed_projects` 白名单（支持完整 `host/owner/repo` 或 `host/owner` 组前缀）时，严格禁止直接指向根、`host` 或 `host/owner` 父目录，阻止 `..` 路径穿越与软链接越权；`clone_repo` 仅允许从合法远端 URL 推导 `<host>/<owner>/<repo>`，命中白名单且目录不存在时才允许克隆。
3. **控制面与 DevContainer 职责边界**：`run_control_cli` 默认仅允许白名单内的 `gh`、`tea`、`git` 并以参数数组直接执行（不经过 Shell），始终在 DevContainer 外复用控制面凭据；支持通过 `execution.control_cli` 自定义 `allowlist`/`denylist` 策略，同时内置不可删减的强制黑名单（`-C`、`-c`、`--git-dir`、`--work-tree`、`--config-env`、`--exec-path` 及 `git config` 子命令）；`run_python` 始终在 DevContainer 外的控制面执行，确保无 `python3` 的精简 DevContainer 或 `.devcontainer.json` 损坏时仍可正常读写修复；`run_bash` 与 `start_bg` 在存在 `.devcontainer` 时路由至容器内执行，并禁止直接调用 `gh` 和 `tea`。
4. **资源与输出上限**：同步和异步任务均强制执行默认与最大超时上限、最大并发数、滑动内存窗口与单次返回输出字节上限；超长输出完整写入 `logging.task_log_dir`，仅向模型返回截断摘要与日志路径。
5. **凭据防回显**：子进程执行前按 `redact_env_keys` 过滤宿主机敏感环境变量；SMTP 密码仅从 `password_env` 指定的环境变量读取，严禁明文写入配置或日志。

## 4. 已实现的工具清单（14 个）

| 工具名 | 分类 | 必填参数 | 可选参数 | 用途说明 |
| --- | --- | --- | --- | --- |
| `list_workspaces` | 工作区 | 无 | 无 | 扫描 `<root>/<host>/<owner>/<repo>`，返回允许访问的仓库及其 `host`/`owner`/`repo`、Git 与 Dev Container 标记 |
| `clone_repo` | 工作区 | `url` | `branch`、`depth`、`timeout_sec` | 在控制面将远端 Git URL 克隆至规范 `<host>/<owner>/<repo>` 目录（受 `allowed_projects` 白名单约束） |
| `devcontainer_control` | 运行时控制 | `work_dir`、`action` | `project`、`timeout_sec` | 查询状态（`status`）、重建（`rebuild`）或停止（`stop`）指定仓库的 Dev Container（有活跃任务时拒绝重建/停止） |
| `read_file` | 工作区 | `path` | `start_line`（默认 1）、`max_lines`（默认 200，上限 1000） | 按行范围安全读取仓库内文本文件（源文件上限 10 MiB） |
| `search_code` | 工作区 | `dir`、`pattern` | `max_results`（默认 50，上限 200） | 在指定目录执行正则检索（优先流式 `rg`，缺失时回退 Go 遍历） |
| `git_status` | 工作区 | `dir` | 无 | 返回指定仓库当前分支与工作区变更状态（只读） |
| `run_control_cli` | 控制面 CLI | `work_dir`、`cli`、`args` | `project`、`timeout_sec` | 在 DevContainer 外的控制面直接执行白名单 CLI（`gh`、`tea`、`git`），以参数数组传参不经 Shell，复用控制面凭据与 `safe.directory` |
| `run_bash` | 同步执行 | `work_dir`、`script` | `project`、`timeout_sec` | 在仓库内同步执行 Shell 脚本（存在 `.devcontainer` 时在容器内执行，无 `bash` 时回退 `sh`；禁止直接调用 `gh`/`tea`） |
| `run_python` | 同步执行 | `work_dir`、`script` | `project`、`timeout_sec` | 在 DevContainer 外的控制面同步执行 `python3` 脚本 |
| `start_bg` | 后台任务 | `work_dir`、`command` | `project`、`timeout_sec` | 启动独立进程组后台命令并落盘完整日志，返回任务 `id`（存在 `.devcontainer` 时在容器内执行；禁止直接调用 `gh`/`tea`） |
| `poll_bg` | 后台任务 | `id` | `offset`、`max_bytes`（默认 32768） | 按字节偏移拉取后台任务增量输出与最新状态 |
| `wait_bg` | 后台任务 | `id` | `offset`、`max_bytes`、`wait_timeout_sec`（默认 25，上限 60） | 短等待后台任务结束并返回最新状态与增量输出 |
| `kill_bg` | 后台任务 | `id` | 无 | 强杀后台任务进程组（DevContainer 模式下同步清理容器内子孙进程） |
| `list_bg` | 后台任务 | 无 | 无 | 列出内存中追踪的所有后台任务及其生命周期状态 |

> 所有路径参数（`path`、`dir`、`work_dir`）均相对于 `workspace.root` 下的 `<host>/<owner>/<repo>`（例如 `github.com/example-org/demo`）；`project` 省略时由 `work_dir` 自动推导，显式传入时须与推导结果一致。

## 5. GitHub Actions 自动化与部署

- **功能分支验证（`.github/workflows/feature-test.yml`）**：仅在推送 `feature` 前缀分支（或手动触发）时执行 `go vet`、`go test -race`、`golangci-lint`、编译检查及按需单架构 Docker 构建验证，合并到 `master` 时不触发。
- **二进制发布（`.github/workflows/release.yml`）**：发布 GitHub Release 时交叉编译 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64` 产物，生成 `checksums.txt` 并上传为 Release 附件。
- **多架构容器镜像发布（`.github/workflows/docker-release.yaml`）**：发布 GitHub Release 时构建并推送 `linux/amd64` 与 `linux/arm64` 镜像至 GHCR，配置 Docker Hub Secret 时自动双推。

部署步骤与资源占用预估请参阅 [docs/deployment-and-resources.md](deployment-and-resources.md)。
