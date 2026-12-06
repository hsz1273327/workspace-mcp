# workspace-mcp 架构设计文档

## 1. 目标与技术栈

- **语言**：Go（1.25+），静态单二进制交叉编译，原生支持 `context` 超时取消与进程组管理。
- **MCP SDK**：官方 [`github.com/modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk)（v1.9.0），采用无状态 Streamable HTTP 传输协议（`/mcp`），配合反向代理（如 Cloudflare Tunnel）对外暴露。
- **规范工作区布局**：统一采用 `<workspace.root>/<host>/<owner>/<repo>` 三段式目录结构（例如 `github.com/example-org/demo`、`gitea.example.com/team/demo`），天然与 Git URL 1:1 映射并避免多平台同名仓库冲突。
- **配置外置**：所有部署与运行时差异均通过外部 YAML/JSON 配置文件及环境变量注入，代码与仓库中绝不硬编码敏感信息或宿主机私有路径。

## 2. 模块职责划分

| 模块 | 职责 |
| --- | --- |
| `cmd/workspace-mcp` | 命令行参数解析、配置加载、HTTP 服务启动、定期清理任务（过期日志与空闲 Dev Container 回收）及 `SIGINT`/`SIGTERM` 优雅退出。 |
| `internal/config` | 加载 YAML/JSON 配置与环境变量覆盖，执行严格启动校验（非本地开发模式禁止关闭鉴权；开启 `local_dev_bypass` 时强制绑定回环地址；SMTP 邮件头防 CR/LF 注入）。 |
| `internal/security` | 1) Cloudflare Access JWT 中间件（JWKS 缓存/刷新、有界过期宽限与 fail-closed、RS256 验签及 `iss`/`aud`/`exp`/`nbf` 校验）；2) 基于 `<host>/<owner>/<repo>` 的路径规范化、软链接逃逸防护与多段白名单匹配；3) 命令输出截断落盘与敏感环境变量过滤。 |
| `internal/workspace` | 扫描 `<root>/<host>/<owner>/<repo>` 发现允许的仓库（含 `host`/`owner`/`repo` 元数据）、有界文件读取（10 MiB 源文件上限）、流式 `ripgrep` 加速代码检索（自动回退 Go 内置遍历）与只读 Git 状态查询。 |
| `internal/runtime` | 统一 `Executor` 接口，依据项目配置与 `.devcontainer/devcontainer.json` 自动路由至宿主机直接执行（`DirectExecutor`）或按需复用的 Dev Container（`DevContainerExecutor`），并支持按空闲 TTL 自动停止闲置容器。 |
| `internal/task` | 同步命令执行与异步后台任务管理器：支持由 `work_dir` 自动推导规范项目 ID（`<host>/<owner>/<repo>`）、独立进程组（`Setpgid: true`）、有界滑动内存窗口、并发上限、短等待 `WaitBG`、历史任务淘汰（`max_retained_bg_tasks`）、过期日志清理（`task_log_retention`）及异步完成通知钩子。 |
| `internal/notify` | 基于 Go 标准库 `net/smtp` 与 `crypto/tls`（强制 TLS 1.2+ / STARTTLS）的可选任务完成邮件通知器，支持自定义标题前缀以触发远端 Agent 自动唤醒。 |
| `internal/mcp` | 基于官方 Go MCP SDK 注册 11 个强类型工具，挂载 `/mcp` Streamable HTTP 处理器与 `/healthz` 健康检查。 |

## 3. 安全边界设计

1. **鉴权强制兜底**：生产模式必须开启 Cloudflare Access JWT 校验，拒绝缺失或无效 `Cf-Access-Jwt-Assertion` 的请求；仅当配置显式启用 `auth.local_dev_bypass: true` 且监听地址为 `127.0.0.1` / `localhost` 时允许本地调试绕过。
2. **工作区路径隔离**：所有传入的路径与工作目录在解析后必须位于 `workspace.root` 之下；启用 `allowed_projects` 白名单（支持完整 `host/owner/repo` 或 `host/owner` 组前缀）时，严格禁止直接指向根、`host` 或 `host/owner` 父目录，阻止 `..` 路径穿越与软链接越权。
3. **资源与输出上限**：同步和异步任务均强制执行默认与最大超时上限、最大并发数、滑动内存窗口与单次返回输出字节上限；超长输出完整写入 `logging.task_log_dir`，仅向模型返回截断摘要与日志路径。
4. **凭据防回显**：子进程执行前按 `redact_env_keys` 过滤宿主机敏感环境变量；SMTP 密码仅从 `password_env` 指定的环境变量读取，严禁明文写入配置或日志。

## 4. 已实现的工具清单

- **工作区与代码检索**：`list_workspaces`、`read_file`、`search_code`、`git_status`
- **同步命令执行**：`run_bash`、`run_python`
- **后台任务管理**：`start_bg`、`poll_bg`、`wait_bg`、`kill_bg`、`list_bg`

## 5. GitHub Actions 自动化与部署

- **功能分支验证（`.github/workflows/feature-test.yml`）**：仅在推送 `feature` 前缀分支（或手动触发）时执行 `go vet`、`go test -race`、`golangci-lint` 与编译检查，合并到 `master` 时不触发。
- **二进制发布（`.github/workflows/release.yml`）**：发布 GitHub Release 时交叉编译 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64` 产物，生成 `checksums.txt` 并上传为 Release 附件。
- **多架构容器镜像发布（`.github/workflows/docker-release.yaml`）**：发布 GitHub Release 时构建并推送 `linux/amd64` 与 `linux/arm64` 镜像至 GHCR，配置 Docker Hub Secret 时自动双推。

部署步骤与资源占用预估请参阅 [docs/deployment-and-resources.md](deployment-and-resources.md)。
