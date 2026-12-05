# workspace-mcp 架构设计文档

## 1. 目标与技术栈

- **语言**：Go（1.25+），静态单二进制交叉编译，原生支持 `context` 超时取消与进程组管理。
- **MCP SDK**：官方 [`github.com/modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk)，采用 Streamable HTTP 传输协议（`/mcp`），配合反向代理（如 Cloudflare Tunnel）对外暴露。
- **配置外置**：所有部署与运行时差异均通过外部 YAML 配置文件及环境变量注入，代码与仓库中绝不硬编码敏感信息或宿主机私有路径。

## 2. 模块职责划分

| 模块 | 职责 |
| --- | --- |
| `cmd/workspace-mcp` | 命令行参数解析、配置加载、HTTP 服务启动与 `SIGINT`/`SIGTERM` 优雅退出（回收所有后台任务进程组）。 |
| `internal/config` | 加载 YAML 配置与环境变量覆盖，执行严格启动校验（例如非本地开发模式禁止关闭鉴权、开启本地跳过鉴权时强制绑定回环地址）。 |
| `internal/security` | 1) Cloudflare Access JWT 中间件（JWKS 缓存与签名、`iss`、`aud`、时间偏移校验）；2) 工作区路径规范化与软链接逃逸防护（`filepath.Clean` + `filepath.EvalSymlinks`）；3) 命令输出大小截断、日志落盘与敏感环境变量脱敏。 |
| `internal/workspace` | 工作区父目录扫描、项目白名单过滤、安全文件读取、代码检索与只读 Git 状态查询。 |
| `internal/runtime` | 统一 `Executor` 接口，依据项目配置与 `.devcontainer/devcontainer.json` 自动路由至宿主机直接执行（`DirectExecutor`）或按需复用的 Dev Container（`DevContainerExecutor`）。 |
| `internal/task` | 同步命令执行与异步后台任务管理器：统一使用独立进程组（`Setpgid: true`），支持并发上限、超时强杀整组进程、增量输出轮询与完整日志落盘。 |
| `internal/mcp` | 基于官方 Go MCP SDK 注册工具与强类型参数 Schema，挂载 `/mcp` Streamable HTTP 处理器与 `/healthz` 健康检查。 |

## 3. 安全边界设计

1. **鉴权强制兜底**：生产模式必须开启 Cloudflare Access JWT 校验，拒绝缺失或无效 `Cf-Access-Jwt-Assertion` 的请求；仅当配置显式启用 `auth.local_dev_bypass: true` 且监听地址为 `127.0.0.1` / `localhost` 时允许本地调试绕过。
2. **工作区路径隔离**：所有传入的路径与工作目录在解析后必须位于 `workspace.root`（及配置的项目白名单）之下，阻止 `..` 路径穿越与软链接越权。
3. **资源与输出上限**：同步和异步任务均强制执行默认与最大超时上限、最大并发数以及单次返回输出字节上限；超长输出完整写入 `logging.task_log_dir`，仅向模型返回截断摘要与相对日志路径。
4. **凭据防回显**：子进程执行前支持环境变量白名单/敏感键过滤，日志与错误返回禁止泄露宿主机敏感环境变量。

## 4. MVP 首批工具规划

将在后续功能分支（`feature/*`）中逐步落地以下核心工具：

- **工作区与代码检索**：`list_workspaces`、`read_file`、`search_code`、`git_status`
- **同步命令执行**：`run_bash`、`run_python`
- **后台任务管理**：`start_bg`、`poll_bg`、`kill_bg`、`list_bg`

## 5. GitHub Actions 自动化策略

- **功能分支验证（`.github/workflows/feature-test.yml`）**：仅在推送 `feature` 前缀分支（或手动触发）时执行 `go vet`、`go test -race`、`golangci-lint` 与编译检查，合并到 `master` 时不触发。
- **版本发布（`.github/workflows/release.yml`）**：在发布 GitHub Release（`published`）时触发，自动交叉编译 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64` 产物，注入版本元数据（`ldflags`），打包生成 `checksums.txt` 并上传为 Release 附件。
