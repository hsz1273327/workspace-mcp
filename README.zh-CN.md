# workspace-mcp

[English](README.md) | 简体中文

面向个人开发与远程工程协作的自建控制面 MCP（Model Context Protocol）服务，使用 Go 构建，通过 MCP Streamable HTTP 连接远端大模型客户端（经 Cloudflare Tunnel + Access 暴露）与本地/家庭服务器开发工作区。

## 核心特性

- **控制面与运行时解耦**：统一挂载工作区父目录，按需检测并复用项目级 `.devcontainer/devcontainer.json`（`devcontainer up` / `devcontainer exec`），避免臃肿单镜像与容器套容器。
- **配置外置（Configuration Over Code）**：所有路径映射、运行环境路由策略、超时限制与鉴权参数均通过配置文件和环境变量注入，仓库内仅保留脱敏示例配置 `config.example.yaml`。
- **安全边界优先**：生产环境强制校验 Cloudflare Access JWT；所有文件与工作目录访问严格限制在允许的工作区根目录下；输出自动截断落盘并防敏感环境变量泄漏。
- **同步与后台任务管理**：支持同步命令执行与基于进程组（Process Group）生命周期管理的异步后台任务，规避网关超时与孤儿进程残留。

## 目录结构

```text
.
├── .github/workflows/
│   ├── feature-test.yml       # 功能分支测试、Lint 与编译校验（仅 feature 前缀分支触发）
│   └── release.yml            # Release 触发的跨平台交叉编译与产物发布
├── cmd/workspace-mcp/         # 服务入口与优雅退出
├── docs/architecture.md       # 架构设计、安全边界与工具清单
├── internal/
│   ├── config/                # 外置配置加载、环境变量覆盖与启动校验
│   ├── mcp/                   # MCP Streamable HTTP 协议层与工具注册
│   ├── runtime/               # Direct / DevContainer 执行器与路由策略
│   ├── security/              # Cloudflare Access JWT 鉴权、路径守卫与输出脱敏
│   ├── task/                  # 同步执行与进程组级后台任务调度
│   └── workspace/             # 工作区发现、文件读取、代码检索与 Git 状态
├── config.example.yaml        # 脱敏配置模板
├── README.md                  # 英文说明文档
└── go.mod
```

## 开发与发布规范

1. **分支策略**：所有具体业务功能均需先创建 Issue，并从 `master` 拉取以 `feature/`（或 `feature` 前缀）命名的功能分支进行开发。
2. **测试工作流触发策略**：`.github/workflows/feature-test.yml` **仅在推送 `feature` 前缀分支时触发**（支持手动触发），合并至 `master` 时不重复触发。
3. **发布工作流**：发布 GitHub Release 时自动触发 `.github/workflows/release.yml`，完成多平台交叉编译（`linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64`）、打包、生成 SHA-256 校验和并上传至对应 Release 附件。
4. **安全红线**：严禁向仓库提交真实 `config.yaml`、密钥、Token、内网拓扑信息或个人本机绝对路径。

更多设计细节请参阅 [docs/architecture.md](docs/architecture.md)。
