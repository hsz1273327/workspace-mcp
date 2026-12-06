# workspace-mcp

[English](README.md) | [简体中文](README.zh-CN.md)

基于 Go 编写的自建远程工程控制面 MCP（Model Context Protocol）服务，面向个人开发与家庭服务器（如 NUC8 / NAS）场景，通过 Cloudflare Tunnel + Access 安全连接远端大模型客户端。

## 核心特性

- **规范 `<host>/<owner>/<repo>` 三段式工作区布局**：所有仓库统一存放在 `<workspace.root>/<host>/<owner>/<repo>` 下（例如 `github.com/example-org/demo`、`gitea.example.com/team/demo`），与 Git 仓库 URL 天然 1:1 对应，彻底消除多平台（GitHub / 自建 Gitea 等）同名仓库冲突。
- **控制面与运行时解耦**：统一挂载工作区父目录，按需检测并复用项目级 `.devcontainer/devcontainer.json`（`devcontainer up` / `devcontainer exec`），支持闲置容器自动回收与独立的 DinD Sidecar 容器化编排。
- **配置外置（Configuration Over Code）**：所有路径映射、运行环境路由策略、超时限制、邮件通知与鉴权参数均通过配置文件和环境变量注入，仓库内仅保留脱敏模板（`config.example.yaml`、`docker-compose.example.yml`、`.env.example`）。
- **安全边界优先**：生产环境强制校验 Cloudflare Access JWT（带 JWKS 过期宽限与 fail-closed）；所有文件与工作目录访问严格限制在允许的工作区根目录与白名单内；输出自动截断落盘并防敏感环境变量泄漏。
- **同步、后台与长任务自动唤醒**：支持同步命令执行、进程组（Process Group）级后台任务管理与短等待（`wait_bg`）、任务历史与过期日志自动清理，以及可配置标题前缀的 SMTP 完成邮件通知（配合 Gemini 邮件触发器自动唤醒）。

## 目录结构

```text
.
├── .github/workflows/
│   ├── feature-test.yml            # 功能分支测试、Lint 与编译校验（仅 feature 前缀分支触发）
│   ├── release.yml                 # Release 触发的跨平台交叉编译与产物发布
│   └── docker-release.yaml         # Release 触发的多架构容器镜像发布（GHCR + 可选 Docker Hub）
├── cmd/workspace-mcp/              # 服务入口、定期清理循环与优雅退出
├── docs/
│   ├── architecture.md             # 架构设计、安全边界与工具清单
│   └── deployment-and-resources.md # 资源占用预估、Docker Compose（DinD）与 systemd 完整部署指南
├── internal/
│   ├── config/                     # 外置配置加载、环境变量覆盖与启动校验
│   ├── mcp/                        # MCP Streamable HTTP 协议层与工具注册
│   ├── notify/                     # 可选 SMTP 任务完成邮件通知器（强制 TLS / STARTTLS）
│   ├── runtime/                    # Direct / DevContainer 执行器、路由与空闲回收
│   ├── security/                   # Cloudflare Access JWT 鉴权、路径守卫与输出脱敏
│   ├── task/                       # 同步执行、后台任务、历史淘汰与过期日志清理
│   └── workspace/                  # <host>/<owner>/<repo> 发现、文件读取、ripgrep 检索与 Git 状态
├── Dockerfile                      # 多阶段 Alpine 镜像（内置 docker-cli 与 @devcontainers/cli）
├── docker-compose.example.yml      # 脱敏 Docker Compose 编排模板（含可选 DinD 与 cloudflared）
├── config.example.yaml             # 脱敏配置模板
├── .env.example                    # 脱敏环境变量模板
├── README.md                       # 英文说明文档
└── go.mod
```

## 快速开始（Docker Compose + `.devcontainer` 完整支持）

```bash
cp .env.example .env
cp config.example.yaml config.yaml
# 1. 在 config.yaml 中将 server.listen_addr 改为 "0.0.0.0:8080" 并配置 Cloudflare Access
# 2. 在 .env 中设置 WORKSPACE_MCP_HOST_WORKSPACES，并取消 DOCKER_HOST / DOCKER_TLS_VERIFY / DOCKER_CERT_PATH 注释
docker compose -f docker-compose.example.yml --profile dind up -d
```

完整部署步骤（纯 `direct` 模式、DinD Sidecar、Cloudflare Tunnel、部署后验收命令与宿主机 `systemd` 部署）请参阅 [docs/deployment-and-resources.md](docs/deployment-and-resources.md)。

## 开发与发布规范

1. **分支策略**：所有具体业务功能均需先创建 Issue，并从 `master` 拉取以 `feature/`（或 `feature` 前缀）命名的功能分支进行开发。
2. **测试工作流触发策略**：`.github/workflows/feature-test.yml` **仅在推送 `feature` 前缀分支时触发**（支持手动触发），合并至 `master` 时不重复触发。
3. **发布工作流**：发布 GitHub Release 时自动触发跨平台二进制打包（`release.yml`）与多架构镜像发布（`docker-release.yaml`，默认推 GHCR，配置 Secret 后自动双推 Docker Hub）。
4. **安全红线**：严禁向仓库提交真实 `config.yaml`、`.env`、密钥、Token、内网拓扑信息或个人本机绝对路径。

更多架构与部署细节请参阅 [docs/architecture.md](docs/architecture.md) 与 [docs/deployment-and-resources.md](docs/deployment-and-resources.md)。
