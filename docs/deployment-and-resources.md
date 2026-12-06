# 部署指南与资源占用预估

本文档提供 `workspace-mcp` 在家庭服务器（如 NUC8 / NAS）部署时的量化资源预算、推荐调优参数与完整部署步骤（支持纯 Docker Compose、Docker Compose + DinD Sidecar 编排 `.devcontainer`，以及宿主机原生 `systemd`）。

## 1. 组件资源占用预估

| 组件 | 空闲 CPU | 空闲内存 (RSS) | 峰值内存 / 磁盘估算 | 说明 |
| --- | --- | --- | --- | --- |
| **`workspace-mcp`（Go 控制面）** | < 0.1% | 12 – 20 MiB | 约 35 – 180 MiB（调用 `devcontainer` CLI 时短暂升高） | 镜像约 160 MiB（含 `docker-cli`、`nodejs`、`@devcontainers/cli`） |
| **`dind` Sidecar（`docker:27-dind`，可选）** | < 0.5% | 60 – 100 MiB | 视 Dev Container 数量与独立镜像卷大小而定 | 仅开启 `--profile dind` 时运行；隔离 AI 启动的 Dev Container |
| **`cloudflared`（Cloudflare Tunnel，可选）** | < 0.5% | 25 – 45 MiB | 50 – 80 MiB | 负责出站 TLS 隧道与 Access 接入，无需公网开放端口 |
| **轻量 Dev Container（Go / Node / Python）** | < 1% | 150 – 500 MiB / 容器 | 1 – 2 GiB（构建/测试期） | 按需启动，建议启用 `devcontainer_idle_ttl` 自动回收 |
| **重型构建（Rust / C++ / 多服务）** | 突发型 | 300 – 800 MiB / 容器 | 2 – 6 GiB | 建议配合 `max_bg_tasks` 控制并发数 |
| **任务日志目录（`task_log_dir`）** | — | — | 50 – 500 MiB | 受 `task_log_retention` 定期自动清理（默认 7 天） |

### 控制面峰值内存计算公式

```text
控制面峰值内存 ≈ 基础开销 (~20 MiB)
               + max_bg_tasks × 1 MiB              (活跃后台任务滑动内存窗口)
               + max_retained_bg_tasks × ≤1 MiB    (保留的已完成任务内存窗口)
               + 并发同步命令数 × ≤4 MiB           (同步命令内存上限)
               + devcontainer CLI 短暂峰值 (~100 MiB，仅冷启动期间)
```

- **默认配置（`max_bg_tasks: 8`、`max_retained_bg_tasks: 32`）**：日常控制面常驻内存约 **20 – 35 MiB**，建议 Compose 容器限制 `mem_limit: 512m` 为 Node.js `devcontainer` CLI 留足冷启动余量。
- **紧凑配置（适合 8 GB RAM NUC8 / NAS）**：设为 `max_bg_tasks: 4`、`max_retained_bg_tasks: 16`、`devcontainer_idle_ttl: "2h"`、`task_log_retention: "72h"`，既控制日志内存，也防止闲置 Dev Container 长期占内存。

## 2. 内置效率与资源优化机制

1. **有界内存滑动窗口**：同步命令（4 MiB）与后台任务（1 MiB）均设内存上限，完整日志流式落盘，杜绝长构建 OOM。
2. **任务历史淘汰 + 过期日志清理**：后台每 15 分钟自动清理超过 `task_log_retention` 的历史 `.log` 文件（保留仍在运行的任务日志），并按 `max_retained_bg_tasks` 淘汰最旧已完成任务释放内存。
3. **按需拉起与空闲 Dev Container 回收**：首次调用带 `.devcontainer/devcontainer.json` 的仓库时按需执行 `devcontainer up`（同仓库单飞互斥防并发重复拉起）；开启 `runtime.devcontainer_idle_ttl`（如 `"2h"`）后，每 15 分钟自动停止超期未活跃的 Dev Container（通过 `devcontainer.local_folder` 标签精准匹配）。
4. **代码检索加速**：镜像与宿主机安装 `rg`（ripgrep）时，`search_code` 自动走流式 `rg` 加速路径并在达到 `max_results` 时提前结束进程；未安装时透明回退到内置 Go 遍历器。

## 3. 部署模式选择

| 部署模式 | 是否支持 `.devcontainer` | 路径映射要求 | 隔离性与运维特点 |
| --- | :---: | --- | --- |
| **Docker Compose（仅 `direct` 模式）** | 否 | 宿主机任意目录 -> `/workspaces` | 最轻量、无特权容器，适合只读检索与基础脚本执行 |
| **Docker Compose + DinD Sidecar（推荐容器化方案）** | 是 | 宿主机任意目录 -> `/workspaces`（零路径耦合） | `workspace-mcp` 本体非 root 非特权；AI 拉起的 Dev Container 关在独立 `dind` 中，与宿主机 Gitea/NAS 等其他容器彻底隔离；升级 `workspace-mcp` 不会中断运行中的 Dev Container |
| **宿主机原生二进制 + `systemd`** | 是 | 直接使用宿主机真实路径 | 内存开销最低、直接复用宿主机现有 Docker 镜像缓存，适合偏爱原生二进制的场景 |

> **为什么推荐 DinD Sidecar，而不是将 `docker:dind` 作为基镜像或直接挂载宿主机 `/var/run/docker.sock`（DooD）？**
> - **对比单容器 `FROM docker:dind`**：Sidecar 模式让 `workspace-mcp` 保持非特权单进程，升级/重启 `workspace-mcp` 时不会把 `dind` 里正在运行的 Dev Container 一起杀掉。
> - **对比宿主机 `/var/run/docker.sock`（DooD）**：挂载宿主机 Docker Socket 既要求宿主机与容器工作区路径 1:1 完全同名，又等价于把整台宿主机所有容器的 root 控制权暴露给控制面；DinD Sidecar 彻底解耦路径并隔离宿主机生产容器。

## 4. Docker Compose 完整部署指南（含 DinD Sidecar）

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
   - 如需在国内网络加速拉取镜像，可将 `WORKSPACE_MCP_IMAGE` 切换为镜像站前缀（如 `ghcr.nju.edu.cn/hsz1273327/workspace-mcp:latest`）或 Docker Hub，同理可按需修改 `DOCKER_DIND_IMAGE`。
   - **如需启用 `.devcontainer`（DinD Sidecar）**，取消 `.env` 中这 3 行的注释：
     ```dotenv
     DOCKER_HOST=tcp://dind:2376
     DOCKER_TLS_VERIFY=1
     DOCKER_CERT_PATH=/certs/client
     ```
2. **编辑 `config.yaml`**：
   - 容器内监听地址必须设为 `server.listen_addr: "0.0.0.0:8080"`（宿主机端口已在 `docker-compose.example.yml` 中限定仅绑定 `127.0.0.1:8080`）。
   - 保持 `workspace.root: "/workspaces"`。
   - 生产环境填写 `auth.cloudflare_access.team_domain` 与 `audience`（保持 `local_dev_bypass: false`）。
   - 建议将 `runtime.devcontainer_idle_ttl` 设为 `"2h"`，避免闲置 Dev Container 长期占内存。

### 4.3 启动服务

```bash
# 1) 仅 direct 模式（不启用 DevContainer）
docker compose -f docker-compose.example.yml up -d

# 2) 启用 DinD Sidecar（完整支持 .devcontainer 按需拉起与隔离）
docker compose -f docker-compose.example.yml --profile dind up -d

# 3) 同时启用 DinD Sidecar + Cloudflare Tunnel
docker compose -f docker-compose.example.yml --profile dind --profile tunnel up -d
```

### 4.4 部署后验收检查

```bash
# 1. 确认 workspace-mcp 与 dind 均处于 healthy 状态
docker compose -f docker-compose.example.yml --profile dind ps

# 2. 检查控制面健康端点
curl -s http://127.0.0.1:8080/healthz

# 3. 确认 workspace-mcp 已通过 TLS 连通 dind 且 devcontainer CLI 可用
docker exec workspace-mcp docker info --format '{{.ServerVersion}}'
docker exec workspace-mcp devcontainer --version
```

若第 3 步均正常输出版本号，即可向包含 `.devcontainer/devcontainer.json` 的仓库发起 `run_bash` 工具调用：首次调用会自动触发 `devcontainer up` 拉起容器（冷启动耗时取决于镜像拉取/构建时间），后续调用自动复用运行中容器。

### 4.5 日常运维与常见问题

- **仅升级 `workspace-mcp` 而不重启 `dind`（保持运行中的 Dev Container 不断线）**：
  ```bash
  docker compose -f docker-compose.example.yml --profile dind pull workspace-mcp
  docker compose -f docker-compose.example.yml --profile dind up -d --no-deps workspace-mcp
  ```
- **清理 DinD 内积累的构建缓存与旧镜像**：
  ```bash
  docker exec workspace-mcp docker system prune -f
  ```
- **UID / GID 写入权限对齐**：镜像默认以非 root 用户 `workspace`（UID `10001`）运行；若宿主机 `/srv/workspaces` 属主为 `1000:1000` 且工具需要写入文件，可在 `docker-compose.example.yml` 中取消注释 `user: "1000:1000"`。
- **首次冷启动超时**：`run_bash` 默认同步超时为 `30s`；如果项目 `.devcontainer` 首次需要拉取大镜像或执行较长的 `postCreateCommand`，建议首次通过 `start_bg`（默认 `30m` 超时）或在 `run_bash` 中显式传入较大的 `timeout_sec`（如 `300`）完成冷启动预热，后续热调用即可秒级返回。

## 5. 宿主机原生部署（systemd）

若你希望直接在宿主机运行静态 Go 二进制并复用宿主机现有的 Docker 与 `@devcontainers/cli`（需提前在宿主机安装 Docker 与 `npm i -g @devcontainers/cli`）：

```ini
# /etc/systemd/system/workspace-mcp.service
[Unit]
Description=workspace-mcp Control Plane
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=dev
EnvironmentFile=/etc/workspace-mcp/env
ExecStart=/usr/local/bin/workspace-mcp -config /etc/workspace-mcp/config.yaml
Restart=on-failure
RestartSec=5s
MemoryMax=256M
CPUQuota=200%

[Install]
WantedBy=multi-user.target
```

其中 `/etc/workspace-mcp/env`（权限 `0600`）仅存放敏感环境变量（例如 `WORKSPACE_MCP_SMTP_PASSWORD=...`），严禁写入 Git 仓库。
