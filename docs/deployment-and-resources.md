# 部署指南与资源占用预估

本文档提供 `workspace-mcp` 在家庭服务器（如 NUC8 / NAS）部署时的量化资源预算、推荐调优参数与部署方案（原生 `systemd` 与 Docker Compose）。

## 1. 组件资源占用预估

| 组件 | 空闲 CPU | 空闲内存 (RSS) | 峰值内存 / 磁盘估算 | 说明 |
| --- | --- | --- | --- | --- |
| **`workspace-mcp`（Go 控制面）** | < 0.1% | 12 – 20 MiB | 约 35 – 85 MiB（可控上限） | 单静态二进制，内存上限由滑动日志窗口与保留任务数决定 |
| **`cloudflared`（Cloudflare Tunnel）** | < 0.5% | 25 – 45 MiB | 50 – 80 MiB | 负责出站 TLS 隧道与 Access 接入，无需公网开放端口 |
| **轻量 Dev Container（Go / Node / Python）** | < 1% | 150 – 500 MiB / 容器 | 1 – 2 GiB（构建/测试期） | 按需启动，建议启用 `devcontainer_idle_ttl` 自动回收 |
| **重型构建（Rust / C++ / 多服务）** | 突发型 | 300 – 800 MiB / 容器 | 2 – 6 GiB | 建议配合 `max_bg_tasks` 控制并发数 |
| **任务日志目录（`task_log_dir`）** | — | — | 50 – 500 MiB | 受 `task_log_retention` 定期自动清理（默认 7 天） |

### 控制面峰值内存计算公式

```text
控制面峰值内存 ≈ 基础开销 (~20 MiB)
               + max_bg_tasks × 1 MiB              (活跃后台任务滑动内存窗口)
               + max_retained_bg_tasks × ≤1 MiB    (保留的已完成任务内存窗口)
               + 并发同步命令数 × ≤4 MiB           (同步命令内存上限)
```

- **默认配置（`max_bg_tasks: 8`、`max_retained_bg_tasks: 32`）**：极端高日志并发下控制面峰值约 **60 – 70 MiB**，日常实际通常在 **20 – 35 MiB**。
- **紧凑配置（适合 8 GB RAM NUC8 / NAS）**：设为 `max_bg_tasks: 4`、`max_retained_bg_tasks: 16`、`devcontainer_idle_ttl: "2h"`、`task_log_retention: "72h"`，控制面内存稳定压在 **40 MiB 以内**，同时避免闲置 Dev Container 长期占内存。

## 2. 内置效率与资源优化机制

1. **有界内存滑动窗口**：同步命令（4 MiB）与后台任务（1 MiB）均设内存上限，完整日志流式落盘，杜绝长构建 OOM。
2. **任务历史淘汰 + 过期日志清理**：后台每 15 分钟自动清理超过 `task_log_retention` 的历史 `.log` 文件（保留仍在运行的任务日志），并按 `max_retained_bg_tasks` 淘汰最旧已完成任务释放内存。
3. **空闲 Dev Container 回收**：开启 `runtime.devcontainer_idle_ttl`（如 `"2h"`）后，每 15 分钟自动停止超期未活跃的 Dev Container（通过 `devcontainer.local_folder` 标签精准匹配）。
4. **代码检索加速**：宿主机或容器镜像安装 `rg`（ripgrep）时，`search_code` 自动走流式 `rg` 加速路径并在达到 `max_results` 时提前结束进程；未安装时透明回退到内置 Go 遍历器。

## 3. Docker Compose 容器化部署

仓库根目录已提供脱敏模板 `docker-compose.example.yml` 与 `.env.example`（多阶段 Alpine 镜像体积约 25 MiB，内置 `bash`、`git`、`ripgrep` 与 `/healthz` 探针）：

```bash
cp .env.example .env
cp config.example.yaml config.yaml
# 注意：容器内运行时，将 config.yaml 中的 server.listen_addr 改为 "0.0.0.0:8080"
# （宿主机端口映射已在 docker-compose.example.yml 中限定为 127.0.0.1:8080:8080）

docker compose -f docker-compose.example.yml up -d
# 如需同时启动 Cloudflare Tunnel sidecar：
docker compose -f docker-compose.example.yml --profile tunnel up -d
```

### 镜像源切换与权限说明

- **镜像源 / 镜像站切换**：通过 `.env` 中的 `WORKSPACE_MCP_IMAGE` 可一键切换 GHCR、Docker Hub 或国内镜像站前缀（如 `ghcr.nju.edu.cn/hsz1273327/workspace-mcp:latest`、`ghcr.m.daocloud.io/hsz1273327/workspace-mcp:latest`）。
- **UID / GID 权限对齐**：镜像默认以非 root 用户 `workspace`（UID `10001`）运行；若宿主机 `/workspaces` 目录属主为 `1000:1000`，可在 `docker-compose.example.yml` 中取消注释 `user: "1000:1000"`。
- **Dev Container 宿主机 Docker Socket 安全边界**：不建议在容器内盲目挂载 `/var/run/docker.sock`（等同于宿主机 root 权限）。如果你需要高频编排项目级 `.devcontainer`，优先使用下方 **宿主机原生 `systemd` 二进制部署**。

## 4. 宿主机原生部署（systemd，推荐用于 Dev Container 场景）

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
