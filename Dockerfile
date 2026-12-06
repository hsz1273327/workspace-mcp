# Multi-stage runtime image for workspace-mcp (linux/amd64 & linux/arm64)
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/workspace-mcp ./cmd/workspace-mcp

# Cross-compile Gitea CLI (tea) at a pinned release tag for the target architecture so Gitea
# issues/PRs/milestones work out of the box inside the container image without affecting host binaries.
ARG TEA_VERSION=v0.16.0
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go install code.gitea.io/tea@${TEA_VERSION} \
    && if [ -f "/go/bin/${TARGETOS}_${TARGETARCH}/tea" ]; then \
         cp "/go/bin/${TARGETOS}_${TARGETARCH}/tea" /out/tea; \
       else \
         cp /go/bin/tea /out/tea; \
       fi

# Official multi-arch Docker CLI image (provides docker, buildx, and compose plugins)
FROM docker:27-cli AS docker-cli

# Debian bookworm-slim (glibc) runtime with Node.js LTS, @devcontainers/cli, Docker CLI,
# bash, git, git-lfs, openssh-client, gh, tea, python3, ripgrep, and wget so all 11 MCP tools,
# Git/LFS/SSH workflows, GitHub/Gitea CLIs, and DevContainer orchestration work reliably across amd64/arm64.
FROM node:22-bookworm-slim

ARG VERSION=dev
ARG GIT_SAFE_DIRECTORY_WILDCARD=true
LABEL org.opencontainers.image.title="workspace-mcp" \
      org.opencontainers.image.description="Self-hosted Go MCP control plane for remote workspace engineering" \
      org.opencontainers.image.source="https://github.com/hsz1273327/workspace-mcp" \
      org.opencontainers.image.version="${VERSION}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates gh git git-lfs openssh-client python3 ripgrep wget \
    && npm install -g --no-audit --no-fund @devcontainers/cli \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/* /root/.npm /tmp/* \
    && git lfs install --system --skip-repo \
    && if [ "${GIT_SAFE_DIRECTORY_WILDCARD}" = "true" ]; then \
         git config --system --add safe.directory '*'; \
       fi \
    && useradd -m -u 10001 -s /bin/bash workspace \
    && mkdir -p /var/log/workspace-mcp/tasks /workspaces \
    && chown -R workspace:workspace /var/log/workspace-mcp /workspaces

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
COPY --from=builder /out/tea /usr/local/bin/tea
COPY --from=builder /out/workspace-mcp /usr/local/bin/workspace-mcp

USER workspace
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/workspace-mcp"]
