# Multi-stage runtime image for workspace-mcp (linux/amd64 & linux/arm64)
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder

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

# Official multi-arch Docker CLI image (provides docker, buildx, and compose plugins)
FROM docker:27-cli AS docker-cli

# Debian bookworm-slim (glibc) runtime with Node.js LTS, @devcontainers/cli, Docker CLI,
# bash, git, python3, ripgrep, and wget so all 11 MCP tools and DevContainer orchestration
# work reliably across amd64/arm64 without musl native-module compilation issues.
FROM node:22-bookworm-slim

ARG VERSION=dev
LABEL org.opencontainers.image.title="workspace-mcp" \
      org.opencontainers.image.description="Self-hosted Go MCP control plane for remote workspace engineering" \
      org.opencontainers.image.source="https://github.com/hsz1273327/workspace-mcp" \
      org.opencontainers.image.version="${VERSION}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates git python3 ripgrep wget \
    && npm install -g --no-audit --no-fund @devcontainers/cli \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/* /root/.npm /tmp/* \
    && git config --system --add safe.directory '*' \
    && useradd -m -u 10001 -s /bin/bash workspace \
    && mkdir -p /var/log/workspace-mcp/tasks /workspaces \
    && chown -R workspace:workspace /var/log/workspace-mcp /workspaces

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
COPY --from=builder /out/workspace-mcp /usr/local/bin/workspace-mcp

USER workspace
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/workspace-mcp"]
