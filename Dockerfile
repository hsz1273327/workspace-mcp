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

# Alpine runtime includes bash, git, ripgrep, docker-cli (with buildx and compose plugins),
# nodejs, and @devcontainers/cli so DevContainer orchestration via the DinD sidecar works
# out of the box without running workspace-mcp as root.
FROM alpine:3.21

ARG VERSION=dev
LABEL org.opencontainers.image.title="workspace-mcp" \
      org.opencontainers.image.description="Self-hosted Go MCP control plane for remote workspace engineering" \
      org.opencontainers.image.source="https://github.com/hsz1273327/workspace-mcp" \
      org.opencontainers.image.version="${VERSION}"

RUN apk add --no-cache bash ca-certificates docker-cli docker-cli-buildx docker-cli-compose git nodejs ripgrep \
    && apk add --no-cache --virtual .build-deps npm \
    && npm install -g --no-audit --no-fund @devcontainers/cli \
    && apk del .build-deps \
    && rm -rf /root/.npm /tmp/* \
    && adduser -D -u 10001 workspace \
    && mkdir -p /var/log/workspace-mcp/tasks /workspaces \
    && chown -R workspace:workspace /var/log/workspace-mcp /workspaces

COPY --from=builder /out/workspace-mcp /usr/local/bin/workspace-mcp

USER workspace
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/workspace-mcp"]
