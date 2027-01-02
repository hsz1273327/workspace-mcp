# Multi-stage runtime image for workspace-mcp (linux/amd64 & linux/arm64)
# Use golang:1.26-alpine because gitea.dev/tea@v0.16.0 requires go >= 1.26.0 (go.mod targets go 1.25.0).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

ARG TARGETOS=linux
ARG TARGETARCH=amd64

# Download pinned official GitHub CLI (gh >= v2.73.0) release tarball with SHA256 verification
# for the target architecture before COPY . . so source edits do not invalidate the download cache
# and forge_workflow(action="pr_edit") avoids Debian bookworm's deprecated gh 2.23.0 GraphQL error.
ARG GH_VERSION=2.108.0
ARG GH_SHA256_AMD64=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e
ARG GH_SHA256_ARM64=46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02
RUN mkdir -p /out \
    && case "${TARGETOS}/${TARGETARCH}" in \
         linux/amd64) GH_SHA256="${GH_SHA256_AMD64}" ;; \
         linux/arm64) GH_SHA256="${GH_SHA256_ARM64}" ;; \
         *) echo "unsupported target platform for gh CLI: ${TARGETOS}/${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && GH_ARCHIVE="gh_${GH_VERSION}_${TARGETOS}_${TARGETARCH}.tar.gz" \
    && wget -q -O "/tmp/${GH_ARCHIVE}" "https://github.com/cli/cli/releases/download/v${GH_VERSION}/${GH_ARCHIVE}" \
    && echo "${GH_SHA256}  /tmp/${GH_ARCHIVE}" | sha256sum -c - \
    && tar -xzf "/tmp/${GH_ARCHIVE}" -C /tmp "gh_${GH_VERSION}_${TARGETOS}_${TARGETARCH}/bin/gh" \
    && cp "/tmp/gh_${GH_VERSION}_${TARGETOS}_${TARGETARCH}/bin/gh" /out/gh \
    && chmod 0755 /out/gh \
    && rm -rf "/tmp/${GH_ARCHIVE}" "/tmp/gh_${GH_VERSION}_${TARGETOS}_${TARGETARCH}"

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/workspace-mcp ./cmd/workspace-mcp

# Cross-compile Gitea CLI (tea) at a pinned release tag for the target architecture so Gitea
# issues/PRs/milestones work out of the box inside the container image without affecting host binaries.
ARG TEA_VERSION=v0.16.0
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go install -trimpath -ldflags="-s -w" gitea.dev/tea@${TEA_VERSION} \
    && if [ -f "/go/bin/${TARGETOS}_${TARGETARCH}/tea" ]; then \
         cp "/go/bin/${TARGETOS}_${TARGETARCH}/tea" /out/tea; \
       else \
         cp /go/bin/tea /out/tea; \
       fi

# Install @devcontainers/cli in a disposable Node.js stage so npm, npx, yarn, corepack,
# and Node.js C++ headers are excluded from the final image layers.
FROM node:22-bookworm-slim AS devcontainer-cli
RUN npm install -g --no-audit --no-fund @devcontainers/cli \
    && npm cache clean --force

# Official multi-arch Docker CLI image (provides docker, buildx, and compose plugins)
FROM docker:27-cli AS docker-cli

# Clean Debian bookworm-slim (glibc) runtime with only the Node.js binary, @devcontainers/cli,
# Docker CLI, bash, git, git-lfs, openssh-client, gh, tea, python3, ripgrep, and wget.
FROM debian:bookworm-slim

ARG VERSION=dev
ARG GIT_SAFE_DIRECTORY_WILDCARD=false
LABEL org.opencontainers.image.title="workspace-mcp" \
      org.opencontainers.image.description="Self-hosted Go MCP control plane for remote workspace engineering" \
      org.opencontainers.image.source="https://github.com/hsz1273327/workspace-mcp" \
      org.opencontainers.image.version="${VERSION}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates git git-lfs libatomic1 libnss-wrapper libstdc++6 openssh-client python3 ripgrep tini wget \
    && rm -rf /var/lib/apt/lists/* /tmp/* \
    && git lfs install --system --skip-repo \
    && if [ "${GIT_SAFE_DIRECTORY_WILDCARD}" = "true" ]; then \
         git config --system --add safe.directory '*'; \
       fi \
    && groupadd -g 1000 workspace \
    && useradd -m -u 1000 -g 1000 -s /bin/bash workspace \
    && mkdir -p /var/log/workspace-mcp/tasks /var/lib/workspace-mcp /workspaces \
    && chown -R workspace:workspace /var/log/workspace-mcp /var/lib/workspace-mcp /workspaces

COPY --from=devcontainer-cli /usr/local/bin/node /usr/local/bin/node
COPY --from=devcontainer-cli /usr/local/lib/node_modules/@devcontainers /usr/local/lib/node_modules/@devcontainers
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
COPY --from=builder /out/gh /usr/local/bin/gh
COPY --from=builder /out/tea /usr/local/bin/tea
COPY --from=builder /out/workspace-mcp /usr/local/bin/workspace-mcp
COPY --chmod=0755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --chmod=0755 scripts/check-gh-version.sh /tmp/check-gh-version.sh

# Recreate the @devcontainers/cli symlink explicitly (single-file COPY dereferences symlinks,
# breaking relative module resolution inside devcontainer.js) and verify binaries at build time.
RUN ln -s /usr/local/lib/node_modules/@devcontainers/cli/devcontainer.js /usr/local/bin/devcontainer \
    && devcontainer --version \
    && gh --version \
    && /tmp/check-gh-version.sh gh 2.73.0 \
    && rm -f /tmp/check-gh-version.sh \
    && tea --version \
    && tea pulls edit --help | grep -q -- '--ready'

USER workspace
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
