# Multi-stage minimal runtime image for workspace-mcp
FROM golang:1.25-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/workspace-mcp ./cmd/workspace-mcp

# Alpine runtime includes bash, git, ripgrep, and CA certs (~25 MiB total) so direct-mode tools work out of the box.
FROM alpine:3.21

RUN apk add --no-cache bash ca-certificates git ripgrep \
    && adduser -D -u 10001 workspace

COPY --from=builder /out/workspace-mcp /usr/local/bin/workspace-mcp

USER workspace
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/workspace-mcp"]
