#!/bin/sh
set -eu

# When the container is launched with an arbitrary non-root UID:GID (e.g. via
# `user: "1001:1001"` in Docker Compose under `no-new-privileges:true`), the UID
# may not exist in /etc/passwd, causing `@devcontainers/cli` (`id -u -n`), ssh,
# and git to fail. Use libnss_wrapper with a temporary passwd/group pair in /tmp
# so UID resolution always succeeds without requiring root privileges.
if ! id -u -n >/dev/null 2>&1; then
  uid="$(id -u)"
  gid="$(id -g)"
  home_dir="${HOME:-/home/workspace}"
  if [ "$home_dir" = "/" ] || [ -z "$home_dir" ]; then
    home_dir="/home/workspace"
    export HOME="$home_dir"
  fi

  nss_dir="$(mktemp -d "/tmp/workspace-mcp-nss-${uid}.XXXXXX")"
  passwd_file="${nss_dir}/passwd"
  group_file="${nss_dir}/group"

  grep -v -E "^(workspace:|[^:]*:[^:]*:${uid}:)" /etc/passwd > "$passwd_file" || true
  printf 'workspace:x:%s:%s:Workspace User:%s:/bin/bash\n' "$uid" "$gid" "$home_dir" >> "$passwd_file"

  grep -v -E "^(workspace:|[^:]*:[^:]*:${gid}:)" /etc/group > "$group_file" || true
  printf 'workspace:x:%s:\n' "$gid" >> "$group_file"

  nss_lib=""
  for candidate in \
    /usr/lib/libnss_wrapper.so \
    /usr/lib/*/libnss_wrapper.so \
    /usr/lib64/libnss_wrapper.so; do
    if [ -f "$candidate" ]; then
      nss_lib="$candidate"
      break
    fi
  done

  if [ -n "$nss_lib" ]; then
    export NSS_WRAPPER_PASSWD="$passwd_file"
    export NSS_WRAPPER_GROUP="$group_file"
    if [ -n "${LD_PRELOAD:-}" ]; then
      export LD_PRELOAD="${nss_lib}:${LD_PRELOAD}"
    else
      export LD_PRELOAD="$nss_lib"
    fi
  fi
fi

# Default to workspace-mcp when invoked with no arguments or with flag arguments
# (e.g. `-config /etc/workspace-mcp/config.yaml`, `--version`).
if [ "$#" -eq 0 ] || [ "${1#-}" != "$1" ]; then
  exec /usr/local/bin/workspace-mcp "$@"
fi

exec "$@"
