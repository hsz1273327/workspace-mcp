#!/bin/sh
set -eu

# When the container is launched with an arbitrary non-root UID:GID (e.g. via
# `user: "1001:1001"` in Docker Compose under `no-new-privileges:true`), the UID
# may not exist in /etc/passwd, causing `@devcontainers/cli` (`id -u -n`), ssh,
# and git to fail. Use libnss_wrapper with a temporary passwd/group pair in /tmp
# so UID resolution always succeeds without requiring root privileges.
# Why: Check both UID and GID name resolution so mixed overrides such as
# `user: "1000:12345"` (known UID, unknown GID) still initialize libnss_wrapper.
uid_resolved=1
gid_resolved=1
id -u -n >/dev/null 2>&1 || uid_resolved=0
id -g -n >/dev/null 2>&1 || gid_resolved=0
if [ "$uid_resolved" -eq 0 ] || [ "$gid_resolved" -eq 0 ]; then
  uid="$(id -u)"
  gid="$(id -g)"
  home_dir="${HOME:-}"
  if [ "$home_dir" = "/" ] || [ -z "$home_dir" ]; then
    home_dir="/home/workspace"
    export HOME="$home_dir"
  fi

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
    nss_dir="$(mktemp -d "/tmp/workspace-mcp-nss-${uid}.XXXXXX")"
    passwd_file="${nss_dir}/passwd"
    group_file="${nss_dir}/group"

    # Why: Enforce 0700/0600 permissions explicitly so non-default container umasks
    # (e.g. 002 or 000) never create group/world-writable NSS files that safefs
    # OpenRegularNoFollowOwnedByCurrentUID rejects.
    (
      umask 077
      if [ "$uid_resolved" -eq 0 ]; then
        grep -v -E "^(workspace:|[^:]*:[^:]*:${uid}:)" /etc/passwd > "$passwd_file" || true
        printf 'workspace:x:%s:%s:Workspace User:%s:/bin/bash\n' "$uid" "$gid" "$home_dir" >> "$passwd_file"
      else
        awk -F: -v OFS=: -v u="$uid" -v g="$gid" '$3 == u { $4 = g } { print }' /etc/passwd > "$passwd_file"
      fi

      if [ "$gid_resolved" -eq 0 ]; then
        grep -v -E "^(workspace:|[^:]*:[^:]*:${gid}:)" /etc/group > "$group_file" || true
        printf 'workspace:x:%s:\n' "$gid" >> "$group_file"
      else
        cat /etc/group > "$group_file"
      fi
    )
    chmod 700 "$nss_dir"
    chmod 600 "$passwd_file" "$group_file"

    export NSS_WRAPPER_PASSWD="$passwd_file"
    export NSS_WRAPPER_GROUP="$group_file"
    # Why: Restrict LD_PRELOAD to the single trusted libnss_wrapper.so path so
    # direct subagents (sanitizeDirectEntrypointEnv) accept it without rejecting
    # inherited multi-token LD_PRELOAD values wholesale.
    export LD_PRELOAD="$nss_lib"
  else
    echo "warning: UID/GID resolution failed (uid=${uid}, gid=${gid}) and libnss_wrapper.so was not found" >&2
  fi
fi

# Respect container cgroup CPU limits (e.g. Docker `cpus: 2.0`) for Go and Node.js
# runtimes (workspace-mcp, docker CLI, @devcontainers/cli, pi) instead of sizing
# thread pools against the host CPU count.
detect_cgroup_cpus() {
  quota=""
  period=""
  if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r quota period < /sys/fs/cgroup/cpu.max || true
  elif [ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ] && [ -r /sys/fs/cgroup/cpu/cpu.cfs_period_us ]; then
    read -r quota < /sys/fs/cgroup/cpu/cpu.cfs_quota_us || true
    read -r period < /sys/fs/cgroup/cpu/cpu.cfs_period_us || true
  fi
  case "$quota" in
    ""|max|-*) return 1 ;;
    *[!0-9]*)  return 1 ;;
  esac
  case "$period" in
    ""|0|*[!0-9]*) return 1 ;;
  esac
  if [ "$quota" -le 0 ] || [ "$period" -le 0 ]; then
    return 1
  fi
  # Ceiling division: (quota + period - 1) / period, minimum 1.
  cpus=$(( (quota + period - 1) / period ))
  if [ "$cpus" -lt 1 ]; then
    cpus=1
  fi
  printf '%s\n' "$cpus"
}

if cgroup_cpus="$(detect_cgroup_cpus 2>/dev/null)" && [ -n "$cgroup_cpus" ]; then
  node_cpus="$cgroup_cpus"
  if [ "$node_cpus" -gt 128 ]; then
    node_cpus=128
  fi
  if [ -z "${GOMAXPROCS:-}" ]; then
    export GOMAXPROCS="$cgroup_cpus"
  fi
  if [ -z "${UV_THREADPOOL_SIZE:-}" ]; then
    export UV_THREADPOOL_SIZE="$node_cpus"
  fi
  case " ${NODE_OPTIONS:-} " in
    *" --v8-pool-size="*) ;;
    *)
      if [ -n "${NODE_OPTIONS:-}" ]; then
        export NODE_OPTIONS="${NODE_OPTIONS} --v8-pool-size=${node_cpus}"
      else
        export NODE_OPTIONS="--v8-pool-size=${node_cpus}"
      fi
      ;;
  esac
fi

# Default to workspace-mcp when invoked with no arguments or with flag arguments
# (e.g. `-config /etc/workspace-mcp/config.yaml`, `--version`).
if [ "$#" -eq 0 ] || [ "${1#-}" != "$1" ]; then
  exec /usr/local/bin/workspace-mcp "$@"
fi

exec "$@"
