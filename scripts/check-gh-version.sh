#!/usr/bin/env bash
set -euo pipefail

# Fail-closed version floor gate for GitHub CLI (gh).
# Usage: check-gh-version.sh [gh_binary] [min_version]
# Default minimum 2.73.0 avoids GitHub Projects (classic) GraphQL deprecation errors on gh pr edit.
GH_BIN="${1:-gh}"
MIN_VER="${2:-2.73.0}"

if ! [[ "${MIN_VER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "invalid minimum version format: ${MIN_VER}" >&2
  exit 1
fi

RAW_OUTPUT="$("${GH_BIN}" --version)"
FIRST_LINE="$(printf '%s\n' "${RAW_OUTPUT}" | head -n 1)"

# Match "gh version X.Y.Z" and capture optional prerelease suffix (-rc1 etc.) to reject prereleases
# at the exact floor, while tolerating Debian build metadata (+dfsg1-1) only for major.minor.patch parsing.
if ! [[ "${FIRST_LINE}" =~ ^gh[[:space:]]+version[[:space:]]+([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.~+-]+)?([[:space:]]|$) ]]; then
  echo "unable to parse gh version from: ${FIRST_LINE}" >&2
  exit 1
fi

CUR_MAJOR="${BASH_REMATCH[1]}"
CUR_MINOR="${BASH_REMATCH[2]}"
CUR_PATCH="${BASH_REMATCH[3]}"
CUR_PRERELEASE="${BASH_REMATCH[4]}"

IFS='.' read -r MIN_MAJOR MIN_MINOR MIN_PATCH <<< "${MIN_VER}"

if (( 10#${CUR_MAJOR} > 10#${MIN_MAJOR} )); then
  exit 0
fi
if (( 10#${CUR_MAJOR} < 10#${MIN_MAJOR} )); then
  echo "gh version ${CUR_MAJOR}.${CUR_MINOR}.${CUR_PATCH}${CUR_PRERELEASE} is below required minimum ${MIN_VER}" >&2
  exit 1
fi
if (( 10#${CUR_MINOR} > 10#${MIN_MINOR} )); then
  exit 0
fi
if (( 10#${CUR_MINOR} < 10#${MIN_MINOR} )); then
  echo "gh version ${CUR_MAJOR}.${CUR_MINOR}.${CUR_PATCH}${CUR_PRERELEASE} is below required minimum ${MIN_VER}" >&2
  exit 1
fi
if (( 10#${CUR_PATCH} > 10#${MIN_PATCH} )); then
  exit 0
fi
if (( 10#${CUR_PATCH} < 10#${MIN_PATCH} )) || [[ -n "${CUR_PRERELEASE}" ]]; then
  echo "gh version ${CUR_MAJOR}.${CUR_MINOR}.${CUR_PATCH}${CUR_PRERELEASE} is below required minimum ${MIN_VER}" >&2
  exit 1
fi
exit 0
