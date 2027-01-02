#!/bin/sh
# Fail-closed check that the installed GitHub CLI (gh) reports a release semver >= MIN_VER.
set -eu

GH_BIN="${1:-gh}"
MIN_VER="${2:-2.73.0}"

GH_OUT="$("${GH_BIN}" --version)"
GH_VER="$(printf '%s\n' "${GH_OUT}" | awk 'NR==1 {print $3}')"
printf '%s\n' "${GH_VER}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
dpkg --compare-versions "${GH_VER}" ge "${MIN_VER}"
