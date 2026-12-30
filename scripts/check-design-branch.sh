#!/usr/bin/env bash
set -euo pipefail

# Guardrail for design/** branches:
# 1. Fail-closed if any modified file falls outside the docs-only allowlist.
# 2. Emit a non-blocking GitHub Actions warning when any docs/design/*.md exceeds 25 KiB.

BASE_REF="${1:-origin/master}"
MAX_DESIGN_DOC_BYTES="${MAX_DESIGN_DOC_BYTES:-25600}"

# Why: Validate MAX_DESIGN_DOC_BYTES as a positive integer so malformed overrides
# fail closed instead of silently skipping size checks.
if ! [[ "${MAX_DESIGN_DOC_BYTES}" =~ ^[1-9][0-9]*$ ]]; then
  echo "::error::Invalid MAX_DESIGN_DOC_BYTES='${MAX_DESIGN_DOC_BYTES}' (must be a positive integer)"
  exit 1
fi

# Why: Fail closed if the base commit cannot be resolved rather than comparing
# against an empty diff and silently passing production source edits.
if ! git rev-parse --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then
  echo "::error::Unable to resolve base commit '${BASE_REF}' for design branch guardrail"
  exit 1
fi

# Why: Use a strict structural allowlist rather than a source-extension blocklist.
# Only docs/** and root README*.md are permitted on design/** branches; workflows,
# scripts, configs, and source files are excluded so a design branch cannot touch
# production code or weaken its own CI guardrail.
is_allowed_design_path() {
  local p="$1"
  if [[ -z "${p}" || "${p}" == /* ]]; then
    return 1
  fi
  case "/${p}/" in
    *"/../"*|*"/./"*)
      return 1
      ;;
  esac
  if [[ "${p}" == docs/* ]]; then
    return 0
  fi
  if [[ "${p}" != */* && ( "${p}" == "README.md" || "${p}" == README.*.md ) ]]; then
    return 0
  fi
  return 1
}

violations=0
warnings=0
checked=0

# Why: Use --no-renames + -z so renames from disallowed paths (e.g. internal/a.go -> docs/a.md)
# surface both the deleted source path and added destination path, and spaces in filenames
# are never split by shell word splitting.
while IFS= read -r -d '' path; do
  checked=$((checked + 1))
  if ! is_allowed_design_path "${path}"; then
    echo "::error file=${path}::design/** branch may only modify docs/** or root README*.md (blocked: ${path})"
    violations=$((violations + 1))
    continue
  fi

  # Why: Check -f so deleted design docs do not cause wc/stat failures while
  # oversized active docs/design/*.md files still emit a non-blocking warning.
  if [[ "${path}" == docs/design/*.md && "${path}" != docs/design/*/* && -f "${path}" ]]; then
    size_bytes="$(wc -c < "${path}" | tr -d '[:space:]')"
    if (( size_bytes > MAX_DESIGN_DOC_BYTES )); then
      echo "::warning file=${path}::Design doc '${path}' is ${size_bytes} bytes (> 25 KiB / ${MAX_DESIGN_DOC_BYTES} bytes); keep milestone design contracts concise."
      warnings=$((warnings + 1))
    fi
  fi
done < <(git diff --no-renames -z --name-only "${BASE_REF}...HEAD")

if (( violations > 0 )); then
  echo "Design branch guardrail failed: ${violations} disallowed path(s) across ${checked} changed file(s)."
  exit 1
fi

echo "Design branch guardrail passed: ${checked} changed file(s) checked, ${warnings} size warning(s)."
