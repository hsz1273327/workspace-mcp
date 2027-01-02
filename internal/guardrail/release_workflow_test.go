package guardrail

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type ghWorkflow struct {
	On struct {
		Release struct {
			Types []string `yaml:"types"`
		} `yaml:"release"`
	} `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]struct {
		If          string            `yaml:"if"`
		Needs       any               `yaml:"needs"`
		Permissions map[string]string `yaml:"permissions"`
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Steps []struct {
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			With map[string]string `yaml:"with"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func loadWorkflow(t *testing.T, relPath string) ghWorkflow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", relPath))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	var wf ghWorkflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("unmarshal %s: %v", relPath, err)
	}
	return wf
}

func findStepRun(t *testing.T, wf ghWorkflow, jobName, stepName string) string {
	t.Helper()
	job, ok := wf.Jobs[jobName]
	if !ok {
		t.Fatalf("job %q not found", jobName)
	}
	for _, step := range job.Steps {
		if step.Name == stepName {
			if strings.TrimSpace(step.Run) == "" {
				t.Fatalf("step %q in job %q has empty run script", stepName, jobName)
			}
			return step.Run
		}
	}
	t.Fatalf("step %q not found in job %q", stepName, jobName)
	return ""
}

func TestReleaseWorkflowsStructureAndBashSyntax(t *testing.T) {
	files := []string{
		".github/workflows/docker-release.yaml",
		".github/workflows/release.yml",
	}
	for _, f := range files {
		wf := loadWorkflow(t, f)
		checkoutCount := 0
		for jobName, job := range wf.Jobs {
			for _, step := range job.Steps {
				if strings.HasPrefix(step.Uses, "actions/checkout@") {
					checkoutCount++
					if got := strings.TrimSpace(step.With["ref"]); got != "${{ github.sha }}" {
						t.Fatalf("%s job %s checkout ref = %q, want %q", f, jobName, got, "${{ github.sha }}")
					}
				}
				if strings.TrimSpace(step.Run) != "" {
					cmd := exec.Command("bash", "-n")
					cmd.Stdin = strings.NewReader(step.Run)
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("%s job %s step %q failed bash -n: %v\n%s", f, jobName, step.Name, err, out)
					}
				}
			}
		}
		if checkoutCount == 0 {
			t.Fatalf("%s expected at least one actions/checkout step", f)
		}
	}

	dockerWF := loadWorkflow(t, ".github/workflows/docker-release.yaml")
	gotTypes := strings.Join(dockerWF.On.Release.Types, ",")
	if gotTypes != "published,released" {
		t.Fatalf("docker-release.yaml on.release.types = %q, want %q", gotTypes, "published,released")
	}
}

type actionsExprEnv struct {
	action       string
	dockerResult string
	prerelease   bool
	cancelled    bool
}

// evalActionsBoolExpr evaluates a GitHub Actions boolean `if:` expression by
// substituting known context references with Go literals and parsing via stdlib go/parser.
func evalActionsBoolExpr(t *testing.T, raw string, env actionsExprEnv) bool {
	t.Helper()
	expr := strings.TrimSpace(raw)
	expr = strings.TrimPrefix(expr, "${{")
	expr = strings.TrimSuffix(expr, "}}")
	expr = strings.Join(strings.Fields(expr), " ")

	repl := strings.NewReplacer(
		"cancelled()", strconv.FormatBool(env.cancelled),
		"github.event.release.prerelease", strconv.FormatBool(env.prerelease),
		"github.event.action", strconv.Quote(env.action),
		"needs.docker.result", strconv.Quote(env.dockerResult),
		"'published'", `"published"`,
		"'released'", `"released"`,
		"'success'", `"success"`,
		"'skipped'", `"skipped"`,
	)
	goExpr := repl.Replace(expr)
	node, err := parser.ParseExpr(goExpr)
	if err != nil {
		t.Fatalf("parse workflow if expression %q (as %q): %v", raw, goExpr, err)
	}

	var eval func(ast.Expr) any
	eval = func(e ast.Expr) any {
		switch v := e.(type) {
		case *ast.ParenExpr:
			return eval(v.X)
		case *ast.Ident:
			if v.Name == "true" {
				return true
			}
			if v.Name == "false" {
				return false
			}
			t.Fatalf("unexpected identifier %q in expression %q", v.Name, goExpr)
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				s, err := strconv.Unquote(v.Value)
				if err != nil {
					t.Fatalf("unquote %q: %v", v.Value, err)
				}
				return s
			}
			t.Fatalf("unexpected literal %q in expression %q", v.Value, goExpr)
		case *ast.UnaryExpr:
			if v.Op == token.NOT {
				return !eval(v.X).(bool)
			}
			t.Fatalf("unexpected unary op %v", v.Op)
		case *ast.BinaryExpr:
			switch v.Op {
			case token.LAND:
				return eval(v.X).(bool) && eval(v.Y).(bool)
			case token.LOR:
				return eval(v.X).(bool) || eval(v.Y).(bool)
			case token.EQL:
				return eval(v.X) == eval(v.Y)
			case token.NEQ:
				return eval(v.X) != eval(v.Y)
			default:
				t.Fatalf("unexpected binary op %v", v.Op)
			}
		default:
			t.Fatalf("unexpected AST node %T in %q", e, goExpr)
		}
		return false
	}
	return eval(node).(bool)
}

func TestDockerReleaseJobGatesAndPermissions(t *testing.T) {
	wf := loadWorkflow(t, ".github/workflows/docker-release.yaml")

	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Fatalf("top-level permissions = %v, want {contents: read}", wf.Permissions)
	}

	dockerJob, ok := wf.Jobs["docker"]
	if !ok {
		t.Fatal("missing docker job")
	}
	wantDockerPerms := map[string]string{
		"contents":     "read",
		"packages":     "write",
		"id-token":     "write",
		"attestations": "write",
	}
	if len(dockerJob.Permissions) != len(wantDockerPerms) {
		t.Fatalf("docker permissions = %v, want %v", dockerJob.Permissions, wantDockerPerms)
	}
	for k, want := range wantDockerPerms {
		if got := dockerJob.Permissions[k]; got != want {
			t.Fatalf("docker permission %q = %q, want %q", k, got, want)
		}
	}
	if dockerJob.Concurrency.Group == "" || dockerJob.Concurrency.CancelInProgress {
		t.Fatalf("docker concurrency = %+v, want non-empty group with cancel-in-progress=false", dockerJob.Concurrency)
	}

	for _, tc := range []struct {
		action    string
		wantAllow bool
	}{
		{action: "published", wantAllow: true},
		{action: "released", wantAllow: false},
		{action: "edited", wantAllow: false},
	} {
		if got := evalActionsBoolExpr(t, dockerJob.If, actionsExprEnv{action: tc.action}); got != tc.wantAllow {
			t.Fatalf("docker.if(action=%s) = %v, want %v", tc.action, got, tc.wantAllow)
		}
	}

	promoteJob, ok := wf.Jobs["promote-latest"]
	if !ok {
		t.Fatal("missing promote-latest job")
	}
	if fmt.Sprint(promoteJob.Needs) != "docker" {
		t.Fatalf("promote-latest needs = %v, want docker", promoteJob.Needs)
	}
	wantPromotePerms := map[string]string{
		"contents":     "read",
		"packages":     "write",
		"attestations": "read",
	}
	if len(promoteJob.Permissions) != len(wantPromotePerms) {
		t.Fatalf("promote-latest permissions = %v, want %v", promoteJob.Permissions, wantPromotePerms)
	}
	for k, want := range wantPromotePerms {
		if got := promoteJob.Permissions[k]; got != want {
			t.Fatalf("promote-latest permission %q = %q, want %q", k, got, want)
		}
	}
	if promoteJob.Concurrency.Group != "docker-release-latest" || promoteJob.Concurrency.CancelInProgress {
		t.Fatalf("promote-latest concurrency = %+v, want group=docker-release-latest cancel-in-progress=false", promoteJob.Concurrency)
	}

	matrix := []struct {
		name      string
		env       actionsExprEnv
		wantAllow bool
	}{
		{name: "allow_published_docker_success", env: actionsExprEnv{action: "published", dockerResult: "success"}, wantAllow: true},
		{name: "allow_released_docker_skipped", env: actionsExprEnv{action: "released", dockerResult: "skipped"}, wantAllow: true},
		{name: "deny_published_docker_failure", env: actionsExprEnv{action: "published", dockerResult: "failure"}, wantAllow: false},
		{name: "deny_published_docker_skipped", env: actionsExprEnv{action: "published", dockerResult: "skipped"}, wantAllow: false},
		{name: "deny_released_docker_failure", env: actionsExprEnv{action: "released", dockerResult: "failure"}, wantAllow: false},
		{name: "deny_released_docker_success", env: actionsExprEnv{action: "released", dockerResult: "success"}, wantAllow: false},
		{name: "deny_published_prerelease", env: actionsExprEnv{action: "published", dockerResult: "success", prerelease: true}, wantAllow: false},
		{name: "deny_released_prerelease", env: actionsExprEnv{action: "released", dockerResult: "skipped", prerelease: true}, wantAllow: false},
		{name: "deny_cancelled", env: actionsExprEnv{action: "published", dockerResult: "success", cancelled: true}, wantAllow: false},
		{name: "deny_unrelated_action", env: actionsExprEnv{action: "edited", dockerResult: "skipped"}, wantAllow: false},
	}
	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			if got := evalActionsBoolExpr(t, promoteJob.If, tc.env); got != tc.wantAllow {
				t.Fatalf("promote-latest.if(%+v) = %v, want %v", tc.env, got, tc.wantAllow)
			}
		})
	}
}

func initTagVerifyRepo(t *testing.T) (repoDir, headOID, otherOID string) {
	t.Helper()
	base := t.TempDir()
	originDir := filepath.Join(base, "origin.git")
	repoDir = filepath.Join(base, "work")

	runGit := func(dir string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit(base, "init", "--bare", originDir)
	runGit(base, "init", repoDir)
	runGit(repoDir, "remote", "add", "origin", originDir)

	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "a.txt")
	runGit(repoDir, "commit", "-m", "first")
	otherOID = runGit(repoDir, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "a.txt")
	runGit(repoDir, "commit", "-m", "second")
	headOID = runGit(repoDir, "rev-parse", "HEAD")

	runGit(repoDir, "tag", "v0.6.2", headOID)
	runGit(repoDir, "tag", "release/v0.6.2", headOID)
	runGit(repoDir, "tag", "v0.6.2-mismatch", otherOID)
	runGit(repoDir, "push", "origin", "HEAD", "--tags")
	return repoDir, headOID, otherOID
}

func TestReleaseTagVerificationGateAllowAndDeny(t *testing.T) {
	dockerWF := loadWorkflow(t, ".github/workflows/docker-release.yaml")
	releaseWF := loadWorkflow(t, ".github/workflows/release.yml")

	dockerVerify := findStepRun(t, dockerWF, "docker", "Verify Checkout Matches Release Tag")
	promoteVerify := findStepRun(t, dockerWF, "promote-latest", "Verify Release Tag Commit")
	releaseVerify := findStepRun(t, releaseWF, "release", "Verify Checkout Matches Release Tag")

	repoDir, headOID, _ := initTagVerifyRepo(t)

	cases := []struct {
		name      string
		script    string
		tag       string
		wantAllow bool
		wantOID   bool
	}{
		{name: "docker_allow_valid_tag", script: dockerVerify, tag: "v0.6.2", wantAllow: true, wantOID: true},
		{name: "promote_allow_valid_tag", script: promoteVerify, tag: "v0.6.2", wantAllow: true, wantOID: true},
		{name: "release_allow_valid_tag", script: releaseVerify, tag: "v0.6.2", wantAllow: true},
		{name: "docker_deny_leading_dash", script: dockerVerify, tag: "-v0.6.2", wantAllow: false},
		{name: "docker_deny_invalid_git_ref", script: dockerVerify, tag: "v0.6.2..bad", wantAllow: false},
		{name: "docker_deny_slash_in_oci_tag", script: dockerVerify, tag: "release/v0.6.2", wantAllow: false},
		{name: "docker_deny_commit_mismatch", script: dockerVerify, tag: "v0.6.2-mismatch", wantAllow: false},
		{name: "promote_deny_commit_mismatch", script: promoteVerify, tag: "v0.6.2-mismatch", wantAllow: false},
		{name: "release_deny_leading_dash", script: releaseVerify, tag: "-v0.6.2", wantAllow: false},
		{name: "release_deny_commit_mismatch", script: releaseVerify, tag: "v0.6.2-mismatch", wantAllow: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ghOut := filepath.Join(t.TempDir(), "github_output")
			cmd := exec.Command("bash", "-c", tc.script)
			cmd.Dir = repoDir
			cmd.Env = append(os.Environ(),
				"TAG="+tc.tag,
				"GITHUB_OUTPUT="+ghOut,
			)
			out, err := cmd.CombinedOutput()
			if tc.wantAllow && err != nil {
				t.Fatalf("expected allow, got err=%v\n%s", err, out)
			}
			if !tc.wantAllow && err == nil {
				t.Fatalf("expected deny, got success\n%s", out)
			}
			if tc.wantOID {
				raw, readErr := os.ReadFile(ghOut)
				if readErr != nil {
					t.Fatalf("read GITHUB_OUTPUT: %v", readErr)
				}
				wantLine := "commit_oid=" + headOID
				if !strings.Contains(string(raw), wantLine) {
					t.Fatalf("GITHUB_OUTPUT = %q, want substring %q", string(raw), wantLine)
				}
			}
		})
	}
}

func writePromoteStubs(t *testing.T) (binDir, stateDir string) {
	t.Helper()
	binDir = t.TempDir()
	stateDir = t.TempDir()

	dockerStub := `#!/usr/bin/env bash
set -euo pipefail
printf 'docker %s\n' "$*" >> "${STUB_STATE}/calls.log"
if [ "$1" = "buildx" ] && [ "$2" = "imagetools" ] && [ "$3" = "inspect" ]; then
  shift 3
  raw=0
  fmt=""
  ref=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --raw) raw=1; shift ;;
      --format) fmt="$2"; shift 2 ;;
      *) ref="$1"; shift ;;
    esac
  done
  if [[ "$ref" == *":latest" ]]; then
    key="${ref%:*}"
    key="${key//\//_}"
    if [ -f "${STUB_STATE}/promoted_${key}" ]; then
      fp="${STUB_POST_PROMOTE_CHILDREN:-$STUB_TARGET_CHILDREN}"
      rev="${STUB_POST_PROMOTE_REV:-$EXPECTED_COMMIT_OID}"
    else
      fp="${STUB_LATEST_CHILDREN:-}"
      rev="${STUB_LATEST_REV:-}"
    fi
    if [ -z "$fp" ]; then exit 1; fi
    if [ "$raw" -eq 1 ]; then
      printf '{"manifests":[{"digest":"%s"}],"annotations":{"org.opencontainers.image.revision":"%s"}}\n' "$fp" "$rev"
    else
      printf '%s\n' "$fp"
    fi
    exit 0
  fi
  if [[ "$ref" == *"@sha256:"* ]]; then
    if [ "$raw" -eq 1 ]; then
      printf '{"manifests":[{"digest":"%s"}]}\n' "${STUB_TARGET_CHILDREN}"
    else
      printf '%s\n' "${ref#*@}"
    fi
    exit 0
  fi
  count_file="${STUB_STATE}/inspect_count"
  cnt=0
  if [ -f "$count_file" ]; then cnt="$(cat "$count_file")"; fi
  cnt=$((cnt + 1))
  printf '%s' "$cnt" > "$count_file"
  if [ "$cnt" -lt "${STUB_APPEAR_ON_ATTEMPT:-1}" ]; then
    exit 1
  fi
  if [[ "$ref" == docker.io/* ]]; then
    if [ -z "${STUB_DH_DIGEST:-}" ]; then exit 1; fi
    printf '%s\n' "${STUB_DH_DIGEST}"
  else
    if [ -z "${STUB_GHCR_DIGEST:-}" ]; then exit 1; fi
    printf '%s\n' "${STUB_GHCR_DIGEST}"
  fi
  exit 0
fi
if [ "$1" = "buildx" ] && [ "$2" = "imagetools" ] && [ "$3" = "create" ]; then
  shift 3
  target=""
  annotation=""
  src=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -t) target="$2"; shift 2 ;;
      --annotation) annotation="$2"; shift 2 ;;
      *)
        if [ -n "$src" ]; then
          echo "unexpected extra source argument: $1" >&2
          exit 1
        fi
        src="$1"
        shift
        ;;
    esac
  done
  if [[ ! "$target" =~ ^.+:latest$ ]]; then
    echo "invalid imagetools create target: ${target}" >&2
    exit 1
  fi
  if [[ ! "$src" =~ ^.+@sha256:[0-9a-f]{64}$ ]]; then
    echo "mutable or non-digest source rejected: ${src}" >&2
    exit 1
  fi
  if [ "$annotation" != "index:org.opencontainers.image.revision=${EXPECTED_COMMIT_OID}" ]; then
    echo "missing or mismatched revision annotation: ${annotation}" >&2
    exit 1
  fi
  want_repo="${target%:latest}"
  if [[ "$src" != "${want_repo}@sha256:"* ]]; then
    echo "source repo does not match target repo: src=${src} target=${target}" >&2
    exit 1
  fi
  key="${target%:*}"
  key="${key//\//_}"
  touch "${STUB_STATE}/promoted_${key}"
  exit 0
fi
exit 1
`
	ghStub := `#!/usr/bin/env bash
set -euo pipefail
printf 'gh %s\n' "$*" >> "${STUB_STATE}/calls.log"
if [ "$1" = "attestation" ] && [ "$2" = "verify" ]; then
  attest_count_file="${STUB_STATE}/attest_count"
  acnt=0
  if [ -f "$attest_count_file" ]; then acnt="$(cat "$attest_count_file")"; fi
  acnt=$((acnt + 1))
  printf '%s' "$acnt" > "$attest_count_file"
  if [ "$acnt" -le "${STUB_ATTEST_FAIL_ATTEMPTS:-0}" ]; then
    echo "attestation not yet published (attempt ${acnt})" >&2
    exit 1
  fi
  if [ "${STUB_ATTEST_OK:-true}" != "true" ]; then
    echo "attestation verification failed" >&2
    exit 1
  fi
  subject="${3:-}"
  want_subject="oci://${GHCR_REPO}@${STUB_GHCR_DIGEST}"
  if [ "$subject" != "$want_subject" ]; then
    echo "unexpected attestation subject: got=${subject} want=${want_subject}" >&2
    exit 1
  fi
  for required in \
    "--repo ${REPO}" \
    "--signer-workflow ${REPO}/.github/workflows/docker-release.yaml" \
    "--source-ref refs/tags/${TAG}" \
    "--source-digest ${EXPECTED_COMMIT_OID}" \
    "--deny-self-hosted-runners"; do
    if [[ "$*" != *"${required}"* ]]; then
      echo "missing required attestation flag: ${required}" >&2
      exit 1
    fi
  done
  exit 0
fi
exit 1
`
	for name, body := range map[string]string{"docker": dockerStub, "gh": ghStub} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return binDir, stateDir
}

func TestPromoteLatestGateAllowAndDeny(t *testing.T) {
	dockerWF := loadWorkflow(t, ".github/workflows/docker-release.yaml")
	promoteScript := findStepRun(t, dockerWF, "promote-latest", "Resolve & Promote Immutable Digest as :latest")

	const (
		validDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		otherDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		childDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		commitOID   = "1111111111111111111111111111111111111111"
	)

	cases := []struct {
		name           string
		extraEnv       []string
		wantAllow      bool
		wantCreateCall bool
	}{
		{
			name:           "allow_published_promotes_with_attestation",
			extraEnv:       []string{"ACTION=published", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + validDigest},
			wantAllow:      true,
			wantCreateCall: true,
		},
		{
			name: "allow_published_idempotent_skip_when_latest_matches",
			extraEnv: []string{
				"ACTION=published", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + validDigest,
				"STUB_LATEST_CHILDREN=" + childDigest, "STUB_LATEST_REV=" + commitOID,
			},
			wantAllow:      true,
			wantCreateCall: false,
		},
		{
			name: "allow_released_waits_then_promotes",
			extraEnv: []string{
				"ACTION=released", "EXPECTED_DIGEST=", "STUB_GHCR_DIGEST=" + validDigest,
				"STUB_APPEAR_ON_ATTEMPT=2", "WAIT_TIMEOUT_SEC=2", "WAIT_INTERVAL_SEC=0",
			},
			wantAllow:      true,
			wantCreateCall: true,
		},
		{
			name: "allow_released_waits_for_attestation_then_promotes",
			extraEnv: []string{
				"ACTION=released", "EXPECTED_DIGEST=", "STUB_GHCR_DIGEST=" + validDigest,
				"STUB_ATTEST_FAIL_ATTEMPTS=2", "WAIT_TIMEOUT_SEC=2", "WAIT_INTERVAL_SEC=0",
			},
			wantAllow:      true,
			wantCreateCall: true,
		},
		{
			name: "allow_dual_registry_matching_digests",
			extraEnv: []string{
				"ACTION=published", "EXPECTED_DIGEST=" + validDigest,
				"STUB_GHCR_DIGEST=" + validDigest, "HAS_DOCKERHUB=true", "STUB_DH_DIGEST=" + validDigest,
			},
			wantAllow:      true,
			wantCreateCall: true,
		},
		{
			name:           "deny_published_missing_expected_digest",
			extraEnv:       []string{"ACTION=published", "EXPECTED_DIGEST=", "STUB_GHCR_DIGEST=" + validDigest},
			wantAllow:      false,
			wantCreateCall: false,
		},
		{
			name:           "deny_published_digest_mismatch",
			extraEnv:       []string{"ACTION=published", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + otherDigest},
			wantAllow:      false,
			wantCreateCall: false,
		},
		{
			name:           "deny_attestation_failure",
			extraEnv:       []string{"ACTION=published", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + validDigest, "STUB_ATTEST_OK=false"},
			wantAllow:      false,
			wantCreateCall: false,
		},
		{
			name: "deny_released_timeout_when_tag_missing",
			extraEnv: []string{
				"ACTION=released", "EXPECTED_DIGEST=", "STUB_GHCR_DIGEST=",
				"WAIT_TIMEOUT_SEC=0", "WAIT_INTERVAL_SEC=0",
			},
			wantAllow:      false,
			wantCreateCall: false,
		},
		{
			name: "deny_released_timeout_when_attestation_never_succeeds",
			extraEnv: []string{
				"ACTION=released", "EXPECTED_DIGEST=", "STUB_GHCR_DIGEST=" + validDigest,
				"STUB_ATTEST_OK=false", "WAIT_TIMEOUT_SEC=0", "WAIT_INTERVAL_SEC=0",
			},
			wantAllow:      false,
			wantCreateCall: false,
		},
		{
			name: "deny_dual_registry_digest_mismatch",
			extraEnv: []string{
				"ACTION=published", "EXPECTED_DIGEST=" + validDigest,
				"STUB_GHCR_DIGEST=" + validDigest, "HAS_DOCKERHUB=true", "STUB_DH_DIGEST=" + otherDigest,
			},
			wantAllow:      false,
			wantCreateCall: false,
		},
		{
			name: "deny_post_promotion_revision_mismatch",
			extraEnv: []string{
				"ACTION=published", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + validDigest,
				"STUB_POST_PROMOTE_REV=deadbeef",
			},
			wantAllow:      false,
			wantCreateCall: true,
		},
		{
			name: "deny_post_promotion_manifest_fingerprint_mismatch",
			extraEnv: []string{
				"ACTION=published", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + validDigest,
				"STUB_POST_PROMOTE_CHILDREN=" + otherDigest,
			},
			wantAllow:      false,
			wantCreateCall: true,
		},
		{
			name: "allow_published_promotes_when_fingerprint_matches_but_rev_differs",
			extraEnv: []string{
				"ACTION=published", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + validDigest,
				"STUB_LATEST_CHILDREN=" + childDigest, "STUB_LATEST_REV=0000000000000000000000000000000000000000",
			},
			wantAllow:      true,
			wantCreateCall: true,
		},
		{
			name:           "deny_unknown_action_fail_closed",
			extraEnv:       []string{"ACTION=edited", "EXPECTED_DIGEST=" + validDigest, "STUB_GHCR_DIGEST=" + validDigest},
			wantAllow:      false,
			wantCreateCall: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir, stateDir := writePromoteStubs(t)
			cmd := exec.Command("bash", "-c", promoteScript)
			env := []string{
				fmt.Sprintf("PATH=%s:%s", binDir, os.Getenv("PATH")),
				"STUB_STATE=" + stateDir,
				"STUB_TARGET_CHILDREN=" + childDigest,
				"REPO=hsz1273327/workspace-mcp",
				"TAG=v0.6.2",
				"EXPECTED_COMMIT_OID=" + commitOID,
				"GHCR_REPO=ghcr.io/hsz1273327/workspace-mcp",
				"HAS_DOCKERHUB=false",
				"DOCKERHUB_REPO=docker.io/hsz1273327/workspace-mcp",
			}
			cmd.Env = append(env, tc.extraEnv...)
			out, err := cmd.CombinedOutput()
			if tc.wantAllow && err != nil {
				t.Fatalf("expected allow, got err=%v\n%s", err, out)
			}
			if !tc.wantAllow && err == nil {
				t.Fatalf("expected deny, got success\n%s", out)
			}
			calls, _ := os.ReadFile(filepath.Join(stateDir, "calls.log"))
			gotCreate := strings.Contains(string(calls), "docker buildx imagetools create")
			if gotCreate != tc.wantCreateCall {
				t.Fatalf("imagetools create called=%v, want %v\ncalls:\n%s\nout:\n%s", gotCreate, tc.wantCreateCall, calls, out)
			}
			if tc.wantCreateCall {
				wantDigestArg := "ghcr.io/hsz1273327/workspace-mcp@" + validDigest
				wantAnnotArg := "--annotation index:org.opencontainers.image.revision=" + commitOID
				if !strings.Contains(string(calls), wantDigestArg) || !strings.Contains(string(calls), wantAnnotArg) {
					t.Fatalf("imagetools create missing immutable digest or revision annotation\ncalls:\n%s", calls)
				}
			}
		})
	}
}

func TestPromoteStubsRejectMutableTagAndMissingAttestationFlags(t *testing.T) {
	const (
		validDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		commitOID   = "1111111111111111111111111111111111111111"
	)
	binDir, stateDir := writePromoteStubs(t)
	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"STUB_STATE=" + stateDir,
		"REPO=hsz1273327/workspace-mcp",
		"TAG=v0.6.2",
		"EXPECTED_COMMIT_OID=" + commitOID,
		"GHCR_REPO=ghcr.io/hsz1273327/workspace-mcp",
		"STUB_GHCR_DIGEST=" + validDigest,
	}

	cases := []struct {
		name string
		bin  string
		args []string
	}{
		{
			name: "deny_mutable_tag_source",
			bin:  "docker",
			args: []string{"buildx", "imagetools", "create", "--annotation", "index:org.opencontainers.image.revision=" + commitOID, "-t", "ghcr.io/hsz1273327/workspace-mcp:latest", "ghcr.io/hsz1273327/workspace-mcp:v0.6.2"},
		},
		{
			name: "deny_missing_revision_annotation",
			bin:  "docker",
			args: []string{"buildx", "imagetools", "create", "-t", "ghcr.io/hsz1273327/workspace-mcp:latest", "ghcr.io/hsz1273327/workspace-mcp@" + validDigest},
		},
		{
			name: "deny_wrong_attestation_subject",
			bin:  "gh",
			args: []string{"attestation", "verify", "oci://ghcr.io/hsz1273327/workspace-mcp:v0.6.2", "--repo", "hsz1273327/workspace-mcp", "--signer-workflow", "hsz1273327/workspace-mcp/.github/workflows/docker-release.yaml", "--source-ref", "refs/tags/v0.6.2", "--source-digest", commitOID, "--deny-self-hosted-runners"},
		},
		{
			name: "deny_missing_source_ref_flag",
			bin:  "gh",
			args: []string{"attestation", "verify", "oci://ghcr.io/hsz1273327/workspace-mcp@" + validDigest, "--repo", "hsz1273327/workspace-mcp", "--signer-workflow", "hsz1273327/workspace-mcp/.github/workflows/docker-release.yaml", "--source-digest", commitOID, "--deny-self-hosted-runners"},
		},
		{
			name: "deny_missing_signer_workflow_flag",
			bin:  "gh",
			args: []string{"attestation", "verify", "oci://ghcr.io/hsz1273327/workspace-mcp@" + validDigest, "--repo", "hsz1273327/workspace-mcp", "--source-ref", "refs/tags/v0.6.2", "--source-digest", commitOID, "--deny-self-hosted-runners"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(filepath.Join(binDir, tc.bin), tc.args...)
			cmd.Env = baseEnv
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("expected stub to reject %v, got success:\n%s", tc.args, out)
			}
		})
	}
}
