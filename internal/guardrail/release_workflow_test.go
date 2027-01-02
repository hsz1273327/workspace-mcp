package guardrail

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	Jobs map[string]struct {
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
  while [ $# -gt 0 ]; do
    case "$1" in
      -t) target="$2"; shift 2 ;;
      --annotation) shift 2 ;;
      *) shift ;;
    esac
  done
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
  if [[ "$*" != *"--source-digest ${EXPECTED_COMMIT_OID}"* ]]; then
    echo "missing --source-digest flag" >&2
    exit 1
  fi
  if [[ "$*" != *"--deny-self-hosted-runners"* ]]; then
    echo "missing --deny-self-hosted-runners flag" >&2
    exit 1
  fi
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
		})
	}
}
