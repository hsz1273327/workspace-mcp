package publish

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

var allBatchStates = []BatchState{
	StateStaging,
	StateStaged,
	StatePublishing,
	StateRollingBack,
	StateCommitted,
	StateCleaningUp,
	StateClosed,
}

func TestBatchStateTransitionsTable(t *testing.T) {
	// Independent expected matrix (not derived from validTransitions).
	expected := map[BatchState][]BatchState{
		StateStaging:     {StateStaged, StateCleaningUp},
		StateStaged:      {StatePublishing, StateCleaningUp},
		StatePublishing:  {StateCommitted, StateRollingBack},
		StateRollingBack: {StateCleaningUp},
		StateCleaningUp:  {StateCleaningUp, StateClosed},
		StateCommitted:   {},
		StateClosed:      {},
	}
	isAllowed := func(from, to BatchState) bool {
		for _, cand := range expected[from] {
			if cand == to {
				return true
			}
		}
		return false
	}

	for _, from := range allBatchStates {
		for _, to := range allBatchStates {
			b := &StagedBatch{state: from}
			want := isAllowed(from, to)
			err := b.transitionTo(to)
			if want {
				if err != nil {
					t.Fatalf("expected valid transition %s -> %s, got err=%v", from, to, err)
				}
				if b.State() != to {
					t.Fatalf("after %s -> %s, got state %s", from, to, b.State())
				}
			} else {
				if err == nil {
					t.Fatalf("expected illegal transition %s -> %s to fail", from, to)
				}
				if b.State() != from {
					t.Fatalf("failed transition %s -> %s mutated state to %s", from, to, b.State())
				}
			}
			if from.isTerminal() && err == nil {
				t.Fatalf("terminal state %s must reject outgoing transition to %s", from, to)
			}
		}
	}

	for _, unknown := range []BatchState{0, BatchState(99)} {
		if !strings.HasPrefix(unknown.String(), "unknown(") {
			t.Fatalf("unknown state %d String() = %q, want unknown(...)", unknown, unknown.String())
		}
		b := &StagedBatch{state: unknown}
		if err := b.transitionTo(StateStaged); err == nil {
			t.Fatalf("expected unknown state %d transition to fail", unknown)
		}
	}

	var nilBatch *StagedBatch
	if nilBatch.State() != StateClosed {
		t.Fatalf("nil batch state: got %s, want %s", nilBatch.State(), StateClosed)
	}
	if err := nilBatch.transitionTo(StateStaged); err == nil {
		t.Fatal("expected nil batch transition to fail")
	}
}

func TestPublishCommittedBatchIsImmutable(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f := writeTempFile(t, srcDir, "a.txt", "durable-payload")

	batch, err := Stage(destDir, []ArtifactSpec{{SourcePath: f, RelPath: "shared/a.txt"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if batch.State() != StateStaged {
		t.Fatalf("after Stage: got %s, want %s", batch.State(), StateStaged)
	}

	if _, err := PublishStaged(batch); err != nil {
		t.Fatalf("PublishStaged: %v", err)
	}
	if batch.State() != StateCommitted {
		t.Fatalf("after PublishStaged: got %s, want %s", batch.State(), StateCommitted)
	}

	// Cleanup after commit is a no-op and must not change state or delete artifacts.
	if err := batch.Cleanup(); err != nil {
		t.Fatalf("Cleanup after commit: %v", err)
	}
	if batch.State() != StateCommitted {
		t.Fatalf("after Cleanup on committed batch: got %s, want %s", batch.State(), StateCommitted)
	}

	// Double-commit fails closed with explicit state diagnostic.
	if _, err := PublishStaged(batch); !isCode(err, errcode.InvalidArtifact) || !strings.Contains(err.Error(), "state committed") {
		t.Fatalf("second PublishStaged: got err=%v, want InvalidArtifact mentioning 'state committed'", err)
	}
	if batch.State() != StateCommitted {
		t.Fatalf("after failed second PublishStaged: got %s, want %s", batch.State(), StateCommitted)
	}
	got, err := os.ReadFile(filepath.Join(destDir, "shared/a.txt"))
	if err != nil || string(got) != "durable-payload" {
		t.Fatalf("committed artifact corrupted: %q err=%v", string(got), err)
	}
}

func TestPublishAfterCleanupAndRetryFromCleaningUp(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f := writeTempFile(t, srcDir, "a.txt", "temp-payload")

	batch, err := Stage(destDir, []ArtifactSpec{{SourcePath: f, RelPath: "out/a.txt"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	extra := filepath.Join(destDir, stageDirName, batch.batchID, "blocker.tmp")
	if err := os.WriteFile(extra, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if err := batch.Cleanup(); err == nil {
		t.Fatal("expected Cleanup to fail with residual non-empty staging dir")
	}
	if batch.State() != StateCleaningUp {
		t.Fatalf("after residual Cleanup: got %s, want %s", batch.State(), StateCleaningUp)
	}
	if _, err := PublishStaged(batch); !isCode(err, errcode.InvalidArtifact) || !strings.Contains(err.Error(), "state cleaning_up") {
		t.Fatalf("PublishStaged in StateCleaningUp: got err=%v, want InvalidArtifact mentioning 'state cleaning_up'", err)
	}

	if err := os.Remove(extra); err != nil {
		t.Fatalf("remove blocker: %v", err)
	}
	if err := batch.Cleanup(); err != nil {
		t.Fatalf("retry Cleanup: %v", err)
	}
	if batch.State() != StateClosed {
		t.Fatalf("after retry Cleanup: got %s, want %s", batch.State(), StateClosed)
	}
	if _, err := PublishStaged(batch); !isCode(err, errcode.InvalidArtifact) || !strings.Contains(err.Error(), "state closed") {
		t.Fatalf("PublishStaged in StateClosed: got err=%v, want InvalidArtifact mentioning 'state closed'", err)
	}
	entries, err := os.ReadDir(filepath.Join(destDir, stageDirName))
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected 0 residual batch dirs, got %d err=%v", len(entries), err)
	}
}

func TestPublishFailureWithResidualCleanupRetriesToClosed(t *testing.T) {
	origVerify := verifyPublishedFileFn
	t.Cleanup(func() { verifyPublishedFileFn = origVerify })
	verifyPublishedFileFn = func(*os.Root, string, os.FileInfo) error {
		return errors.New("injected verify failure")
	}

	srcDir := t.TempDir()
	destDir := t.TempDir()
	f := writeTempFile(t, srcDir, "a.txt", "payload")

	batch, err := Stage(destDir, []ArtifactSpec{{SourcePath: f, RelPath: "rollback/sub/a.txt"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	extra := filepath.Join(destDir, stageDirName, batch.batchID, "blocker.tmp")
	if err := os.WriteFile(extra, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}

	if _, err := PublishStaged(batch); !isCode(err, errcode.ExecFailed) {
		t.Fatalf("expected ExecFailed on verify+residual failure, got %v", err)
	}
	if batch.State() != StateCleaningUp {
		t.Fatalf("after RollingBack with residual cleanup: got %s, want %s", batch.State(), StateCleaningUp)
	}
	// Target file and newly created directory must be absent after rollback.
	for _, rel := range []string{"rollback/sub/a.txt", "rollback"} {
		if _, statErr := os.Stat(filepath.Join(destDir, rel)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected %q rolled back, got %v", rel, statErr)
		}
	}
	if _, err := PublishStaged(batch); !isCode(err, errcode.InvalidArtifact) || !strings.Contains(err.Error(), "state cleaning_up") {
		t.Fatalf("re-publish in StateCleaningUp: got err=%v, want InvalidArtifact mentioning 'state cleaning_up'", err)
	}

	if err := os.Remove(extra); err != nil {
		t.Fatalf("remove blocker: %v", err)
	}
	if err := batch.Cleanup(); err != nil {
		t.Fatalf("retry Cleanup: %v", err)
	}
	if batch.State() != StateClosed {
		t.Fatalf("after retry Cleanup: got %s, want %s", batch.State(), StateClosed)
	}
}

func TestPublishLifecyclePropertyRandomized(t *testing.T) {
	origVerify := verifyPublishedFileFn
	origSync := syncDirFn
	t.Cleanup(func() {
		verifyPublishedFileFn = origVerify
		syncDirFn = origSync
	})

	// Deterministic seeds so CI failures are 100% reproducible.
	for _, seed := range []int64{42, 20261231, 99173} {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			runRandomizedLifecycleTrial(t, seed, origVerify, origSync)
		})
	}
}

func runRandomizedLifecycleTrial(
	t *testing.T,
	seed int64,
	origVerify func(*os.Root, string, os.FileInfo) error,
	origSync func(*os.Root) error,
) {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	srcDir := t.TempDir()
	destDir := t.TempDir()

	preRel := "shared/keep.txt"
	preContent := "pre-existing-keep"
	writeTempFile(t, destDir, preRel, preContent)

	type trackedBatch struct {
		batch    *StagedBatch
		rels     []string
		contents []string
		terminal BatchState
	}

	var batches []*trackedBatch
	committed := make(map[string]string)
	rolledBack := make(map[string]struct{})
	nextID := 0

	assertInvariants := func(step int) {
		t.Helper()
		if got, err := os.ReadFile(filepath.Join(destDir, preRel)); err != nil || string(got) != preContent {
			t.Fatalf("step %d: pre-existing file damaged: %q err=%v", step, string(got), err)
		}
		for rel, want := range committed {
			got, err := os.ReadFile(filepath.Join(destDir, rel))
			if err != nil || string(got) != want {
				t.Fatalf("step %d: committed artifact %q lost/corrupted: %q err=%v", step, rel, string(got), err)
			}
		}
		for rel := range rolledBack {
			if _, isPre := committed[rel]; isPre || rel == preRel {
				continue
			}
			if _, statErr := os.Stat(filepath.Join(destDir, rel)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("step %d: rolled-back path %q leaked on disk: %v", step, rel, statErr)
			}
		}
		for idx, tb := range batches {
			if tb.terminal != 0 && tb.batch.State() != tb.terminal {
				t.Fatalf("step %d: batch %d left terminal state %s -> %s", step, idx, tb.terminal, tb.batch.State())
			}
		}
	}

	sharedDirs := []string{"shared/a", "shared/b", "fresh/x/y"}
	for step := 0; step < 60; step++ {
		verifyPublishedFileFn = origVerify
		syncDirFn = origSync

		op := rng.Intn(100)
		switch {
		case len(batches) == 0 || op < 35:
			count := 1 + rng.Intn(2)
			specs := make([]ArtifactSpec, 0, count)
			rels := make([]string, 0, count)
			contents := make([]string, 0, count)
			for i := 0; i < count; i++ {
				id := nextID
				nextID++
				content := fmt.Sprintf("seed-%d-item-%d", seed, id)
				src := writeTempFile(t, srcDir, fmt.Sprintf("src-%d.txt", id), content)
				rel := filepath.ToSlash(filepath.Join(sharedDirs[rng.Intn(len(sharedDirs))], fmt.Sprintf("f-%d.txt", id)))
				if i == 0 && rng.Intn(8) == 0 {
					rel = preRel
				}
				specs = append(specs, ArtifactSpec{SourcePath: src, RelPath: rel})
				rels = append(rels, rel)
				contents = append(contents, content)
			}
			b, err := Stage(destDir, specs, Limits{})
			if err != nil {
				t.Fatalf("step %d: Stage failed: %v", step, err)
			}
			if b.State() != StateStaged {
				t.Fatalf("step %d: new batch state=%s, want %s", step, b.State(), StateStaged)
			}
			batches = append(batches, &trackedBatch{batch: b, rels: rels, contents: contents})

		case op < 75:
			tb := batches[rng.Intn(len(batches))]
			prevState := tb.batch.State()
			injectVerify := rng.Intn(6) == 0
			injectSync := !injectVerify && rng.Intn(6) == 0
			if injectVerify {
				verifyPublishedFileFn = func(*os.Root, string, os.FileInfo) error {
					return errors.New("property injected verify failure")
				}
			}
			if injectSync {
				syncDirFn = func(*os.Root) error {
					return errors.New("property injected fsync failure")
				}
			}
			_, err := PublishStaged(tb.batch)
			if prevState != StateStaged {
				wantMsg := "state " + prevState.String()
				if !isCode(err, errcode.InvalidArtifact) || !strings.Contains(err.Error(), wantMsg) {
					t.Fatalf("step %d: PublishStaged in state %s: got err=%v, want InvalidArtifact mentioning %q", step, prevState, err, wantMsg)
				}
			} else if err == nil {
				if tb.batch.State() != StateCommitted {
					t.Fatalf("step %d: successful PublishStaged left state %s", step, tb.batch.State())
				}
				tb.terminal = StateCommitted
				for i, rel := range tb.rels {
					committed[rel] = tb.contents[i]
				}
			} else {
				if tb.batch.State() != StateClosed && tb.batch.State() != StateCleaningUp {
					t.Fatalf("step %d: failed PublishStaged left unexpected state %s", step, tb.batch.State())
				}
				if tb.batch.State() == StateClosed {
					tb.terminal = StateClosed
				}
				for _, rel := range tb.rels {
					rolledBack[rel] = struct{}{}
				}
			}

		default:
			tb := batches[rng.Intn(len(batches))]
			if err := tb.batch.Cleanup(); err != nil {
				t.Fatalf("step %d: Cleanup failed: %v", step, err)
			}
			if tb.terminal == 0 {
				tb.terminal = StateClosed
			}
			if tb.batch.State() != tb.terminal {
				t.Fatalf("step %d: after Cleanup, state=%s want %s", step, tb.batch.State(), tb.terminal)
			}
		}
		assertInvariants(step)
	}

	verifyPublishedFileFn = origVerify
	syncDirFn = origSync
	for _, tb := range batches {
		if err := tb.batch.Cleanup(); err != nil {
			t.Fatalf("final Cleanup failed: %v", err)
		}
		if !tb.batch.State().isTerminal() {
			t.Fatalf("final batch not terminal: %s", tb.batch.State())
		}
	}
	assertInvariants(999)

	stagePath := filepath.Join(destDir, stageDirName)
	if entries, err := os.ReadDir(stagePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadDir stage dir: %v", err)
	} else if len(entries) != 0 {
		t.Fatalf("expected 0 residual staging batch dirs, got %d", len(entries))
	}
}
