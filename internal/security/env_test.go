package security

import (
	"reflect"
	"testing"
)

func TestMergeEnvPairs(t *testing.T) {
	base := []string{"PATH=/usr/bin", "FOO=old", "BAR=keep", "FOO=dup"}
	overrides := []string{"FOO=new", "BAZ=added"}
	baseCopy := append([]string(nil), base...)

	got := MergeEnvPairs(base, overrides)
	want := []string{"PATH=/usr/bin", "FOO=new", "BAR=keep", "BAZ=added"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MergeEnvPairs() = %#v, want %#v", got, want)
	}
	// Input slice must not be mutated.
	if !reflect.DeepEqual(base, baseCopy) {
		t.Fatalf("base slice was mutated: %#v", base)
	}

	// Repeated override key uses last override value without duplication.
	got2 := MergeEnvPairs([]string{"A=1"}, []string{"A=2", "A=3", "B=4", "B=5"})
	want2 := []string{"A=3", "B=5"}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("MergeEnvPairs(dup overrides) = %#v, want %#v", got2, want2)
	}

	// Repeated base keys are deduplicated consistently (first wins) even with nil overrides.
	got3 := MergeEnvPairs([]string{"A=1", "B=1", "A=2"}, nil)
	want3 := []string{"A=1", "B=1"}
	if !reflect.DeepEqual(got3, want3) {
		t.Fatalf("MergeEnvPairs(dup base, nil) = %#v, want %#v", got3, want3)
	}
}

func TestSetEnvPairs(t *testing.T) {
	base := []string{"GIT_PAGER=less", "HOME=/home/user", "GIT_TERMINAL_PROMPT=1"}
	pairs := [][2]string{
		{"GIT_PAGER", "cat"},
		{"GIT_TERMINAL_PROMPT", "0"},
		{"EDITOR", "false"},
	}
	got := SetEnvPairs(base, pairs)
	want := []string{"GIT_PAGER=cat", "HOME=/home/user", "GIT_TERMINAL_PROMPT=0", "EDITOR=false"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SetEnvPairs() = %#v, want %#v", got, want)
	}

	// Empty pairs still deduplicates repeated base keys consistently.
	gotEmpty := SetEnvPairs([]string{"A=1", "A=2"}, nil)
	if !reflect.DeepEqual(gotEmpty, []string{"A=1"}) {
		t.Fatalf("SetEnvPairs(dup base, nil) = %#v, want [A=1]", gotEmpty)
	}

	// Compatible with SafeGitEnvPairs().
	gitSafe := SetEnvPairs([]string{"GIT_TERMINAL_PROMPT=1"}, SafeGitEnvPairs())
	found := false
	for _, kv := range gitSafe {
		if kv == "GIT_TERMINAL_PROMPT=1" {
			t.Fatalf("SafeGitEnvPairs did not override GIT_TERMINAL_PROMPT")
		}
		if kv == "GIT_TERMINAL_PROMPT=0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected GIT_TERMINAL_PROMPT=0 in %#v", gitSafe)
	}
}
