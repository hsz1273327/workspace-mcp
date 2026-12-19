package task

import (
	"testing"
)

func TestCommitHasPathspecFromFileFlag_AbbreviatedForms(t *testing.T) {
	for _, args := range [][]string{
		{"-m", "msg", "--pathspec-from=paths.txt"},
		{"-m", "msg", "--pathspec-from", "paths.txt"},
		{"-m", "msg", "--pathspec-file"},
		{"-m", "msg", "--pathspec-file-nul"},
		{"-m", "msg", "--path=paths.txt"},
	} {
		if !commitHasPathspecFromFileFlag(args) {
			t.Errorf("expected commitHasPathspecFromFileFlag(%v) = true", args)
		}
	}
	for _, okArgs := range [][]string{
		{"-m", "msg", "--patch"},
		{"-m", "msg", "--porcelain"},
		{"-m", "msg", "--", "--pathspec-from-file"},
	} {
		if commitHasPathspecFromFileFlag(okArgs) {
			t.Errorf("expected commitHasPathspecFromFileFlag(%v) = false", okArgs)
		}
	}
}
