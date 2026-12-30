package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func FuzzParseSafeRelSegmentsForOS(f *testing.F) {
	seeds := []struct {
		rel     string
		denyGit bool
	}{
		{"renders/shot01.png", true},
		{"nested/normal.png", true},
		{"CONSOLE.txt", true},
		{"COM10.bin", true},
		{".git", true},
		{".git/config", true},
		{".GIT/HEAD", true},
		{".git./config", true},
		{".git /config", true},
		{"sub/.git/hooks", true},
		{"sub\\.git\\config", true},
		{"sub/.GiT . /index", true},
		{"", true},
		{".", true},
		{"..", true},
		{"../escape", true},
		{"a/../b", true},
		{"/etc/passwd", true},
		{"\\windows\\system32", true},
		{"//unc/share", true},
		{"a//b", true},
		{"a/./b", true},
		{"C:foo", true},
		{"c:/windows", true},
		{"Z:\\secret", true},
		{"foo.", true},
		{"foo ", true},
		{"a/bar./c", true},
		{"a/bar /c", true},
		{"a\x00b", true},
		{"a\nb", true},
		{"a\rb", true},
		{"a\x7fb", true},
		{"a\\b", true},
		{"CON", true},
		{"prn", true},
		{"Aux.txt", true},
		{"nul.png", true},
		{"com1", true},
		{"COM9.tar.gz", true},
		{"lpt1.log", true},
		{"LPT9", true},
		{"nested/CON.txt", true},
		{"CON .txt", true},
		{"file.txt:Zone.Identifier", true},
		{".git/config", false},
	}
	for _, s := range seeds {
		f.Add(s.rel, s.denyGit)
	}

	f.Fuzz(func(t *testing.T, rel string, denyGit bool) {
		hasCtrl := false
		for _, r := range rel {
			if r < 0x20 || r == 0x7f {
				hasCtrl = true
				break
			}
		}

		for _, goos := range []string{"linux", "windows"} {
			segs, err := ParseSafeRelSegmentsForOS(rel, denyGit, goos)
			if err != nil {
				if !errors.Is(err, ErrPathPolicyBlocked) && !errors.Is(err, ErrPathInvalidInput) {
					t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) returned untagged error: %v", rel, denyGit, goos, err)
				}
				if denyGit && rel != "" && !hasCtrl && HasGitMetadataSegment(rel) && !errors.Is(err, ErrPathPolicyBlocked) {
					t.Fatalf("ParseSafeRelSegmentsForOS(%q, true, %s) expected ErrPathPolicyBlocked, got %v", rel, goos, err)
				}
				continue
			}

			if len(segs) == 0 || rel == "" || hasCtrl {
				t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) accepted empty/control path", rel, denyGit, goos)
			}
			if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
				t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) accepted leading separator", rel, denyGit, goos)
			}
			if len(rel) >= 2 && isASCIIAlpha(rel[0]) && rel[1] == ':' {
				t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) accepted drive prefix", rel, denyGit, goos)
			}
			if goos != "windows" && strings.ContainsRune(rel, '\\') {
				t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) accepted backslash on non-windows", rel, denyGit, goos)
			}
			if denyGit && HasGitMetadataSegment(rel) {
				t.Fatalf("ParseSafeRelSegmentsForOS(%q, true, %s) allowed .git metadata segment", rel, goos)
			}
			for _, seg := range segs {
				if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\") {
					t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) produced invalid segment %q", rel, denyGit, goos, seg)
				}
				if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
					t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) allowed trailing dot/space segment %q", rel, denyGit, goos, seg)
				}
				if goos == "windows" && (strings.ContainsRune(seg, ':') || isWindowsReservedDeviceName(seg)) {
					t.Fatalf("ParseSafeRelSegmentsForOS(%q, %v, %s) allowed reserved/colon Windows segment %q", rel, denyGit, goos, seg)
				}
			}
			if denyGit {
				segsNoDeny, errNoDeny := ParseSafeRelSegmentsForOS(rel, false, goos)
				if errNoDeny != nil || len(segsNoDeny) != len(segs) {
					t.Fatalf("monotonicity violated for (%q, %s): denyGit=true ok, denyGit=false err=%v", rel, goos, errNoDeny)
				}
			}
		}
	})
}

func FuzzCanonicalDirRootAndPinnedTraversal(f *testing.F) {
	rootBase := f.TempDir()
	sandbox := filepath.Join(rootBase, "sandbox")
	outside := filepath.Join(rootBase, "outside")
	if err := os.MkdirAll(filepath.Join(sandbox, "valid", "sub"), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sandbox, "file.txt"), []byte("x"), 0o644); err != nil {
		f.Fatal(err)
	}
	escapeLink := filepath.Join(sandbox, "escape")
	hasEscapeSymlink := false
	if symErr := os.Symlink(outside, escapeLink); symErr == nil {
		fi, statErr := os.Lstat(escapeLink)
		if statErr != nil || fi.Mode()&os.ModeSymlink == 0 {
			f.Fatalf("expected symlink at %q, got fi=%v err=%v", escapeLink, fi, statErr)
		}
		hasEscapeSymlink = true
	} else if runtime.GOOS != "windows" {
		f.Fatalf("os.Symlink(%q, %q) failed: %v", outside, escapeLink, symErr)
	}

	canonicalRoot, err := CanonicalDirRoot(sandbox)
	if err != nil {
		f.Fatalf("CanonicalDirRoot(%q): %v", sandbox, err)
	}
	baseRoot, err := os.OpenRoot(canonicalRoot)
	if err != nil {
		f.Fatalf("os.OpenRoot(%q): %v", canonicalRoot, err)
	}
	f.Cleanup(func() { _ = baseRoot.Close() })

	for _, seed := range []string{
		"", ".", "..", "valid", "valid/sub", "escape", "escape/sub",
		"missing", "missing/sub", "valid/missing", "valid/missing/sub",
		"file.txt", ".git/hooks", "a/../b", "a/b.", "a/b ", "a\\b", "a\x00b", "/abs", "a//b",
	} {
		f.Add(seed)
	}

	//Why: Capture inode-backed FileInfo snapshots and compare via os.SameFile
	// rather than exact-case string maps so case-insensitive filesystems
	// (Windows/macOS) never false-fail on casing variants like "VALID".
	mustLstat := func(rel string) os.FileInfo {
		fi, lErr := baseRoot.Lstat(rel)
		if lErr != nil {
			f.Fatalf("baseRoot.Lstat(%q): %v", rel, lErr)
		}
		return fi
	}
	preExistingDirs := []os.FileInfo{
		mustLstat("."),
		mustLstat("valid"),
		mustLstat(filepath.Join("valid", "sub")),
	}
	preExistingEntries := append([]os.FileInfo(nil), preExistingDirs...)
	preExistingEntries = append(preExistingEntries, mustLstat("file.txt"))
	if hasEscapeSymlink {
		preExistingEntries = append(preExistingEntries, mustLstat("escape"))
	}

	f.Fuzz(func(t *testing.T, rel string) {
		// Stay strictly within f.TempDir(): only pass relative/non-abs inputs or
		// paths anchored under canonicalRoot to CanonicalDirRoot.
		if !filepath.IsAbs(rel) {
			if _, err := CanonicalDirRoot(rel); err == nil {
				t.Fatalf("CanonicalDirRoot(%q) accepted non-absolute path", rel)
			}
		}
		if got, err := CanonicalDirRoot(canonicalRoot + string(filepath.Separator) + rel); err == nil {
			if !filepath.IsAbs(got) || filepath.Clean(got) != got {
				t.Fatalf("CanonicalDirRoot returned non-canonical path %q", got)
			}
		}

		if sub, err := OpenPinnedSubdirNoCreate(baseRoot, rel); err == nil {
			subInfo, statErr := sub.Stat(".")
			_ = sub.Close()
			if statErr != nil {
				t.Fatalf("OpenPinnedSubdirNoCreate(%q) returned unstatable root: %v", rel, statErr)
			}
			if rel != "" && rel != "." {
				if _, pErr := ParseSafeRelSegments(rel, true); pErr != nil {
					t.Fatalf("OpenPinnedSubdirNoCreate accepted invalid relDir %q: %v", rel, pErr)
				}
			}
			if !matchesAnyFileInfo(subInfo, preExistingDirs) {
				t.Fatalf("OpenPinnedSubdirNoCreate(%q) succeeded for non-preexisting directory (no-create invariant violated)", rel)
			}
		} else if segs, pErr := ParseSafeRelSegments(rel, true); pErr == nil {
			//Why: Walk every parsed prefix depth so partial nested directory creation
			// (e.g. valid/missing) is detected alongside top-level creation.
			for i := range segs {
				prefix := filepath.Join(segs[:i+1]...)
				fi, lstatErr := baseRoot.Lstat(prefix)
				if lstatErr != nil {
					break
				}
				if !matchesAnyFileInfo(fi, preExistingEntries) {
					t.Fatalf("OpenPinnedSubdirNoCreate(%q) created unexpected entry %q", rel, prefix)
				}
			}
		}
		if hasEscapeSymlink {
			if sub, err := OpenPinnedSubdirNoCreate(baseRoot, "escape/"+rel); err == nil {
				_ = sub.Close()
				t.Fatalf("OpenPinnedSubdirNoCreate traversed symlinked escape/%q", rel)
			}
		}
	})
}

func matchesAnyFileInfo(fi os.FileInfo, allowed []os.FileInfo) bool {
	for _, a := range allowed {
		if os.SameFile(fi, a) {
			return true
		}
	}
	return false
}
