package security

import (
	"runtime"
	"testing"
)

func TestValidateRelativeGlob(t *testing.T) {
	valid := []string{
		"internal/**",
		"docs/*.md",
		"README.md",
		"cmd/server/main.go",
		"a/?/b[0-9].txt",
		".github/workflows/*.yml",
	}
	for _, g := range valid {
		if err := ValidateRelativeGlob(g); err != nil {
			t.Errorf("ValidateRelativeGlob(%q) unexpected error: %v", g, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"/etc/passwd",
		"C:/Windows/System32",
		"../secret.txt",
		"a/../b",
		".git/**",
		".GIT/config",
		"sub/.git/hooks/*",
		"bad\x00glob",
		"bad\nglob",
		"foo./bar",
		"foo /bar",
		"unclosed[abc",
		"bad[a-]",
		"bad[]a]",
		"bad[z-a]",
		" docs/**",
		"docs/** ",
	}
	for _, g := range invalid {
		if err := ValidateRelativeGlob(g); err == nil {
			t.Errorf("ValidateRelativeGlob(%q) = nil, want error", g)
		}
	}
	if err := ValidateRelativeGlobWithOptions(".git/**", true); err != nil {
		t.Errorf("ValidateRelativeGlobWithOptions(.git/**, allowDotGit=true) unexpected error: %v", err)
	}
	if err := ValidateRelativeGlobWithOptions(".git/**", false); err == nil {
		t.Errorf("ValidateRelativeGlobWithOptions(.git/**, allowDotGit=false) = nil, want error")
	}
}

func TestMatchGlobAndMatchAnyGlob(t *testing.T) {
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"docs/**", "docs/architecture.md", true},
		{"docs/**", "docs/a/b/c.md", true},
		{"**/*.env", "config/prod/.env", true},
		{"**/*.env", ".env", true},
		{"internal/*/foo.go", "internal/task/foo.go", true},
		{"internal/*/foo.go", "internal/a/b/foo.go", false},
		{"file?.txt", "file1.txt", true},
		{"file?.txt", "file12.txt", false},
		{"secret\\key.txt", "secret/key.txt", true},
		{"", "anything", false},
		{"[unclosed", "a", false},
		{"[a-]", "a", false},
		{"[]a]", "a", false},
		{"**/a/**/a/**/a/**/a/**/a/**/a/**/a/**/a/z", "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/x", false},
	}
	for _, tc := range cases {
		if got := MatchGlob(tc.pattern, tc.target); got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}

	wantBackslashTarget := runtime.GOOS == "windows"
	if got := MatchGlob("docs/**", "docs\\evil.go"); got != wantBackslashTarget {
		t.Errorf("MatchGlob(docs/**, docs\\evil.go) = %v, want %v on %s", got, wantBackslashTarget, runtime.GOOS)
	}
	if got := MatchGlob("secret/*", "secret\\key.txt"); got != wantBackslashTarget {
		t.Errorf("MatchGlob(secret/*, secret\\key.txt) = %v, want %v on %s", got, wantBackslashTarget, runtime.GOOS)
	}
	if got := MatchAnyGlob([]string{"docs/**"}, "docs\\evil.go"); got != wantBackslashTarget {
		t.Errorf("MatchAnyGlob([docs/**], docs\\evil.go) = %v, want %v on %s", got, wantBackslashTarget, runtime.GOOS)
	}

	if !MatchAnyGlob([]string{"README.md", "docs/**"}, "docs/design/v0.5.4.md") {
		t.Fatalf("expected MatchAnyGlob to match docs/**")
	}
	if MatchAnyGlob([]string{"README.md", "docs/**"}, "internal/task/manager.go") {
		t.Fatalf("expected MatchAnyGlob not to match internal/task/manager.go")
	}
}

func TestGlobsOverlapAndOverlapsAnyGlob(t *testing.T) {
	overlapping := [][2]string{
		{"**", ".github/**"},
		{"internal/**", "internal/task/*.go"},
		{"Docker*", "Dockerfile"},
		{"**/*.env", "config/**/*.env"},
		{"a/*/c", "a/b/*"},
		{"[a-c].txt", "[b-d].txt"},
		{"[^a-bd-f]", "[b-d]"},
		{"[b-d]", "[^a-bd-f]"},
		{"secret\\key.txt", "secret/*"},
		// Fail-closed on malformed or empty globs.
		{"", "internal/**"},
		{"internal/**", ""},
		{"[unclosed", "internal/**"},
		{"internal/**", "[unclosed"},
		{"other/[unclosed", "internal/**"},
		{"internal/**", "other/[unclosed"},
		{"[a-]", "internal/**"},
		{"internal/**", "[]a]"},
		{"../x/**", "internal/**"},
		{"/etc/**", "internal/**"},
		{"C:/foo/**", "internal/**"},
		{"a//b", "internal/**"},
		{" docs/**", "internal/**"},
		{"docs./**", "internal/**"},
	}
	for _, pair := range overlapping {
		if !GlobsOverlap(pair[0], pair[1]) {
			t.Errorf("GlobsOverlap(%q, %q) = false, want true", pair[0], pair[1])
		}
	}

	disjoint := [][2]string{
		{"internal/a/**", "internal/b/**"},
		{"*.go", "*.md"},
		{"docs/*.md", "internal/**/*.go"},
		{"a/b", "a/b/c"},
		{".git/**", "internal/**"},
		{"[a-c].txt", "[d-f].txt"},
		{"[^a-f]", "[b-d]"},
		{"[b-d]", "[^a-f]"},
	}
	for _, pair := range disjoint {
		if GlobsOverlap(pair[0], pair[1]) {
			t.Errorf("GlobsOverlap(%q, %q) = true, want false", pair[0], pair[1])
		}
	}

	denied := []string{".github/**", "Dockerfile", "*.env"}
	if !OverlapsAnyGlob("Docker*", denied) {
		t.Fatalf("expected Docker* to overlap denied")
	}
	if OverlapsAnyGlob("internal/helper/**", denied) {
		t.Fatalf("expected internal/helper/** to be disjoint from denied")
	}
	if !OverlapsAnyGlob("[malformed", denied) {
		t.Fatalf("expected malformed glob to fail closed (overlap=true)")
	}
}

func TestMatchGlobRejectsStructurallyInvalidPatterns(t *testing.T) {
	if MatchGlob("../x", "../x") {
		t.Fatalf("MatchGlob(../x, ../x) = true, want false")
	}
	if MatchGlob("docs//*.md", "docs//a.md") {
		t.Fatalf("MatchGlob(docs//*.md, docs//a.md) = true, want false")
	}
	if MatchGlob("/etc/passwd", "/etc/passwd") {
		t.Fatalf("MatchGlob(/etc/passwd, /etc/passwd) = true, want false")
	}
}

func TestGlobCaseInsensitiveFoldingForWindowsAndDarwin(t *testing.T) {
	if !matchGlobFold("secrets/**", "Secrets/api.key", true) {
		t.Fatalf("expected case-insensitive MatchGlob to match Secrets/api.key against secrets/**")
	}
	if !globsOverlapFold("Secrets/**", "secrets/**", true) {
		t.Fatalf("expected case-insensitive GlobsOverlap to detect overlap between Secrets/** and secrets/**")
	}
	if matchGlobFold("secrets/**", "Secrets/api.key", false) {
		t.Fatalf("expected case-sensitive MatchGlob not to match Secrets/api.key against secrets/**")
	}
}
