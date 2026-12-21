package security

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestR8OpenTaskLogReadOnlyRejectsSymlinkAndDir(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "bg-1.log")
	if err := os.WriteFile(regular, []byte("hello log\n"), 0o600); err != nil {
		t.Fatalf("write regular log: %v", err)
	}

	f, err := OpenTaskLogReadOnly(regular)
	if err != nil {
		t.Fatalf("OpenTaskLogReadOnly(regular) failed: %v", err)
	}
	_ = f.Close()

	subDir := filepath.Join(dir, "bg-dir.log")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if f, err := OpenTaskLogReadOnly(subDir); err == nil {
		_ = f.Close()
		t.Fatalf("expected OpenTaskLogReadOnly to reject directory")
	}

	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
			t.Fatalf("write outside: %v", err)
		}
		link := filepath.Join(dir, "bg-link.log")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if f, err := OpenTaskLogReadOnly(link); err == nil {
			_ = f.Close()
			t.Fatalf("expected OpenTaskLogReadOnly to reject symlink")
		}
		proc := NewOutputProcessor(dir, 1024, nil)
		if _, _, err := proc.FormatSpilledLog(link, 10); err == nil {
			t.Fatalf("expected FormatSpilledLog to reject symlink")
		}
	}
}

func TestR8RemoveTaskLogNoFollowPreservesNonRegular(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "bg-1.log")
	if err := os.WriteFile(regular, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write regular: %v", err)
	}
	if err := RemoveTaskLogNoFollow(regular); err != nil {
		t.Fatalf("RemoveTaskLogNoFollow(regular) failed: %v", err)
	}
	if _, err := os.Lstat(regular); !os.IsNotExist(err) {
		t.Fatalf("expected regular file to be removed, err=%v", err)
	}

	subDir := filepath.Join(dir, "bg-dir.log")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := RemoveTaskLogNoFollow(subDir); err == nil {
		t.Fatalf("expected RemoveTaskLogNoFollow to refuse directory")
	}
	if _, err := os.Lstat(subDir); err != nil {
		t.Fatalf("expected directory to remain intact: %v", err)
	}

	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "victim.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		link := filepath.Join(dir, "bg-link.log")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if err := RemoveTaskLogNoFollow(link); err == nil {
			t.Fatalf("expected RemoveTaskLogNoFollow to refuse symlink")
		}
	}
}
