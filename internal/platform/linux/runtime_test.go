package linux

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveRuntimeBinaryRequiresExecutableInsideRuntime(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".local", "bin", "claude")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveRuntimeBinary(root, "claude")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != path {
		t.Fatalf("resolved=%q want=%q", resolved, path)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveRuntimeBinary(root, "claude"); err == nil {
		t.Fatal("non-executable binary was accepted")
	}
}

func TestResolvePiManagedInstall(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, ".pi", "agent", "install", "releases", "1", "bin", "pi")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, ".pi", "agent", "bin", "pi")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(binary, link); err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveRuntimeBinary(root, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != binary {
		t.Fatalf("resolved=%q want=%q", resolved, binary)
	}
}

func TestResolveCodexManagedInstall(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, ".codex", "packages", "standalone", "releases", "1.2.3-x86_64-unknown-linux-musl", "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(root, ".codex", "packages", "standalone", "current")
	if err := os.Symlink(filepath.Dir(filepath.Dir(binary)), current); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, ".local", "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(current, "bin", "codex"), link); err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveRuntimeBinary(root, "codex")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != binary {
		t.Fatalf("resolved=%q want=%q", resolved, binary)
	}
}

func TestResolveRuntimeBinaryRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(outside, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, ".local", "bin", "claude")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveRuntimeBinary(root, "claude"); err == nil {
		t.Fatal("symlink escaping the runtime was accepted")
	}
}
