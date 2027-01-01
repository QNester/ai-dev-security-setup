package linux

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/runner"
)

func TestMountedSharedModeDoesNotTouchACLs(t *testing.T) {
	calls := 0
	script := &scriptedRunner{run: func(runner.Command) (runner.Result, error) {
		calls++
		return runner.Result{}, nil
	}}
	cfg := config.Default("linux", "alice", "/home/alice")
	cfg.SharedMode = config.SharedModeMounted
	if err := (ACL{Deps: fakeDeps(script)}).DenyOwner(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("mounted mode invoked ACL commands: %v", script.calls)
	}
}

func TestMountedSharedModeVerifiesAliasAccess(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default("linux", "alice", "/home/alice")
	cfg.AIUser = current.Username
	cfg.SharedMode = config.SharedModeMounted
	// Model two mount paths resolving to the same directory inode.
	cfg.SharedDir = t.TempDir()
	cfg.SharedSource = cfg.SharedDir
	script := &scriptedRunner{run: func(command runner.Command) (runner.Result, error) {
		if command.Path != "/usr/bin/findmnt" {
			return runner.Result{}, nil
		}
		joined := strings.Join(command.Args, " ")
		switch {
		case strings.Contains(joined, "-o OPTIONS"):
			return runner.Result{Stdout: "rw,nosuid,nodev\n"}, nil
		case strings.Contains(joined, "-o SOURCE"):
			return runner.Result{Stdout: "/dev/nvme0n1p5[" + cfg.SharedDir + "]\n"}, nil
		default:
			return runner.Result{}, nil
		}
	}}
	deps := fakeDeps(script)
	deps.EUID = 1000
	if err := (ACL{Deps: deps}).verifyMounted(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	var tested bool
	for _, call := range script.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "setfacl") || strings.Contains(joined, "chgrp") {
			t.Fatalf("mounted mode modified ACLs: %s", joined)
		}
		if strings.Contains(joined, "/usr/bin/test") {
			tested = true
		}
	}
	if !tested {
		t.Fatalf("mounted mode did not probe AI access: %v", script.calls)
	}
}

func TestVerifySharedAliasSourceRejectsDifferentDirectories(t *testing.T) {
	cfg := config.Config{SharedDir: t.TempDir(), SharedSource: t.TempDir()}
	if err := verifySharedAliasSource(cfg); err == nil {
		t.Fatal("accepted a different directory as the bind source")
	}

	cfg.SharedSource = filepath.Join(cfg.SharedSource, "link")
	if err := os.Symlink(cfg.SharedDir, cfg.SharedSource); err != nil {
		t.Fatal(err)
	}
	if err := verifySharedAliasSource(cfg); err == nil {
		t.Fatal("accepted a symlink as the bind source")
	}
}
