package linux

import (
	"context"
	"os/user"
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
	cfg := config.Default("linux", current.Username, "/home/alice")
	cfg.SharedMode = config.SharedModeMounted
	script := &scriptedRunner{run: func(command runner.Command) (runner.Result, error) {
		if command.Path != "/usr/bin/findmnt" {
			return runner.Result{}, nil
		}
		joined := strings.Join(command.Args, " ")
		switch {
		case strings.Contains(joined, "-o OPTIONS"):
			return runner.Result{Stdout: "rw,nosuid,nodev\n"}, nil
		case strings.Contains(joined, "-o SOURCE"):
			return runner.Result{Stdout: cfg.SharedDir + "\n"}, nil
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
