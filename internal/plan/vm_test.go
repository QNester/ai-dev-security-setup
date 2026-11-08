package plan

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/state"
)

type fakeVMHost struct {
	record      state.VM
	created     bool
	installErr  error
	uninstalled bool
	deleted     bool
}

func (f *fakeVMHost) Check(context.Context) error         { return nil }
func (f *fakeVMHost) CheckProvider(context.Context) error { return nil }
func (f *fakeVMHost) Ensure(context.Context) (bool, error) {
	return f.created, nil
}
func (f *fakeVMHost) Install(context.Context) error { return f.installErr }
func (f *fakeVMHost) Update(context.Context) error  { return nil }
func (f *fakeVMHost) Uninstall(context.Context) error {
	f.uninstalled = true
	return nil
}
func (f *fakeVMHost) VerifyInstalled(context.Context) error { return nil }
func (f *fakeVMHost) VerifyRemoved(context.Context) error   { return nil }
func (f *fakeVMHost) Delete(context.Context) error {
	f.deleted = true
	return nil
}
func (f *fakeVMHost) StateRecord() *state.VM { return &f.record }

func TestVMInstallDryRunNamesActions(t *testing.T) {
	cfg := config.Default("darwin", "alice", "/Users/alice")
	value := VMInstall(cfg, VMDeps{
		Host: &fakeVMHost{}, Store: state.Store{Path: filepath.Join(t.TempDir(), "state.json")},
		Platform: "darwin", Backend: "vm",
	})
	result, err := Execute(context.Background(), value, true)
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Join(result.Steps, "\n")
	for _, want := range []string{
		"verify Lima provider", "create or start the Lima instance",
		"install the Linux guest lifecycle", "install root-owned launcher symlinks",
	} {
		if !strings.Contains(names, want) {
			t.Fatalf("missing %q in %v", want, result.Steps)
		}
	}
}

func TestVMInstallRollbackDeletesNewInstance(t *testing.T) {
	cfg := config.Default("darwin", "alice", "/Users/alice")
	host := &fakeVMHost{created: true, installErr: errors.New("guest failed")}
	value := VMInstall(cfg, VMDeps{
		Host: host, Store: state.Store{Path: filepath.Join(t.TempDir(), "state.json")},
		Platform: "darwin", Backend: "vm",
	})
	if _, err := Execute(context.Background(), value, false); err == nil {
		t.Fatal("install failure was ignored")
	}
	if !host.uninstalled {
		t.Fatal("failed install did not roll back the guest lifecycle")
	}
	if !host.deleted {
		t.Fatal("failed install did not delete a newly created VM")
	}
}
