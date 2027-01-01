package vm

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/buildinfo"
	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/runner"
	"github.com/QNester/ai-dev-security-setup/internal/state"
)

func elfArtifact(machine elf.Machine) []byte {
	header := make([]byte, 64)
	copy(header, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	binary.LittleEndian.PutUint16(header[16:], 2) // ET_EXEC
	binary.LittleEndian.PutUint16(header[18:], uint16(machine))
	binary.LittleEndian.PutUint32(header[20:], 1) // EV_CURRENT
	binary.LittleEndian.PutUint16(header[52:], 64)
	return header
}

type fakeProvider struct {
	exists  bool
	outputs map[string]runner.Result
	errs    map[string]error
	copies  [][2]string
	shells  []ShellOptions
	deleted bool
}

func (f *fakeProvider) Name() string                    { return "fake" }
func (f *fakeProvider) Available(context.Context) error { return nil }
func (f *fakeProvider) Exists(context.Context, Config) (bool, error) {
	return f.exists, nil
}
func (f *fakeProvider) Ensure(context.Context, Config) error { return nil }
func (f *fakeProvider) Start(context.Context, Config) error  { return nil }
func (f *fakeProvider) Stop(context.Context, Config) error   { return nil }
func (f *fakeProvider) Delete(context.Context, Config) error {
	f.deleted = true
	f.exists = false
	return nil
}
func (f *fakeProvider) Copy(_ context.Context, _ Config, source, target string) error {
	f.copies = append(f.copies, [2]string{source, target})
	return nil
}
func (f *fakeProvider) Shell(ctx context.Context, cfg Config, options ShellOptions) error {
	_, err := f.Output(ctx, cfg, options)
	return err
}
func (f *fakeProvider) Output(_ context.Context, _ Config, options ShellOptions) (runner.Result, error) {
	f.shells = append(f.shells, options)
	argv := options.Argv
	if len(argv) > 0 && argv[0] == guestSudo {
		argv = argv[1:]
	}
	key := strings.Join(argv, " ")
	if f.errs != nil {
		if err := f.errs[key]; err != nil {
			return runner.Result{ExitCode: 1}, err
		}
	}
	if f.outputs != nil {
		if result, ok := f.outputs[key]; ok {
			return result, nil
		}
	}
	switch {
	case key == guestID+" -u":
		return runner.Result{Stdout: "50000\n"}, nil
	case strings.HasPrefix(key, guestID+" -u "):
		name := strings.TrimPrefix(key, guestID+" -u ")
		if name == "ai-dev" {
			return runner.Result{ExitCode: 1}, errors.New("no such user")
		}
		if _, err := strconv.Atoi(name); err == nil {
			return runner.Result{ExitCode: 1}, errors.New("no such UID")
		}
		return runner.Result{Stdout: "50000\n"}, nil
	case strings.HasPrefix(key, guestInstall+" -d "):
		return runner.Result{}, nil
	case strings.HasPrefix(key, guestSha256sum+" "):
		return runner.Result{Stdout: "artifact-digest  " + GuestBinaryPath + "\n"}, nil
	case key == GuestBinaryPath+" version --json":
		return runner.Result{Stdout: `{"version":"test","revision":"rev"}`}, nil
	case key == GuestBinaryPath+" status --config "+GuestConfigPath+" --json":
		return runner.Result{Stdout: `{"installed":true}`}, nil
	}
	return runner.Result{}, nil
}

func lifecycleFixture(t *testing.T) (*Lifecycle, *fakeProvider) {
	t.Helper()
	host := config.Default("darwin", "alice", "/Users/alice")
	guest := GuestConfig(host)
	guest.AIUID = 1000
	artifact := filepath.Join(t.TempDir(), "sandboxctl-linux-arm64")
	if err := os.WriteFile(artifact, elfArtifact(elf.EM_AARCH64), 0o755); err != nil {
		t.Fatal(err)
	}
	digest, err := sha256File(artifact)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeProvider{outputs: map[string]runner.Result{
		guestSha256sum + " " + GuestBinaryPath: {Stdout: digest + "  " + GuestBinaryPath},
	}}
	record := state.VM{
		Provider: "lima", Instance: DefaultInstance, OwnerUser: host.OwnerUser,
		CPUs: 4, Memory: "8GiB", Disk: "60GiB",
		GuestOwner: GuestOwner, GuestSharedDir: GuestSharedDir, GuestStatePath: GuestStatePath,
		ArtifactSHA256: digest, Version: "test", Revision: "rev", GuestConfig: guest,
	}
	value := NewLifecycle(host, record, Config{
		Instance: DefaultInstance, Arch: "arm64", SharedDir: host.SharedDir, GuestSharedDir: GuestSharedDir,
	}, artifact, "", buildinfo.Info{Version: "test", Revision: "rev"}, false)
	value.Provider = fake
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	value.Stat = func(string) (os.FileInfo, error) { return info, nil }
	return value, fake
}

func TestLifecycleInstallUploadsArtifactAndRunsGuest(t *testing.T) {
	value, fake := lifecycleFixture(t)
	ctx := context.Background()
	if err := value.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := value.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if value.Guest.AIUID != 1000 {
		t.Fatalf("guest AI UID was not aligned: %d", value.Guest.AIUID)
	}
	if err := value.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if err := value.VerifyInstalled(ctx); err != nil {
		t.Fatal(err)
	}
	if len(fake.copies) != 2 {
		t.Fatalf("copies=%v", fake.copies)
	}
	if !strings.HasSuffix(fake.copies[0][1], ".artifact") || !strings.HasSuffix(fake.copies[1][1], ".json") {
		t.Fatalf("unexpected copy targets: %v", fake.copies)
	}
	found := false
	binaryDirCreated := false
	for _, options := range fake.shells {
		key := strings.Join(options.Argv, " ")
		if strings.Contains(key, guestInstall+" -d -m 0755 "+filepath.Dir(GuestBinaryPath)) {
			binaryDirCreated = true
		}
		if strings.Contains(key, GuestBinaryPath+" install --config "+GuestConfigPath) {
			found = true
			if !strings.Contains(key, "--yes") || !strings.Contains(key, "--backend native") {
				t.Fatalf("unexpected guest install argv: %s", key)
			}
		}
	}
	if !binaryDirCreated {
		t.Fatal("guest binary directory was not created")
	}
	if !found {
		t.Fatal("guest install was not executed")
	}
	if value.Record.Version != "test" || value.Record.Revision != "rev" {
		t.Fatalf("record version=%q revision=%q", value.Record.Version, value.Record.Revision)
	}
}

func TestLifecycleReusesExistingAIUID(t *testing.T) {
	value, fake := lifecycleFixture(t)
	value.Guest.AIUID = 0
	value.Record.GuestConfig.AIUID = 0
	fake.outputs[guestID+" -u "+value.Guest.AIUser] = runner.Result{Stdout: "1000\n"}
	if _, err := value.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if value.Guest.AIUID != 1000 {
		t.Fatalf("existing AI UID was not reused: %d", value.Guest.AIUID)
	}
}

func TestLifecycleChoosesUnusedAIUID(t *testing.T) {
	value, fake := lifecycleFixture(t)
	value.Guest.AIUID = 0
	value.Record.GuestConfig.AIUID = 0
	fake.outputs[guestID+" -u 1000"] = runner.Result{Stdout: "1000\n"}
	if _, err := value.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if value.Guest.AIUID != 1001 {
		t.Fatalf("unexpected AI UID: %d", value.Guest.AIUID)
	}
}

func TestLifecycleVerifyInstalledDetectsIdentityMismatch(t *testing.T) {
	value, _ := lifecycleFixture(t)
	value.Record.ArtifactSHA256 = strings.Repeat("0", 64)
	if err := value.VerifyInstalled(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "digest") {
		t.Fatalf("mismatched guest artifact was accepted: %v", err)
	}
}

func TestLifecycleRequiresPasswordlessSudo(t *testing.T) {
	value, fake := lifecycleFixture(t)
	fake.errs = map[string]error{
		"-n /bin/true": errors.New("sudo requires a password"),
	}
	if _, err := value.Ensure(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "passwordless sudo") {
		t.Fatalf("missing passwordless sudo was accepted: %v", err)
	}
}

func TestLifecycleRequiresSharedTreeMount(t *testing.T) {
	value, fake := lifecycleFixture(t)
	fake.errs = map[string]error{
		guestFindmnt + " -M " + GuestSharedDir: errors.New("not a mountpoint"),
	}
	if _, err := value.Ensure(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "shared-tree mount") {
		t.Fatalf("missing shared-tree mount was accepted: %v", err)
	}
}

func TestLifecycleRejectsArtifactArchitectureMismatch(t *testing.T) {
	value, _ := lifecycleFixture(t)
	if err := os.WriteFile(value.ArtifactPath, elfArtifact(elf.EM_X86_64), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := value.Check(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "architecture") {
		t.Fatalf("wrong artifact architecture was accepted: %v", err)
	}
}

func TestLifecycleRejectsNonELFArtifact(t *testing.T) {
	value, _ := lifecycleFixture(t)
	if err := os.WriteFile(value.ArtifactPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := value.Check(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "ELF") {
		t.Fatalf("non-ELF artifact was accepted: %v", err)
	}
}

func TestLifecycleRejectsArtifactDigestMismatch(t *testing.T) {
	value, _ := lifecycleFixture(t)
	value.ArtifactSHA256 = strings.Repeat("0", 64)
	if err := value.Check(context.Background()); err == nil {
		t.Fatal("mismatched digest was accepted")
	}
}

func TestLifecycleRejectsArtifactVersionMismatch(t *testing.T) {
	value, fake := lifecycleFixture(t)
	fake.outputs[GuestBinaryPath+" version --json"] = runner.Result{Stdout: `{"version":"other","revision":"rev"}`}
	if err := value.Install(context.Background()); err == nil {
		t.Fatal("mismatched guest version was accepted")
	}
}

func TestLifecycleUninstallRequiresStateOrArtifact(t *testing.T) {
	value, fake := lifecycleFixture(t)
	fake.exists = true
	fake.errs = map[string]error{
		guestTest + " -x " + GuestBinaryPath: errors.New("not found"),
		guestTest + " -e " + GuestStatePath:  errors.New("not found"),
	}
	// test predicates return exit code 1; the fake must preserve that for the
	// "state is absent" branch.
	fake.outputs[guestTest+" -x "+GuestBinaryPath] = runner.Result{ExitCode: 1}
	fake.outputs[guestTest+" -e "+GuestStatePath] = runner.Result{ExitCode: 1}
	if err := value.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fake.deleted {
		t.Fatal("uninstall deleted the VM")
	}
}

func TestLifecycleMapsHostPathsIntoGuest(t *testing.T) {
	value, _ := lifecycleFixture(t)
	dir := filepath.Join(value.Host.SharedDir, "repo")
	got, err := mapGuestPath(value.Host.SharedDir, GuestSharedDir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(GuestSharedDir, "repo") {
		t.Fatalf("mapped=%q", got)
	}
	if _, err := mapGuestPath(value.Host.SharedDir, GuestSharedDir, "/Users/alice/private"); err == nil {
		t.Fatal("outside path was accepted")
	}
}

func TestGuestConfigUsesLinuxPolicy(t *testing.T) {
	host := config.Default("darwin", "alice", "/Users/alice")
	guest := GuestConfig(host)
	if err := guest.ValidateSystem("linux"); err != nil {
		t.Fatal(err)
	}
	if guest.SharedDir != GuestSharedDir || guest.StatePath != GuestStatePath {
		t.Fatalf("unexpected guest config: %+v", guest)
	}
	if guest.SharedMode != config.SharedModeMounted {
		t.Fatalf("unexpected guest shared mode: %q", guest.SharedMode)
	}
	data, err := json.Marshal(guest)
	if err != nil || !json.Valid(data) {
		t.Fatalf("guest config is not JSON: %v", err)
	}
}
