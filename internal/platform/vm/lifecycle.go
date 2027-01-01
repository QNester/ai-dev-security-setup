package vm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/QNester/ai-dev-security-setup/internal/buildinfo"
	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/runner"
	"github.com/QNester/ai-dev-security-setup/internal/state"
)

// Guest paths are fixed so the host can recover a VM without trusting current
// flags. The guest owner is synthetic: the host home is never mounted.
const (
	GuestOwner      = "sandbox-owner"
	GuestOwnerHome  = "/home/sandbox-owner"
	GuestSharedDir  = "/home/sandbox-owner/Developer"
	GuestStatePath  = "/var/lib/ai-sandbox/state.json"
	GuestConfigPath = "/etc/ai-sandbox/config.json"
	GuestBinaryPath = "/usr/local/libexec/sandboxctl-guest"

	// DefaultGuestOwnerUID keeps the synthetic Lima login account away from
	// ordinary macOS user IDs. DefaultMountedAIUID is the first candidate for
	// the AI account when the mounted tree cannot supply a usable owner.
	DefaultGuestOwnerUID = 50000
	DefaultMountedAIUID  = 1000

	guestSudo       = "/usr/bin/sudo"
	guestID         = "/usr/bin/id"
	guestUseradd    = "/usr/sbin/useradd"
	guestChown      = "/usr/bin/chown"
	guestChmod      = "/usr/bin/chmod"
	guestFindmnt    = "/usr/bin/findmnt"
	guestInstall    = "/usr/bin/install"
	guestSha256sum  = "/usr/bin/sha256sum"
	guestTest       = "/usr/bin/test"
	guestRemove     = "/usr/bin/rm"
	guestTempPrefix = "/tmp/sandboxctl-guest-"
)

// Lifecycle orchestrates the Linux guest from macOS. It never reimplements the
// Linux lifecycle on the host: every mutation runs inside the disposable VM.
type Lifecycle struct {
	Provider       Provider
	Lima           Config
	Host           config.Config
	Guest          config.Config
	ArtifactPath   string
	ArtifactSHA256 string
	SkipRuntime    bool
	Expected       buildinfo.Info
	Record         state.VM
	// Stat is injectable for tests and mirrors the platform dependency pattern.
	Stat func(string) (os.FileInfo, error)
}

func NewLifecycle(host config.Config, record state.VM, lima Config, artifact, artifactSHA string, expected buildinfo.Info, skipRuntime bool) *Lifecycle {
	guest := record.GuestConfig
	if guest.Version == 0 {
		guest = GuestConfig(host)
	}
	// Records created before the split VM flow have no shared mode. They still
	// belong to the macOS mount policy, so normalize them instead of falling
	// back to the Linux ACL lifecycle.
	if guest.SharedMode == "" {
		guest.SharedMode = config.SharedModeMounted
	}
	value := &Lifecycle{
		Provider:       Lima{Owner: host.OwnerUser},
		Lima:           lima,
		Host:           host,
		Guest:          guest,
		ArtifactPath:   artifact,
		ArtifactSHA256: artifactSHA,
		SkipRuntime:    skipRuntime,
		Expected:       expected,
		Record:         record,
	}
	value.fillRecord()
	return value
}

// GuestConfig derives the Linux-side configuration. Only the selected CLIs and
// model settings cross the boundary; no host home, key, or arbitrary path does.
func GuestConfig(host config.Config) config.Config {
	cfg := config.Default("linux", GuestOwner, GuestOwnerHome)
	cfg.AIUser = host.AIUser
	cfg.AIHome = "/home/" + host.AIUser
	cfg.CLIs = append([]string(nil), host.CLIs...)
	cfg.MaxReviewBytes = host.MaxReviewBytes
	cfg.LiteLLMBaseURL = host.LiteLLMBaseURL
	cfg.LiteLLMModels = append([]string(nil), host.LiteLLMModels...)
	cfg.LiteLLMDefaultModel = host.LiteLLMDefaultModel
	cfg.SharedDir = GuestSharedDir
	cfg.SharedMode = config.SharedModeMounted
	cfg.Backend = "auto"
	return cfg
}

func (l *Lifecycle) StateRecord() *state.VM { return &l.Record }

// SetVerbose streams limactl create/start output to output. It is a no-op for
// non-Lima test providers.
func (l *Lifecycle) SetVerbose(output io.Writer) {
	if output == nil {
		return
	}
	if lima, ok := l.Provider.(Lima); ok {
		lima.Verbose = true
		lima.Stream = output
		l.Provider = lima
	}
}

func (l *Lifecycle) fillRecord() {
	l.Record.Provider = "lima"
	l.Record.Instance = instance(l.Lima)
	l.Record.OwnerUser = l.Host.OwnerUser
	l.Record.CPUs = l.Lima.CPUs
	if l.Record.CPUs <= 0 {
		l.Record.CPUs = 4
	}
	l.Record.Memory = l.Lima.Memory
	if l.Record.Memory == "" {
		l.Record.Memory = "8GiB"
	}
	l.Record.Disk = l.Lima.Disk
	if l.Record.Disk == "" {
		l.Record.Disk = "60GiB"
	}
	l.Record.GuestOwner = GuestOwner
	l.Record.GuestSharedDir = GuestSharedDir
	l.Record.GuestStatePath = GuestStatePath
	l.Record.GuestConfig = l.Guest
	if l.Record.ArtifactSHA256 == "" {
		l.Record.ArtifactSHA256 = l.ArtifactSHA256
	}
	if l.Record.Version == "" {
		l.Record.Version = l.Expected.Version
	}
	if l.Record.Revision == "" {
		l.Record.Revision = l.Expected.Revision
	}
}

func (l *Lifecycle) CheckProvider(ctx context.Context) error {
	if l.Lima.GuestOwnerUID == 0 {
		l.Lima.GuestOwnerUID = DefaultGuestOwnerUID
	}
	if err := l.Provider.Available(ctx); err != nil {
		return fmt.Errorf("Lima is unavailable: %w", err)
	}
	if err := l.Host.ValidateSystem("darwin"); err != nil {
		return fmt.Errorf("invalid macOS host config: %w", err)
	}
	if err := l.Guest.ValidateSystem("linux"); err != nil {
		return fmt.Errorf("invalid Linux guest config: %w", err)
	}
	if l.Host.AIUser == GuestOwner {
		return errors.New("AI user must differ from the synthetic guest owner")
	}
	if l.Lima.SharedDir != l.Host.SharedDir {
		return errors.New("VM mount must match the host shared tree")
	}
	if !filepath.IsAbs(l.Lima.SharedDir) || filepath.Clean(l.Lima.SharedDir) != l.Lima.SharedDir {
		return errors.New("VM shared tree must be a clean absolute path")
	}
	if l.Guest.SharedDir != GuestSharedDir {
		return errors.New("guest shared path does not match the VM policy")
	}
	if l.Lima.GuestSharedDir != GuestSharedDir {
		return errors.New("VM guest mount does not match the VM policy")
	}
	if l.Guest.StatePath != GuestStatePath {
		return errors.New("guest state path does not match the VM policy")
	}
	if l.Guest.SharedMode != config.SharedModeMounted {
		return errors.New("guest shared mode must be mounted")
	}
	if l.Guest.AIUID < 0 {
		return errors.New("guest AI UID must not be negative")
	}
	if l.Guest.AIUID > 0 && l.Guest.AIUID == l.Lima.GuestOwnerUID {
		return errors.New("guest AI UID collides with the synthetic guest owner UID")
	}
	if l.Record.GuestOwner != "" && l.Record.GuestOwner != GuestOwner {
		return errors.New("recorded guest owner does not match the VM policy")
	}
	if l.Record.GuestSharedDir != "" && l.Record.GuestSharedDir != GuestSharedDir {
		return errors.New("recorded guest shared path does not match the VM policy")
	}
	if l.Record.GuestStatePath != "" && l.Record.GuestStatePath != GuestStatePath {
		return errors.New("recorded guest state path does not match the VM policy")
	}
	if !limaInstancePattern.MatchString(instance(l.Lima)) {
		return errors.New("VM instance must be a valid Lima instance name")
	}
	if _, err := renderLimaConfig(l.Lima); err != nil {
		return fmt.Errorf("invalid Lima configuration: %w", err)
	}
	return nil
}

func (l *Lifecycle) Check(ctx context.Context) error {
	if err := l.checkHostSharedDir(); err != nil {
		return err
	}
	if err := l.CheckProvider(ctx); err != nil {
		return err
	}
	if err := l.checkArtifact(); err != nil {
		return err
	}
	return nil
}

func (l *Lifecycle) checkHostSharedDir() error {
	stat := l.Stat
	if stat == nil {
		stat = os.Lstat
	}
	info, err := stat(l.Host.SharedDir)
	if err != nil {
		return fmt.Errorf("inspect host shared tree: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("the host shared tree must be a real directory")
	}
	if l.Lima.GuestOwnerUID == 0 {
		l.Lima.GuestOwnerUID = DefaultGuestOwnerUID
	}
	if uid, ok := fileOwnerUID(info); ok {
		for l.Lima.GuestOwnerUID == uid {
			l.Lima.GuestOwnerUID++
		}
	}
	return nil
}

func fileOwnerUID(info os.FileInfo) (int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}

func (l *Lifecycle) checkArtifact() error {
	path := l.ArtifactPath
	if path == "" {
		return errors.New("a Linux guest artifact is required; use --linux-artifact or SANDBOXCTL_LINUX_ARTIFACT")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("the Linux guest artifact must be a clean absolute path: %q", path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect Linux guest artifact: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("the Linux guest artifact must be a regular executable file")
	}
	digest, err := sha256File(path)
	if err != nil {
		return err
	}
	if l.ArtifactSHA256 != "" && !strings.EqualFold(l.ArtifactSHA256, digest) {
		return fmt.Errorf("the Linux guest artifact SHA-256 mismatch: got %s", digest)
	}
	if err := checkArtifactArch(path, l.Lima.Arch); err != nil {
		return err
	}
	if l.Expected.Version == "" {
		l.Expected = buildinfo.Current()
	}
	l.ArtifactSHA256 = digest
	l.Record.ArtifactSHA256 = digest
	return nil
}

func (l *Lifecycle) Ensure(ctx context.Context) (bool, error) {
	if err := l.checkHostSharedDir(); err != nil {
		return false, err
	}
	if err := l.CheckProvider(ctx); err != nil {
		return false, err
	}
	exists, err := l.Provider.Exists(ctx, l.Lima)
	created := !exists
	if err != nil {
		return created, err
	}
	if err := l.Provider.Ensure(ctx, l.Lima); err != nil {
		return created, err
	}
	if err := l.Provider.Start(ctx, l.Lima); err != nil {
		return created, err
	}
	if err := l.ensureGuestOwner(ctx); err != nil {
		return created, err
	}
	return created, nil
}

func (l *Lifecycle) ensureGuestOwner(ctx context.Context) error {
	if err := l.checkGuestSudo(ctx); err != nil {
		return err
	}
	if _, err := l.guestOutput(ctx, []string{guestID, "-u", GuestOwner}); err != nil {
		if _, err := l.guestOutput(ctx, []string{
			guestUseradd, "--create-home", "--shell", "/bin/bash", GuestOwner,
		}); err != nil {
			return fmt.Errorf("create guest owner: %w", err)
		}
	}
	// Lima/cloud-init may create the mount-point parents as root before the
	// synthetic owner exists, and useradd leaves an existing home untouched.
	// Chown only the home itself so the owner can create its SSH key and the
	// mounted shared tree below it is never touched.
	if _, err := l.guestOutput(ctx, []string{guestChown, GuestOwner, GuestOwnerHome}); err != nil {
		return fmt.Errorf("own guest owner home: %w", err)
	}
	if _, err := l.guestOutput(ctx, []string{guestChmod, "0700", GuestOwnerHome}); err != nil {
		return fmt.Errorf("secure guest owner home: %w", err)
	}
	if err := l.verifyGuestMount(ctx); err != nil {
		return err
	}
	return l.alignGuestUID(ctx)
}

// alignGuestUID chooses a non-root AI UID that does not collide with the Lima
// login user or the synthetic guest owner. It no longer needs to match the
// mounted tree owner: GrantShared uses a UID-mapping bindfs alias whenever the
// VirtioFS owner differs from the AI UID.
func (l *Lifecycle) alignGuestUID(ctx context.Context) error {
	if l.Lima.GuestOwnerUID == 0 {
		l.Lima.GuestOwnerUID = DefaultGuestOwnerUID
	}
	// An old or externally supplied Lima instance may still log in as the
	// host UID. Sharing that UID with the AI account would grant the AI the
	// instance's passwordless sudo and home, so reject it explicitly.
	login, err := l.Provider.Output(ctx, l.Lima, ShellOptions{
		Dir: "/", Argv: []string{guestID, "-u"},
	})
	if err != nil {
		return fmt.Errorf("inspect Lima login UID: %w", err)
	}
	loginUID, err := strconv.Atoi(strings.TrimSpace(login.Stdout))
	if err != nil {
		return fmt.Errorf("parse Lima login UID %q: %w", strings.TrimSpace(login.Stdout), err)
	}
	owner, err := l.guestOutput(ctx, []string{guestID, "-u", GuestOwner})
	if err != nil {
		return fmt.Errorf("inspect synthetic guest owner UID: %w", err)
	}
	ownerUID, err := strconv.Atoi(strings.TrimSpace(owner.Stdout))
	if err != nil {
		return fmt.Errorf("parse synthetic guest owner UID %q: %w", strings.TrimSpace(owner.Stdout), err)
	}
	// Idempotent installs must keep the UID of an existing AI account instead
	// of walking the free-UID range on every invocation.
	if existing, err := l.guestOutput(ctx, []string{guestID, "-u", l.Guest.AIUser}); err == nil {
		existingUID, err := strconv.Atoi(strings.TrimSpace(existing.Stdout))
		if err != nil {
			return fmt.Errorf("parse existing AI UID %q: %w", strings.TrimSpace(existing.Stdout), err)
		}
		if existingUID <= 0 {
			return errors.New("existing AI account resolves to root")
		}
		for _, collision := range []int{loginUID, ownerUID, l.Lima.GuestOwnerUID} {
			if existingUID == collision {
				return fmt.Errorf("AI UID %d collides with the Lima login or guest owner account; recreate the VM", existingUID)
			}
		}
		if l.Guest.AIUID > 0 && l.Guest.AIUID != existingUID {
			return fmt.Errorf("existing AI UID %d does not match recorded UID %d; reinstall the sandbox", existingUID, l.Guest.AIUID)
		}
		l.Guest.AIUID = existingUID
		l.Record.GuestConfig = l.Guest
		return nil
	}
	if l.Guest.AIUID > 0 {
		for _, collision := range []int{loginUID, ownerUID, l.Lima.GuestOwnerUID} {
			if l.Guest.AIUID == collision {
				return fmt.Errorf("AI UID %d collides with the Lima login or guest owner account; recreate the VM", l.Guest.AIUID)
			}
		}
		return nil
	}
	candidate := DefaultMountedAIUID
	for {
		collision := candidate == loginUID || candidate == ownerUID || candidate == l.Lima.GuestOwnerUID
		if !collision {
			if _, err := l.guestOutput(ctx, []string{guestID, "-u", strconv.Itoa(candidate)}); err != nil {
				break
			}
		}
		candidate++
	}
	l.Guest.AIUID = candidate
	l.Record.GuestConfig = l.Guest
	return nil
}

func (l *Lifecycle) verifyGuestMount(ctx context.Context) error {
	// Never substitute a guest-local directory for the shared tree: if Lima did
	// not complete the mount, the lifecycle must fail instead of silently
	// operating on an empty directory.
	if _, err := l.guestOutput(ctx, []string{guestFindmnt, "-M", GuestSharedDir}); err != nil {
		return fmt.Errorf("shared-tree mount %s is unavailable: %w", GuestSharedDir, err)
	}
	return nil
}

func (l *Lifecycle) Install(ctx context.Context) error {
	if err := l.installGuestArtifact(ctx); err != nil {
		return err
	}
	return l.runGuestOperation(ctx, "install", l.SkipRuntime)
}

func (l *Lifecycle) Update(ctx context.Context) error {
	if err := l.installGuestArtifact(ctx); err != nil {
		return err
	}
	return l.runGuestOperation(ctx, "update", l.SkipRuntime)
}

func (l *Lifecycle) Uninstall(ctx context.Context) error {
	exists, err := l.Provider.Exists(ctx, l.Lima)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := l.Provider.Start(ctx, l.Lima); err != nil {
		return err
	}
	statePresent, err := l.guestPathExists(ctx, GuestStatePath)
	if err != nil {
		return err
	}
	if !statePresent {
		return l.cleanupGuestFiles(ctx)
	}
	present, err := l.guestArtifactPresent(ctx)
	if err != nil {
		return err
	}
	if !present {
		if err := l.installGuestArtifact(ctx); err != nil {
			return fmt.Errorf("restore guest artifact for uninstall: %w", err)
		}
	}
	if err := l.runGuestOperation(ctx, "uninstall", false); err != nil {
		return err
	}
	return l.cleanupGuestFiles(ctx)
}

func (l *Lifecycle) Delete(ctx context.Context) error {
	exists, err := l.Provider.Exists(ctx, l.Lima)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	return l.Provider.Delete(ctx, l.Lima)
}

func (l *Lifecycle) VerifyInstalled(ctx context.Context) error {
	result, err := l.guestOutput(ctx, []string{
		GuestBinaryPath, "status", "--config", GuestConfigPath, "--json",
	})
	if err != nil {
		return fmt.Errorf("read guest state: %w", err)
	}
	var status struct {
		Installed bool `json:"installed"`
	}
	if err := json.Unmarshal([]byte(result.Stdout), &status); err != nil {
		return fmt.Errorf("decode guest status: %w", err)
	}
	if !status.Installed {
		return errors.New("guest reports that the Linux lifecycle is not installed")
	}
	return l.verifyGuestIdentity(ctx)
}

// verifyGuestIdentity confirms that the binary currently installed in the
// guest still matches the identity recorded during install or update.
func (l *Lifecycle) verifyGuestIdentity(ctx context.Context) error {
	if l.Record.ArtifactSHA256 == "" {
		return nil
	}
	result, err := l.guestOutput(ctx, []string{guestSha256sum, GuestBinaryPath})
	if err != nil {
		return fmt.Errorf("hash installed guest artifact: %w", err)
	}
	fields := strings.Fields(result.Stdout)
	if len(fields) == 0 || !strings.EqualFold(fields[0], l.Record.ArtifactSHA256) {
		return errors.New("installed guest artifact digest does not match the recorded identity")
	}
	if l.Record.Version == "" {
		return nil
	}
	result, err = l.guestOutput(ctx, []string{GuestBinaryPath, "version", "--json"})
	if err != nil {
		return fmt.Errorf("read installed guest version: %w", err)
	}
	var actual buildinfo.Info
	if err := json.Unmarshal([]byte(result.Stdout), &actual); err != nil {
		return fmt.Errorf("decode installed guest version: %w", err)
	}
	if actual.Version != l.Record.Version || actual.Revision != l.Record.Revision {
		return fmt.Errorf(
			"installed guest identity %q (%s) does not match recorded %q (%s)",
			actual.Version, actual.Revision, l.Record.Version, l.Record.Revision,
		)
	}
	return nil
}

func (l *Lifecycle) VerifyRemoved(ctx context.Context) error {
	exists, err := l.Provider.Exists(ctx, l.Lima)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := l.Provider.Start(ctx, l.Lima); err != nil {
		return err
	}
	statePresent, err := l.guestPathExists(ctx, GuestStatePath)
	if err != nil {
		return err
	}
	present, err := l.guestArtifactPresent(ctx)
	if err != nil {
		return err
	}
	if !statePresent {
		if present {
			return errors.New("guest artifact survived uninstall")
		}
		return nil
	}
	if !present {
		return errors.New("guest state survived uninstall")
	}
	result, err := l.guestOutput(ctx, []string{
		GuestBinaryPath, "status", "--config", GuestConfigPath, "--json",
	})
	if err != nil {
		return fmt.Errorf("read guest state after uninstall: %w", err)
	}
	var status struct {
		Installed bool `json:"installed"`
	}
	if err := json.Unmarshal([]byte(result.Stdout), &status); err != nil {
		return fmt.Errorf("decode guest status after uninstall: %w", err)
	}
	if status.Installed {
		return errors.New("guest still reports an installed lifecycle")
	}
	return nil
}

func (l *Lifecycle) Enter(ctx context.Context, tool, startDir string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if !contains(l.Guest.CLIs, tool) {
		return fmt.Errorf("%s is not installed", tool)
	}
	guestDir, err := l.mapStartDir(startDir)
	if err != nil {
		return err
	}
	if err := l.Provider.Start(ctx, l.Lima); err != nil {
		return err
	}
	guestArgv := []string{
		GuestBinaryPath, "enter", "--tool", tool, "--no-color",
		"--start-dir", guestDir, "--",
	}
	guestArgv = append(guestArgv, argv...)
	return l.Provider.Shell(ctx, l.Lima, ShellOptions{
		Dir: "/", Argv: l.withSudo(guestArgv), Stdin: stdin, Stdout: stdout, Stderr: stderr, TTY: true,
	})
}

func (l *Lifecycle) Review(ctx context.Context, path string, stdout, stderr io.Writer) error {
	guestPath, err := l.mapReviewPath(path)
	if err != nil {
		return err
	}
	if err := l.Provider.Start(ctx, l.Lima); err != nil {
		return err
	}
	argv := l.withSudo([]string{GuestBinaryPath, "review", "--no-color", guestPath})
	return l.Provider.Shell(ctx, l.Lima, ShellOptions{
		Dir: "/", Argv: argv, Stdout: stdout, Stderr: stderr,
	})
}

func (l *Lifecycle) installGuestArtifact(ctx context.Context) error {
	if err := l.Check(ctx); err != nil {
		return err
	}
	configData, err := json.MarshalIndent(l.Guest, "", "  ")
	if err != nil {
		return err
	}
	configData = append(configData, '\n')
	file, err := os.CreateTemp("", "sandboxctl-guest-*.json")
	if err != nil {
		return err
	}
	configPath := file.Name()
	defer os.Remove(configPath)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(configData); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := chownToOwner(configPath, l.Host.OwnerUser); err != nil {
		return err
	}

	suffix, err := randomSuffix()
	if err != nil {
		return err
	}
	guestArtifact := guestTempPrefix + suffix + ".artifact"
	guestConfig := guestTempPrefix + suffix + ".json"
	if err := l.Provider.Copy(ctx, l.Lima, l.ArtifactPath, guestArtifact); err != nil {
		return fmt.Errorf("copy guest artifact: %w", err)
	}
	if err := l.Provider.Copy(ctx, l.Lima, configPath, guestConfig); err != nil {
		return fmt.Errorf("copy guest config: %w", err)
	}
	defer func() {
		_, _ = l.guestOutput(context.WithoutCancel(ctx), []string{
			guestRemove, "-f", guestArtifact, guestConfig,
		})
	}()
	if _, err := l.guestOutput(ctx, []string{
		guestInstall, "-d", "-m", "0755", filepath.Dir(GuestConfigPath),
	}); err != nil {
		return fmt.Errorf("create guest config directory: %w", err)
	}
	if _, err := l.guestOutput(ctx, []string{
		guestInstall, "-d", "-m", "0755", filepath.Dir(GuestBinaryPath),
	}); err != nil {
		return fmt.Errorf("create guest binary directory: %w", err)
	}
	if _, err := l.guestOutput(ctx, []string{
		guestInstall, "-m", "0755", "-o", "root", "-g", "root", guestArtifact, GuestBinaryPath,
	}); err != nil {
		return fmt.Errorf("install guest artifact: %w", err)
	}
	if _, err := l.guestOutput(ctx, []string{
		guestInstall, "-m", "0600", "-o", "root", "-g", "root", guestConfig, GuestConfigPath,
	}); err != nil {
		return fmt.Errorf("install guest config: %w", err)
	}
	if err := l.verifyGuestArtifact(ctx); err != nil {
		return err
	}
	return nil
}

func (l *Lifecycle) verifyGuestArtifact(ctx context.Context) error {
	result, err := l.guestOutput(ctx, []string{guestSha256sum, GuestBinaryPath})
	if err != nil {
		return fmt.Errorf("hash guest artifact: %w", err)
	}
	fields := strings.Fields(result.Stdout)
	if len(fields) == 0 || !strings.EqualFold(fields[0], l.ArtifactSHA256) {
		return errors.New("guest artifact digest does not match the host artifact")
	}
	result, err = l.guestOutput(ctx, []string{GuestBinaryPath, "version", "--json"})
	if err != nil {
		return fmt.Errorf("read guest artifact version: %w", err)
	}
	var actual buildinfo.Info
	if err := json.Unmarshal([]byte(result.Stdout), &actual); err != nil {
		return fmt.Errorf("decode guest artifact version: %w", err)
	}
	if !l.Expected.SameArtifact(actual) {
		return fmt.Errorf("guest artifact version %q (%s) does not match host %q (%s)",
			actual.Version, actual.Revision, l.Expected.Version, l.Expected.Revision)
	}
	l.Record.ArtifactSHA256 = l.ArtifactSHA256
	l.Record.Version = actual.Version
	l.Record.Revision = actual.Revision
	return nil
}

func (l *Lifecycle) runGuestOperation(ctx context.Context, operation string, skipRuntime bool) error {
	argv := []string{
		GuestBinaryPath, operation, "--config", GuestConfigPath,
		"--yes", "--no-color", "--backend", "native",
	}
	if skipRuntime && (operation == "install" || operation == "update") {
		argv = append(argv, "--skip-cli")
	}
	if _, err := l.guestOutput(ctx, argv); err != nil {
		return fmt.Errorf("guest %s failed: %w", operation, err)
	}
	return nil
}

func (l *Lifecycle) cleanupGuestFiles(ctx context.Context) error {
	_, err := l.guestOutput(ctx, []string{guestRemove, "-f", GuestBinaryPath, GuestConfigPath})
	if err != nil {
		return fmt.Errorf("remove guest runtime files: %w", err)
	}
	return nil
}

func (l *Lifecycle) guestArtifactPresent(ctx context.Context) (bool, error) {
	result, err := l.guestOutput(ctx, []string{guestTest, "-x", GuestBinaryPath})
	if err == nil {
		return true, nil
	}
	if result.ExitCode == 1 {
		return false, nil
	}
	return false, err
}

func (l *Lifecycle) guestPathExists(ctx context.Context, path string) (bool, error) {
	result, err := l.guestOutput(ctx, []string{guestTest, "-e", path})
	if err == nil {
		return true, nil
	}
	if result.ExitCode == 1 {
		return false, nil
	}
	return false, err
}

func (l *Lifecycle) guestOutput(ctx context.Context, argv []string) (runner.Result, error) {
	return l.Provider.Output(ctx, l.Lima, ShellOptions{
		Dir: "/", Argv: l.withSudo(argv),
	})
}

// checkGuestSudo proves that guest lifecycle commands can run without an
// interactive password prompt. The effective Lima config may omit
// user.passwordlessSudo, so the functional probe is authoritative.
func (l *Lifecycle) checkGuestSudo(ctx context.Context) error {
	result, err := l.Provider.Output(ctx, l.Lima, ShellOptions{
		Dir: "/", Argv: []string{guestSudo, "-n", "/bin/true"},
	})
	if err != nil {
		detail := strings.TrimSpace(result.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(result.Stdout)
		}
		if detail != "" {
			return fmt.Errorf("guest passwordless sudo check failed: %w: %s", err, detail)
		}
		return fmt.Errorf("guest passwordless sudo check failed: %w", err)
	}
	return nil
}

func (l *Lifecycle) withSudo(argv []string) []string {
	result := make([]string, 0, len(argv)+1)
	result = append(result, guestSudo)
	return append(result, argv...)
}

func (l *Lifecycle) mapStartDir(raw string) (string, error) {
	if raw == "" {
		return l.Guest.SharedDir, nil
	}
	if !filepath.IsAbs(raw) || filepath.Clean(raw) != raw {
		return "", errors.New("start-dir must be a clean absolute path")
	}
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("resolve start-dir: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", errors.New("start-dir must be a directory")
	}
	root, err := filepath.EvalSymlinks(l.Host.SharedDir)
	if err != nil {
		return "", fmt.Errorf("resolve shared tree: %w", err)
	}
	return mapGuestPath(root, l.Guest.SharedDir, resolved)
}

func (l *Lifecycle) mapReviewPath(raw string) (string, error) {
	if !filepath.IsAbs(raw) || filepath.Clean(raw) != raw {
		return "", errors.New("review path must be a clean absolute path")
	}
	root, err := filepath.EvalSymlinks(l.Host.SharedDir)
	if err != nil {
		return "", fmt.Errorf("resolve shared tree: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("resolve review path: %w", err)
	}
	return mapGuestPath(root, l.Guest.SharedDir, resolved)
}

func mapGuestPath(hostRoot, guestRoot, raw string) (string, error) {
	rel, err := filepath.Rel(hostRoot, raw)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("path must be inside the shared tree")
	}
	result := filepath.Join(guestRoot, rel)
	if result != guestRoot && !strings.HasPrefix(result, guestRoot+string(filepath.Separator)) {
		return "", errors.New("path escapes the guest shared tree")
	}
	return result, nil
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func chownToOwner(path, owner string) error {
	if os.Geteuid() != 0 || owner == "" {
		return nil
	}
	account, err := user.Lookup(owner)
	if err != nil {
		return fmt.Errorf("look up guest config owner %s: %w", owner, err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return fmt.Errorf("parse owner UID: %w", err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return fmt.Errorf("parse owner GID: %w", err)
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("hand the guest temp config to %s: %w", owner, err)
	}
	return nil
}

func randomSuffix() (string, error) {
	var data [8]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", fmt.Errorf("generate guest temporary name: %w", err)
	}
	return hex.EncodeToString(data[:]), nil
}

func sha256File(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// checkArtifactArch rejects a Linux artifact built for another guest
// architecture before it is copied into the VM.
func checkArtifactArch(path, hostArch string) error {
	file, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("the Linux guest artifact must be an ELF executable: %w", err)
	}
	defer file.Close()
	var (
		want     elf.Machine
		wantName string
	)
	switch defaultArch(hostArch) {
	case "x86_64":
		want, wantName = elf.EM_X86_64, "x86_64"
	case "aarch64":
		want, wantName = elf.EM_AARCH64, "aarch64"
	default:
		return fmt.Errorf("unsupported guest architecture %q", hostArch)
	}
	if file.Machine != want {
		return fmt.Errorf(
			"the Linux guest artifact architecture %s does not match the guest architecture %s",
			file.Machine, wantName,
		)
	}
	return nil
}

func DefaultArtifact(arch string) string {
	if arch != "amd64" && arch != "arm64" {
		arch = goruntime.GOARCH
	}
	executable, err := os.Executable()
	if err != nil {
		return "sandboxctl-linux-" + arch
	}
	return filepath.Join(filepath.Dir(executable), "sandboxctl-linux-"+arch)
}
