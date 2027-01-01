// Package vm defines VM providers that delegate enforcement to a Linux guest.
package vm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strconv"
	"strings"
	"text/template"

	"github.com/QNester/ai-dev-security-setup/internal/runner"
	"github.com/QNester/ai-dev-security-setup/internal/templates"
)

const DefaultInstance = "sandboxctl"

// MinLimaVersion is the oldest Lima release whose list JSON includes the
// effective configuration and whose global --tty flag the lifecycle relies on.
const MinLimaVersion = "1.0.0"

var limaVersionPattern = regexp.MustCompile(`([0-9]+)\.([0-9]+)(?:\.([0-9]+))?`)

// The Ubuntu 24.04 minimal cloud image is pinned to a dated release and
// per-architecture digest so a re-released rolling image cannot silently
// change the guest. The minimal image is substantially smaller than the server
// cloud image; the Linux installer adds the few missing tooling packages.
const ubuntuCloudRelease = "release-20261017"

const ubuntuImageBase = "https://cloud-images.ubuntu.com/minimal/releases/noble"

var ubuntuImageDigests = map[string]string{
	"amd64": "sha256:b3296484e362ba2e713489a5de6225c719d9500962bde25d15f2f21e512c7658",
	"arm64": "sha256:11378ad399741da3884b4343a9b06c1a1bb3d8cb71e309a4a11cadc2b516d0f9",
}

var (
	limaSizePattern     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?(?:[KMGT]i?B?)?$`)
	limaInstancePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
)

// Config describes a Lima guest. It is intentionally small: the guest runs the
// existing Linux backend once the Linux artifact is available.
type Config struct {
	Instance       string
	Arch           string
	CPUs           int
	Memory         string
	Disk           string
	SharedDir      string
	GuestSharedDir string
	GuestOwnerUID  int
	GuestReady     bool
}

// InstanceInfo is the subset of "limactl list --json" needed to verify that an
// existing instance still enforces the sandbox mount policy.
type InstanceInfo struct {
	Name   string      `json:"name"`
	Status string      `json:"status"`
	Arch   string      `json:"arch"`
	Config *LimaConfig `json:"config"`
}

type LimaConfig struct {
	Mounts []MountInfo `json:"mounts"`
}

type MountInfo struct {
	Location   string  `json:"location"`
	MountPoint *string `json:"mountPoint"`
	Writable   *bool   `json:"writable"`
}

// ShellOptions describes one argv-only guest command.
type ShellOptions struct {
	Dir    string
	Env    []string
	Argv   []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	TTY    bool
}

type Provider interface {
	Name() string
	Available(context.Context) error
	Exists(context.Context, Config) (bool, error)
	Ensure(context.Context, Config) error
	Start(context.Context, Config) error
	Stop(context.Context, Config) error
	Delete(context.Context, Config) error
	Shell(context.Context, Config, ShellOptions) error
	Output(context.Context, Config, ShellOptions) (runner.Result, error)
	Copy(context.Context, Config, string, string) error
}

// Lima implements Provider through limactl. All commands are argv based; no
// shell wrapper is generated.
//
// When Owner is set and the process is root, limactl is executed through
// "sudo -u Owner". Lima instances belong to the workstation owner, not root.
type Lima struct {
	Runner   runner.Runner
	LookPath func(string) (string, error)
	Owner    string
	EUID     int
	Root     bool
	// Verbose streams limactl create/start output to Stream so a slow image
	// download or first boot is visible instead of looking like a hang.
	Verbose bool
	Stream  io.Writer
}

func (Lima) Name() string { return "lima" }

func (l Lima) Available(ctx context.Context) error {
	if _, err := l.limactl(); err != nil {
		return err
	}
	return l.VerifyVersion(ctx)
}

// VerifyVersion rejects a Lima release that is too old for the lifecycle. A
// wrapper with non-standard --version output is accepted so a locally patched
// limactl can still be used; the effective-config check remains mandatory.
func (l Lima) VerifyVersion(ctx context.Context) error {
	result, err := l.runResult(ctx, "--version")
	if err != nil {
		return fmt.Errorf("read limactl version: %w", err)
	}
	version, ok := parseLimaVersion(result.Stdout)
	if !ok {
		version, ok = parseLimaVersion(result.Stderr)
	}
	if !ok {
		return nil
	}
	if !versionAtLeast(version, MinLimaVersion) {
		return fmt.Errorf("Lima %s is too old; %s or newer is required", version, MinLimaVersion)
	}
	return nil
}

func parseLimaVersion(output string) (string, bool) {
	match := limaVersionPattern.FindStringSubmatch(output)
	if match == nil {
		return "", false
	}
	version := match[1] + "." + match[2] + ".0"
	if match[3] != "" {
		version = match[1] + "." + match[2] + "." + match[3]
	}
	return version, true
}

func versionAtLeast(got, want string) bool {
	parse := func(value string) [3]int {
		var result [3]int
		parts := strings.SplitN(value, ".", 3)
		for i := 0; i < len(parts) && i < len(result); i++ {
			result[i], _ = strconv.Atoi(parts[i])
		}
		return result
	}
	gotParts := parse(got)
	wantParts := parse(want)
	for i := range gotParts {
		if gotParts[i] != wantParts[i] {
			return gotParts[i] > wantParts[i]
		}
	}
	return true
}

func (l Lima) Ensure(ctx context.Context, cfg Config) error {
	_, err := l.ensure(ctx, cfg)
	return err
}

func (l Lima) ensure(ctx context.Context, cfg Config) (*InstanceInfo, error) {
	if err := l.Available(ctx); err != nil {
		return nil, err
	}
	if cfg.SharedDir == "" || !filepath.IsAbs(cfg.SharedDir) {
		return nil, errors.New("VM shared directory must be absolute")
	}
	info, err := l.Inspect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if info != nil {
		if err := verifyInstance(cfg, *info); err != nil {
			return nil, fmt.Errorf("Lima instance violates the VM policy: %w", err)
		}
		return info, nil
	}
	data, err := renderLimaConfig(cfg)
	if err != nil {
		return nil, err
	}
	file, err := os.CreateTemp("", "sandboxctl-lima-*.yaml")
	if err != nil {
		return nil, err
	}
	path := file.Name()
	defer os.Remove(path)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	if err := chownToOwner(path, l.Owner); err != nil {
		return nil, err
	}
	if err := l.run(ctx, "create", "--name", instance(cfg), "--tty=false", path); err != nil {
		return nil, err
	}
	// limactl merges user-level default/override files and base templates into
	// the new instance. Inspect the effective config instead of trusting the
	// rendered template, and remove a VM that violates the mount policy.
	created, err := l.Inspect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if created == nil {
		return nil, errors.New("limactl reported success but the instance is missing")
	}
	if err := verifyInstance(cfg, *created); err != nil {
		cleanupErr := l.run(ctx, "delete", "--force", instance(cfg))
		if cleanupErr != nil {
			return nil, fmt.Errorf("new Lima instance violates the VM policy: %w (cleanup failed: %v)", err, cleanupErr)
		}
		return nil, fmt.Errorf("new Lima instance violates the VM policy: %w", err)
	}
	return created, nil
}

func (l Lima) Start(ctx context.Context, cfg Config) error {
	info, err := l.ensure(ctx, cfg)
	if err != nil {
		return err
	}
	if info.Status == "Running" {
		return nil
	}
	return l.run(ctx, "start", "--name", instance(cfg), "--tty=false")
}

func (l Lima) Stop(ctx context.Context, cfg Config) error {
	return l.run(ctx, "stop", instance(cfg))
}

func (l Lima) Delete(ctx context.Context, cfg Config) error {
	return l.run(ctx, "delete", "--force", instance(cfg))
}

func (l Lima) Shell(ctx context.Context, cfg Config, options ShellOptions) error {
	_, err := l.Output(ctx, cfg, options)
	return err
}

func (l Lima) Output(ctx context.Context, cfg Config, options ShellOptions) (runner.Result, error) {
	if len(options.Argv) == 0 {
		return runner.Result{}, errors.New("guest command is required")
	}
	dir := options.Dir
	if dir == "" {
		dir = "/"
	}
	if err := l.Start(ctx, cfg); err != nil {
		return runner.Result{}, err
	}
	args := []string{"shell", "--workdir", dir}
	if options.TTY {
		args = append(args, "--tty=true")
	} else {
		args = append(args, "--tty=false")
	}
	args = append(args, instance(cfg), "--")
	if len(options.Env) > 0 {
		args = append(args, "/usr/bin/env", "-i")
		args = append(args, options.Env...)
	}
	args = append(args, options.Argv...)
	return l.runCommand(ctx, options, args...)
}

func (l Lima) Copy(ctx context.Context, cfg Config, source, target string) error {
	if !filepath.IsAbs(source) || !filepath.IsAbs(target) {
		return errors.New("VM copy paths must be absolute")
	}
	if err := l.Start(ctx, cfg); err != nil {
		return err
	}
	return l.run(ctx, "copy", source, instance(cfg)+":"+target)
}

func (l Lima) Exists(ctx context.Context, cfg Config) (bool, error) {
	info, err := l.Inspect(ctx, cfg)
	if err != nil {
		return false, err
	}
	return info != nil, nil
}

// Inspect returns nil without an error when the instance does not exist.
func (l Lima) Inspect(ctx context.Context, cfg Config) (*InstanceInfo, error) {
	result, err := l.runResult(ctx, "list", "--json")
	if err != nil {
		return nil, err
	}
	instances, err := parseInstances(result.Stdout)
	if err != nil {
		return nil, err
	}
	for i := range instances {
		if instances[i].Name == instance(cfg) {
			return &instances[i], nil
		}
	}
	return nil, nil
}

// Verify rejects an existing instance whose effective configuration mounts
// anything other than the selected shared tree. Lima merges user-level default
// and override files into an instance, so the rendered template alone is not
// enough to prove that the host home is absent.
func (l Lima) Verify(ctx context.Context, cfg Config) error {
	info, err := l.Inspect(ctx, cfg)
	if err != nil {
		return err
	}
	if info == nil {
		return errors.New("Lima instance is missing")
	}
	return verifyInstance(cfg, *info)
}

func verifyInstance(cfg Config, info InstanceInfo) error {
	arch := defaultArch(cfg.Arch)
	if info.Arch != "" && info.Arch != arch {
		return fmt.Errorf("Lima instance architecture %q does not match %q", info.Arch, arch)
	}
	if info.Config == nil {
		return errors.New("limactl did not report the instance configuration; the instance may be broken or Lima may be too old")
	}
	expectedMountPoint := cfg.GuestSharedDir
	if expectedMountPoint == "" {
		expectedMountPoint = cfg.SharedDir
	}
	if len(info.Config.Mounts) != 1 {
		return fmt.Errorf(
			"Lima instance must mount exactly the shared tree, but it has %d mounts",
			len(info.Config.Mounts),
		)
	}
	mount := info.Config.Mounts[0]
	if filepath.Clean(mount.Location) != filepath.Clean(cfg.SharedDir) {
		return fmt.Errorf("Lima instance mounts %q instead of the shared tree %q", mount.Location, cfg.SharedDir)
	}
	if mount.MountPoint == nil || filepath.Clean(*mount.MountPoint) != filepath.Clean(expectedMountPoint) {
		return fmt.Errorf("Lima instance does not mount the shared tree at %q", expectedMountPoint)
	}
	if mount.Writable == nil || !*mount.Writable {
		return errors.New("Lima shared-tree mount is not writable")
	}
	return nil
}

// parseInstances accepts both the JSON Lines emitted by "limactl list --json"
// and a single JSON array used by older releases.
func parseInstances(stdout string) ([]InstanceInfo, error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var values []InstanceInfo
		if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
			return nil, fmt.Errorf("decode limactl list: %w", err)
		}
		return values, nil
	}
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	var values []InstanceInfo
	for {
		var value InstanceInfo
		err := decoder.Decode(&value)
		if errors.Is(err, io.EOF) {
			return values, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode limactl list: %w", err)
		}
		values = append(values, value)
	}
}

func (l Lima) limactl() (string, error) {
	path, err := l.lookPath("limactl")
	if err != nil {
		return "", fmt.Errorf("limactl is unavailable: %w", err)
	}
	return path, nil
}

func (l Lima) run(ctx context.Context, args ...string) error {
	_, err := l.runResult(ctx, args...)
	return err
}

func (l Lima) runResult(ctx context.Context, args ...string) (runner.Result, error) {
	return l.runCommand(ctx, ShellOptions{}, args...)
}

func (l Lima) runCommand(ctx context.Context, options ShellOptions, args ...string) (runner.Result, error) {
	path, err := l.limactl()
	if err != nil {
		return runner.Result{}, err
	}
	operation := ""
	if len(args) > 0 {
		operation = args[0]
	}
	if l.Verbose && l.Stream != nil && options.Stdout == nil && options.Stderr == nil &&
		(operation == "create" || operation == "start") {
		options.Stdout = l.Stream
		options.Stderr = l.Stream
	}
	env := []string{"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"}
	if term := os.Getenv("TERM"); term != "" {
		env = append(env, "TERM="+term)
	}
	if l.ownerMode() {
		sudo, err := l.lookPath("sudo")
		if err != nil {
			return runner.Result{}, fmt.Errorf("sudo is required to run limactl as %s: %w", l.Owner, err)
		}
		// -H makes sudo set HOME to the owner's home so Lima uses the owner's
		// LIMA_HOME instead of /var/root/.lima. Preserve PATH so limactl can
		// find Homebrew QEMU and SSH helpers under sudo's environment reset.
		args = append([]string{"-H", "--preserve-env=PATH", "-u", l.Owner, "--", path}, args...)
		path = sudo
		env = append(env, "HOME="+l.ownerHome())
	} else if home, err := os.UserHomeDir(); err == nil {
		// limactl locates its instances through HOME even in an otherwise
		// isolated environment.
		env = append(env, "HOME="+home)
	}
	r := l.Runner
	if r == nil {
		r = runner.OSRunner{}
	}
	result, err := r.Run(ctx, runner.Command{
		Path: path, Args: args, Env: env,
		Stdin: options.Stdin, Stdout: options.Stdout, Stderr: options.Stderr,
		MaxOutputBytes: 1024 * 1024,
	})
	if err != nil {
		detail := strings.TrimSpace(result.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(result.Stdout)
		}
		if detail != "" {
			return result, fmt.Errorf("limactl %s: %w: %s", operation, err, detail)
		}
		return result, fmt.Errorf("limactl %s: %w", operation, err)
	}
	return result, nil
}

func (l Lima) ownerMode() bool {
	if l.Owner == "" {
		return false
	}
	if l.Root {
		return true
	}
	euid := l.EUID
	if euid == 0 {
		euid = os.Geteuid()
	}
	return euid == 0
}

func (l Lima) ownerHome() string {
	if l.Owner == "" {
		return "/var/root"
	}
	return "/Users/" + l.Owner
}

func (l Lima) lookPath(name string) (string, error) {
	look := l.LookPath
	if look == nil {
		look = exec.LookPath
	}
	path, err := look(name)
	if err != nil {
		// A root sudo session usually does not inherit the owner's Homebrew
		// prefix. Probe the standard macOS locations explicitly.
		for _, directory := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"} {
			candidate := filepath.Join(directory, name)
			if info, statErr := os.Stat(candidate); statErr == nil &&
				info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
				path, err = candidate, nil
				break
			}
		}
		if err != nil {
			return "", fmt.Errorf("%s is unavailable: %w", name, err)
		}
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("%s resolved to an unsafe path %q", name, path)
	}
	return path, nil
}

func instance(cfg Config) string {
	if cfg.Instance != "" {
		return cfg.Instance
	}
	return DefaultInstance
}

func renderLimaConfig(cfg Config) ([]byte, error) {
	data, err := templates.FS.ReadFile("vm/lima.yaml")
	if err != nil {
		return nil, err
	}
	if !limaInstancePattern.MatchString(instance(cfg)) {
		return nil, errors.New("VM instance must be a valid Lima instance name")
	}
	mountPoint := cfg.GuestSharedDir
	if mountPoint == "" {
		mountPoint = cfg.SharedDir
	}
	arch := defaultArch(cfg.Arch)
	imageArch := "amd64"
	if arch == "aarch64" {
		imageArch = "arm64"
	} else if arch != "x86_64" {
		return nil, fmt.Errorf("unsupported Lima architecture %q", arch)
	}
	imageDigest, ok := ubuntuImageDigests[imageArch]
	if !ok {
		return nil, fmt.Errorf("no pinned Ubuntu image for architecture %q", imageArch)
	}
	imageURL := fmt.Sprintf(
		"%s/%s/ubuntu-24.04-minimal-cloudimg-%s.img",
		ubuntuImageBase, ubuntuCloudRelease, imageArch,
	)
	memory := defaultString(cfg.Memory, "8GiB")
	disk := defaultString(cfg.Disk, "60GiB")
	if !limaSizePattern.MatchString(memory) {
		return nil, fmt.Errorf("invalid Lima memory size %q", memory)
	}
	if !limaSizePattern.MatchString(disk) {
		return nil, fmt.Errorf("invalid Lima disk size %q", disk)
	}
	if cfg.SharedDir == "" || !filepath.IsAbs(cfg.SharedDir) {
		return nil, errors.New("VM shared directory must be absolute")
	}
	if mountPoint == "" || !filepath.IsAbs(mountPoint) {
		return nil, errors.New("VM guest mount point must be absolute")
	}
	guestOwnerUID := cfg.GuestOwnerUID
	if guestOwnerUID == 0 {
		guestOwnerUID = DefaultGuestOwnerUID
	}
	if guestOwnerUID <= 0 || guestOwnerUID > 2147483647 {
		return nil, fmt.Errorf("invalid guest owner UID %d", guestOwnerUID)
	}
	return renderTemplate(string(data), map[string]any{
		"Instance":       instance(cfg),
		"Arch":           arch,
		"ImageURL":       imageURL,
		"ImageDigest":    imageDigest,
		"CPUs":           defaultInt(cfg.CPUs, 4),
		"Memory":         memory,
		"Disk":           disk,
		"SharedDir":      cfg.SharedDir,
		"MountPoint":     mountPoint,
		"GuestOwner":     GuestOwner,
		"GuestOwnerHome": GuestOwnerHome,
		"GuestOwnerUID":  guestOwnerUID,
	})
}

// ValidateConfig checks the Lima parameters without contacting limactl. The
// CLI uses it for dry-runs so invalid sizes and names fail before execution.
func ValidateConfig(cfg Config) error {
	_, err := renderLimaConfig(cfg)
	return err
}

func defaultArch(value string) string {
	if value == "amd64" || value == "x86_64" {
		return "x86_64"
	}
	if value == "arm64" || value == "aarch64" {
		return "aarch64"
	}
	if value == "" {
		if goruntime.GOARCH == "amd64" {
			return "x86_64"
		}
		return "aarch64"
	}
	return value
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func defaultInt(value, fallback int) int {
	if value == 0 {
		return fallback
	}
	return value
}

func renderTemplate(source string, values map[string]any) ([]byte, error) {
	tmpl, err := template.New("lima.yaml").Option("missingkey=error").Parse(source)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, values); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
