// Package configapply installs a generated sandboxctl config bundle into the
// real owner and AI account locations.
package configapply

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/core/users"
	"github.com/QNester/ai-dev-security-setup/internal/fsx"
	"github.com/QNester/ai-dev-security-setup/internal/platform/vm"
	"github.com/QNester/ai-dev-security-setup/internal/runner"
)

const maxBundleFile = 4 << 20

const (
	bundleGatewayConfig = "litellm/config.yaml"
	bundleSecrets       = "secrets.env.example"
	bundleHomePrefix    = "home/"
)

// bundleFiles is the complete set of paths config generate may emit. Anything
// else is rejected so apply never writes an unexpected destination.
var bundleFiles = map[string]bool{
	bundleGatewayConfig:                             true,
	bundleSecrets:                                   true,
	"home/.claude/settings.json":                    true,
	"home/.kimi-code/config.toml":                   true,
	"home/.pi/agent/models.json":                    true,
	"home/.pi/agent/settings.json":                  true,
	"home/.config/opencode/opencode.json":           true,
	"home/.config/opencode/ai-sandbox-litellm.json": true,
	"home/.codex/config.toml":                       true,
}

// GuestOptions selects the VM as the destination for AI-owned configs.
type GuestOptions struct {
	Config   config.Config
	Provider vm.Provider
	Lima     vm.Config
}

// Options describes one config apply operation.
type Options struct {
	BundleDir string
	Config    config.Config
	Guest     *GuestOptions
	DryRun    bool
}

// Result reports the destinations that were written.
type Result struct {
	Applied       []string `json:"applied"`
	GatewayConfig string   `json:"gateway_config"`
	GatewayEnv    string   `json:"gateway_env"`
	Secrets       string   `json:"secrets"`
	GeneratedKey  bool     `json:"generated_key"`
	DryRun        bool     `json:"dry_run"`
}

type fileTarget interface {
	Read(context.Context, string) ([]byte, bool, error)
	Write(context.Context, string, []byte, os.FileMode) error
	Remove(context.Context, string) error
}

type undo struct {
	target fileTarget
	path   string
	data   []byte
	exists bool
}

// Apply validates a generated bundle and writes it to the owner's LiteLLM
// directory, the AI account's home, and the AI secrets file. It is
// transactional for files: a failure restores every file already replaced.
func Apply(ctx context.Context, options Options) (Result, error) {
	bundle, err := readBundle(options.BundleDir)
	if err != nil {
		return Result{}, err
	}
	ownerIDs, err := lookupIDs(options.Config.OwnerUser)
	if err != nil {
		return Result{}, fmt.Errorf("owner account: %w", err)
	}
	ownerTarget := &hostTarget{uid: int(ownerIDs.User), gid: int(ownerIDs.Group), dryRun: options.DryRun}

	var aiTarget fileTarget
	var aiHome string
	if options.Guest != nil {
		aiHome = options.Guest.Config.AIHome
		if options.DryRun {
			aiTarget = dryTarget{}
		} else {
			aiTarget = &guestTarget{cfg: options.Guest.Config, provider: options.Guest.Provider, lima: options.Guest.Lima}
		}
	} else {
		aiHome = options.Config.AIHome
		aiIDs, err := lookupIDs(options.Config.AIUser)
		if err != nil {
			return Result{}, fmt.Errorf("AI account: %w", err)
		}
		aiTarget = &hostTarget{uid: int(aiIDs.User), gid: int(aiIDs.Group), dryRun: options.DryRun}
	}

	gatewayDir := filepath.Join(options.Config.OwnerHome, ".config", "ai-sandbox", "litellm")
	gatewayConfigPath := filepath.Join(gatewayDir, "config.yaml")
	gatewayEnvPath := filepath.Join(gatewayDir, "env")
	secretsPath := filepath.Join(aiHome, ".secrets", "env")

	result := Result{
		GatewayConfig: gatewayConfigPath,
		GatewayEnv:    gatewayEnvPath,
		Secrets:       secretsPath,
		DryRun:        options.DryRun,
	}

	oldOwnerEnv, _, err := ownerTarget.Read(ctx, gatewayEnvPath)
	if err != nil {
		return Result{}, fmt.Errorf("read gateway environment: %w", err)
	}
	oldSecrets, _, err := aiTarget.Read(ctx, secretsPath)
	if err != nil {
		return Result{}, fmt.Errorf("read AI secrets: %w", err)
	}

	gatewayKey, generated := chooseGatewayKey(oldOwnerEnv, oldSecrets)
	result.GeneratedKey = generated
	ownerEnv := mergeEnv(oldOwnerEnv, map[string]string{"LITELLM_MASTER_KEY": gatewayKey})
	secrets := mergeEnv(oldSecrets, secretUpdates(bundle[bundleSecrets], gatewayKey))

	var undos []undo
	rollback := func() {
		for index := len(undos) - 1; index >= 0; index-- {
			item := undos[index]
			if item.exists {
				_ = item.target.Write(ctx, item.path, item.data, 0o600)
			} else {
				_ = item.target.Remove(ctx, item.path)
			}
		}
	}
	write := func(target fileTarget, path string, data []byte, mode os.FileMode) error {
		old, exists, err := target.Read(ctx, path)
		if err != nil {
			return err
		}
		if err := target.Write(ctx, path, data, mode); err != nil {
			return err
		}
		undos = append(undos, undo{target: target, path: path, data: old, exists: exists})
		return nil
	}

	fail := func(what string, err error) (Result, error) {
		rollback()
		return Result{}, fmt.Errorf("%s: %w", what, err)
	}

	if err := write(ownerTarget, gatewayConfigPath, bundle[bundleGatewayConfig], 0o600); err != nil {
		return fail("install LiteLLM config", err)
	}
	result.Applied = append(result.Applied, gatewayConfigPath)
	if err := write(ownerTarget, gatewayEnvPath, ownerEnv, 0o600); err != nil {
		return fail("install LiteLLM environment", err)
	}
	result.Applied = append(result.Applied, gatewayEnvPath)

	for rel, data := range bundle {
		if !strings.HasPrefix(rel, bundleHomePrefix) {
			continue
		}
		relative := strings.TrimPrefix(rel, bundleHomePrefix)
		destination := filepath.Join(aiHome, filepath.FromSlash(relative))
		if !within(aiHome, destination) {
			return fail("install AI config", fmt.Errorf("destination escapes AI home: %s", destination))
		}
		if err := write(aiTarget, destination, data, 0o600); err != nil {
			return fail("install "+relative, err)
		}
		result.Applied = append(result.Applied, destination)
	}
	if err := write(aiTarget, secretsPath, secrets, 0o600); err != nil {
		return fail("install AI secrets", err)
	}
	result.Applied = append(result.Applied, secretsPath)

	sort.Strings(result.Applied)
	return result, nil
}

func readBundle(dir string) (map[string][]byte, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, fmt.Errorf("read bundle: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("bundle must be a real directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("bundle directory must not be group/other writable")
	}
	files := make(map[string][]byte, len(bundleFiles))
	for rel := range bundleFiles {
		path := filepath.Join(abs, filepath.FromSlash(rel))
		file, err := fsx.SafeOpenRegular(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", rel, err)
		}
		stat, statErr := file.Stat()
		if statErr != nil {
			file.Close()
			return nil, statErr
		}
		perm := stat.Mode().Perm()
		if perm&0o022 != 0 {
			file.Close()
			return nil, fmt.Errorf("%s must not be group/other writable", rel)
		}
		if rel == bundleGatewayConfig && perm&0o077 != 0 {
			file.Close()
			return nil, errors.New("litellm/config.yaml must be mode 0600 because it contains the upstream key")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxBundleFile+1))
		closeErr := file.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(data) > maxBundleFile {
			return nil, fmt.Errorf("%s exceeds %d bytes", rel, maxBundleFile)
		}
		files[rel] = data
	}
	if _, ok := files[bundleGatewayConfig]; !ok {
		return nil, errors.New("bundle is missing litellm/config.yaml")
	}
	return files, nil
}

func chooseGatewayKey(ownerEnv, secrets []byte) (string, bool) {
	existing := parseEnv(ownerEnv)
	if key := existing["LITELLM_MASTER_KEY"]; key != "" {
		return key, false
	}
	existing = parseEnv(secrets)
	if key := existing["LITELLM_API_KEY"]; key != "" {
		return key, false
	}
	if key := existing["LITTLE_LLM_API_KEY"]; key != "" {
		return key, false
	}
	return "sk-" + randomHex(24), true
}

func secretUpdates(template []byte, key string) map[string]string {
	updates := map[string]string{
		"LITELLM_MASTER_KEY": key,
		"LITELLM_API_KEY":    key,
	}
	for _, name := range envKeys(template) {
		switch name {
		case "LITELLM_MASTER_KEY", "LITELLM_API_KEY", "LITTLE_LLM_API_KEY", "ANTHROPIC_AUTH_TOKEN":
			updates[name] = key
		}
	}
	return updates
}

func envKeys(data []byte) []string {
	keys := make([]string, 0, 4)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, _, ok := strings.Cut(line, "=")
		if ok {
			keys = append(keys, strings.TrimSpace(key))
		}
	}
	return keys
}

func parseEnv(data []byte) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		values[strings.TrimSpace(key)] = value
	}
	return values
}

// mergeEnv updates existing KEY=VALUE lines while preserving comments and
// unrelated keys, then appends keys that were not present.
func mergeEnv(data []byte, updates map[string]string) []byte {
	var builder strings.Builder
	seen := make(map[string]bool, len(updates))
	text := strings.TrimRight(string(data), "\n")
	if text != "" {
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			probe := strings.TrimPrefix(trimmed, "export ")
			key, _, ok := strings.Cut(probe, "=")
			if ok {
				name := strings.TrimSpace(key)
				if value, wanted := updates[name]; wanted {
					builder.WriteString(name)
					builder.WriteString("=")
					builder.WriteString(shellQuote(value))
					builder.WriteString("\n")
					seen[name] = true
					continue
				}
			}
			builder.WriteString(line)
			builder.WriteString("\n")
		}
	}
	names := make([]string, 0, len(updates))
	for name := range updates {
		if !seen[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		builder.WriteString(name)
		builder.WriteString("=")
		builder.WriteString(shellQuote(updates[name]))
		builder.WriteString("\n")
	}
	return []byte(builder.String())
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	if strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') &&
			!(r >= '0' && r <= '9') && !strings.ContainsRune("._:/@+-", r)
	}) < 0 {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func lookupIDs(name string) (users.UID, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return users.UID{}, err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return users.UID{}, err
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		return users.UID{}, err
	}
	ids := users.UID{User: uint32(uid), Group: uint32(gid)}
	if err := users.ValidateIDs(ids); err != nil {
		return users.UID{}, err
	}
	return ids, nil
}

func randomHex(bytesCount int) string {
	buffer := make([]byte, bytesCount)
	if _, err := rand.Read(buffer); err != nil {
		panic("sandboxctl: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(buffer)
}

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type hostTarget struct {
	uid    int
	gid    int
	dryRun bool
}

func (t *hostTarget) Read(_ context.Context, path string) ([]byte, bool, error) {
	file, err := fsx.SafeOpenRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBundleFile+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxBundleFile {
		return nil, false, fmt.Errorf("%s exceeds %d bytes", path, maxBundleFile)
	}
	return data, true, nil
}

func (t *hostTarget) Write(_ context.Context, path string, data []byte, mode os.FileMode) error {
	if t.dryRun {
		return nil
	}
	parent := filepath.Dir(path)
	if err := ensureOwnedDir(parent, t.uid, t.gid, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.CreateTemp(parent, ".sandboxctl-apply-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if err := file.Chown(t.uid, t.gid); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

func (t *hostTarget) Remove(_ context.Context, path string) error {
	if t.dryRun {
		return nil
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func ensureOwnedDir(path string, uid, gid int, mode os.FileMode) error {
	var created []string
	current := path
	for {
		info, err := os.Lstat(current)
		if err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s is not a real directory", current)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		created = append(created, current)
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	for index := len(created) - 1; index >= 0; index-- {
		if err := os.Mkdir(created[index], mode); err != nil {
			return err
		}
		if err := os.Chown(created[index], uid, gid); err != nil {
			return err
		}
	}
	if err := os.Chown(path, uid, gid); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Chmod(path, mode); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

type dryTarget struct{}

func (dryTarget) Read(context.Context, string) ([]byte, bool, error)       { return nil, false, nil }
func (dryTarget) Write(context.Context, string, []byte, os.FileMode) error { return nil }
func (dryTarget) Remove(context.Context, string) error                     { return nil }

type guestTarget struct {
	cfg      config.Config
	provider vm.Provider
	lima     vm.Config
}

func (t *guestTarget) Read(ctx context.Context, path string) ([]byte, bool, error) {
	result, err := t.run(ctx, "/usr/bin/test", "-e", path)
	if err != nil {
		if result.ExitCode == 1 {
			return nil, false, nil
		}
		return nil, false, err
	}
	if result, err := t.run(ctx, "/usr/bin/test", "-L", path); err == nil {
		_ = result
		return nil, false, fmt.Errorf("%s must not be a symbolic link", path)
	}
	result, err = t.run(ctx, "/usr/bin/cat", path)
	if err != nil {
		return nil, false, err
	}
	if len(result.Stdout) > maxBundleFile {
		return nil, false, fmt.Errorf("%s exceeds %d bytes", path, maxBundleFile)
	}
	return []byte(result.Stdout), true, nil
}

func (t *guestTarget) Write(ctx context.Context, path string, data []byte, mode os.FileMode) error {
	parent := filepath.Dir(path)
	if err := t.ensureDir(ctx, parent); err != nil {
		return err
	}
	// Stage into the destination directory and rename over the target so a
	// symlink planted at the final path is replaced, never followed.
	source := "/tmp/sandboxctl-apply-" + randomHex(8)
	staged := filepath.Join(parent, ".sandboxctl-apply-"+randomHex(8))
	if _, err := t.run(ctx, "/usr/bin/install", "-m", "0600", "/dev/null", source); err != nil {
		return fmt.Errorf("stage %s: %w", path, err)
	}
	defer func() {
		_, _ = t.run(context.Background(), "/usr/bin/rm", "-f", source, staged)
	}()
	if _, err := t.provider.Output(ctx, t.lima, vm.ShellOptions{
		Dir: "/", Argv: []string{"/usr/bin/sudo", "/usr/bin/tee", source},
		Stdin: bytes.NewReader(data), Stdout: io.Discard,
	}); err != nil {
		return fmt.Errorf("stage %s: %w", path, err)
	}
	if _, err := t.run(ctx, "/usr/bin/install", "-m", fmt.Sprintf("%04o", mode.Perm()),
		"-o", t.cfg.AIUser, "-g", t.cfg.AIUser, source, staged); err != nil {
		return err
	}
	_, err := t.run(ctx, "/usr/bin/mv", "-f", staged, path)
	return err
}

func (t *guestTarget) Remove(ctx context.Context, path string) error {
	result, err := t.run(ctx, "/usr/bin/rm", "-f", path)
	if err != nil {
		return err
	}
	_ = result
	return nil
}

func (t *guestTarget) ensureDir(ctx context.Context, path string) error {
	if !within(t.cfg.AIHome, path) && path != t.cfg.AIHome {
		return fmt.Errorf("guest directory escapes AI home: %s", path)
	}
	relative, err := filepath.Rel(t.cfg.AIHome, path)
	if err != nil {
		return err
	}
	current := t.cfg.AIHome
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		current = filepath.Join(current, part)
		if result, err := t.run(ctx, "/usr/bin/test", "-d", current); err == nil {
			_ = result
			if _, linkErr := t.run(ctx, "/usr/bin/test", "-L", current); linkErr == nil {
				return fmt.Errorf("%s must not be a symbolic link", current)
			}
			continue
		}
		if _, err := t.run(ctx, "/usr/bin/install", "-d", "-m", "0700",
			"-o", t.cfg.AIUser, "-g", t.cfg.AIUser, current); err != nil {
			return err
		}
	}
	return nil
}

func (t *guestTarget) run(ctx context.Context, argv ...string) (runner.Result, error) {
	full := make([]string, 0, len(argv)+1)
	full = append(full, "/usr/bin/sudo")
	full = append(full, argv...)
	return t.provider.Output(ctx, t.lima, vm.ShellOptions{Dir: "/", Argv: full})
}
