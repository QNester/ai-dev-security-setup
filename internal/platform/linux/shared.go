package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/core/services"
	"github.com/QNester/ai-dev-security-setup/internal/core/shared"
	"github.com/QNester/ai-dev-security-setup/internal/core/users"
	"github.com/QNester/ai-dev-security-setup/internal/fsx"
)

type ACL struct{ Deps Deps }

func (a ACL) DenyOwner(ctx context.Context, cfg config.Config) error {
	if cfg.SharedMode == config.SharedModeMounted {
		// The mounted VM tree already lives outside the AI home. Its parent is
		// root-managed and not traversable by the AI user before the alias is
		// mounted, so no POSIX ACL entries are required or supported.
		return nil
	}
	if err := requireRealPath(cfg.OwnerHome); err != nil {
		return fmt.Errorf("owner home: %w", err)
	}
	if _, err := a.Deps.run(ctx, "setfacl", "-m", shared.OwnerHomeDeny(cfg), cfg.OwnerHome); err != nil {
		return fmt.Errorf("deny AI access to owner home: %w", err)
	}
	return nil
}

func (a ACL) RevokeOwnerDeny(ctx context.Context, cfg config.Config) error {
	if cfg.SharedMode == config.SharedModeMounted {
		return nil
	}
	_, _ = a.Deps.run(ctx, "setfacl", "-x", shared.OwnerHomeDeny(cfg), cfg.OwnerHome)
	return nil
}

func (a ACL) GrantShared(ctx context.Context, cfg config.Config) error {
	if cfg.SharedMode == config.SharedModeMounted {
		ownerUID, _, ok := fileOwnerIDs(cfg.SharedDir)
		if !ok {
			return fmt.Errorf("inspect mounted shared-tree ownership")
		}
		ids, err := a.Deps.LookupIDs(cfg)
		if err != nil {
			return err
		}
		if ownerUID == int(ids.User) {
			err = a.ensureAlias(ctx, cfg)
		} else {
			err = a.ensureBindfsAlias(ctx, cfg, ids)
		}
		if err != nil {
			return err
		}
		return a.verifyMounted(ctx, cfg)
	}
	if err := requireRealPath(cfg.SharedDir); err != nil {
		return fmt.Errorf("shared tree: %w", err)
	}
	info, err := os.Lstat(cfg.SharedDir)
	if err != nil {
		return fmt.Errorf("inspect shared tree: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("shared tree must be a real directory")
	}
	if err := a.DenyOwner(ctx, cfg); err != nil {
		return err
	}
	access := strings.Join(shared.AccessEntries(cfg), ",")
	defaults := strings.Join(shared.DefaultEntries(cfg), ",")
	err = filepath.WalkDir(cfg.SharedDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return fmt.Errorf("shared tree contains unsupported file type: %s", path)
		}
		if _, err := a.Deps.run(ctx, "chgrp", users.SharedGroup, path); err != nil {
			return fmt.Errorf("set shared group on %s: %w", path, err)
		}
		if _, err := a.Deps.run(ctx, "setfacl", "-m", access, path); err != nil {
			return fmt.Errorf("set access ACL on %s: %w", path, err)
		}
		if entry.IsDir() {
			if _, err := a.Deps.run(ctx, "setfacl", "-d", "-m", defaults, path); err != nil {
				return fmt.Errorf("set default ACL on %s: %w", path, err)
			}
			if _, err := a.Deps.run(ctx, "chmod", "g+s", path); err != nil {
				return fmt.Errorf("set group inheritance on %s: %w", path, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return a.ensureAlias(ctx, cfg)
}

func (a ACL) prepareAliasDir(ctx context.Context, cfg config.Config) error {
	if _, err := os.Lstat(cfg.SharedSource); err == nil {
		info, _ := os.Lstat(cfg.SharedSource)
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("shared alias %s must be a real directory", cfg.SharedSource)
		}
	} else if !isNotExist(err) {
		return err
	}
	if parent := filepath.Dir(cfg.SharedSource); parent != "/" {
		if info, err := os.Lstat(parent); err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("shared alias parent must be a real directory")
			}
		} else if !isNotExist(err) {
			return err
		}
	}
	// The alias may already be a bind/bindfs mount. Its root belongs to the
	// source filesystem, where chmod is not ours to perform.
	if a.Deps.ok(ctx, "findmnt", "-M", cfg.SharedSource) {
		return nil
	}
	if err := os.MkdirAll(cfg.SharedSource, 0o750); err != nil {
		return fmt.Errorf("create shared alias: %w", err)
	}
	if err := os.Chmod(cfg.SharedSource, 0o750); err != nil {
		return fmt.Errorf("secure shared alias: %w", err)
	}
	return nil
}

func (a ACL) ensureAlias(ctx context.Context, cfg config.Config) error {
	if err := a.prepareAliasDir(ctx, cfg); err != nil {
		return err
	}
	mounted := a.Deps.ok(ctx, "findmnt", "-M", cfg.SharedSource)
	if mounted {
		matches, err := sharedAliasMatches(cfg)
		if err != nil {
			return err
		}
		if !matches {
			if _, err := a.Deps.run(ctx, "umount", cfg.SharedSource); err != nil {
				return fmt.Errorf("replace stale shared alias: %w", err)
			}
			mounted = false
		}
	}
	if !mounted {
		if _, err := a.Deps.run(ctx, "mount", "--bind", cfg.SharedDir, cfg.SharedSource); err != nil {
			return fmt.Errorf("bind shared tree: %w", err)
		}
		if _, err := a.Deps.run(ctx, "mount", "-o", "remount,bind,nosuid,nodev", cfg.SharedSource); err != nil {
			return fmt.Errorf("apply alias mount options: %w", err)
		}
	}
	if err := a.updateFstab(cfg); err != nil {
		return err
	}
	options, err := a.Deps.run(ctx, "findmnt", "-n", "-M", cfg.SharedSource, "-o", "OPTIONS")
	if err != nil {
		return fmt.Errorf("inspect shared alias: %w", err)
	}
	if !strings.Contains(options.Stdout, "nosuid") || !strings.Contains(options.Stdout, "nodev") {
		return fmt.Errorf("shared alias is missing nosuid/nodev")
	}
	return nil
}

func (a ACL) ensureBindfsAlias(ctx context.Context, cfg config.Config, ids users.UID) error {
	// Stop a previous unit and remove a manually mounted stale alias before
	// systemd takes ownership of the bindfs mount.
	_, _ = a.Deps.run(ctx, "systemctl", "disable", "--now", services.SharedUnitName)
	if a.Deps.ok(ctx, "findmnt", "-M", cfg.SharedSource) {
		if _, err := a.Deps.run(ctx, "umount", cfg.SharedSource); err != nil {
			return fmt.Errorf("replace stale shared alias: %w", err)
		}
	}
	if err := a.prepareAliasDir(ctx, cfg); err != nil {
		return err
	}
	bindfs, err := a.Deps.lookPath("bindfs")
	if err != nil {
		return err
	}
	umount, err := a.Deps.lookPath("umount")
	if err != nil {
		return err
	}
	unit, err := renderTemplate("linux/ai-dev-shared-alias.service", map[string]any{
		"BindfsPath":    bindfs,
		"UmountPath":    umount,
		"AIUser":        cfg.AIUser,
		"AIGID":         ids.Group,
		"SharedDir":     cfg.SharedDir,
		"SharedSource":  cfg.SharedSource,
		"IsolationUnit": services.UnitName,
	})
	if err != nil {
		return err
	}
	if err := backupFile(services.BackupRoot, services.SharedUnitPath); err != nil {
		return err
	}
	if err := fsx.AtomicWriteFile(services.SharedUnitPath, unit, 0o644); err != nil {
		return fmt.Errorf("write shared alias unit: %w", err)
	}
	if _, err := a.Deps.run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if _, err := a.Deps.run(ctx, "systemctl", "enable", services.SharedUnitName); err != nil {
		return fmt.Errorf("enable shared alias unit: %w", err)
	}
	if _, err := a.Deps.run(ctx, "systemctl", "restart", services.SharedUnitName); err != nil {
		return fmt.Errorf("start shared alias unit: %w", err)
	}
	return nil
}

func (a ACL) updateFstab(cfg config.Config) error {
	entry := strings.Join([]string{
		cfg.SharedDir, cfg.SharedSource, "none",
		strings.Join(shared.FstabOptions(cfg), ","), "0", "0",
	}, " ")
	return a.updateFstabEntry(cfg, entry)
}

func (a ACL) updateFstabEntry(cfg config.Config, entry string) error {
	if err := backupFile(services.BackupRoot, "/etc/fstab"); err != nil {
		return err
	}
	data, err := os.ReadFile("/etc/fstab")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read /etc/fstab: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	kept := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[1] == cfg.SharedSource {
			continue
		}
		if strings.TrimSpace(line) == "" && len(kept) > 0 && kept[len(kept)-1] == "" {
			continue
		}
		kept = append(kept, line)
	}
	kept = append(kept, entry)
	content := strings.Join(kept, "\n") + "\n"
	if err := fsx.AtomicWriteFile("/etc/fstab", []byte(content), 0o644); err != nil {
		return fmt.Errorf("update /etc/fstab: %w", err)
	}
	return nil
}

func (a ACL) RevokeShared(ctx context.Context, cfg config.Config) error {
	if cfg.SharedMode == config.SharedModeMounted {
		return a.removeAlias(ctx, cfg)
	}
	var problems []error
	sharedGID := groupID(users.SharedGroup)
	if _, err := os.Stat(cfg.SharedDir); err == nil {
		_ = filepath.WalkDir(cfg.SharedDir, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			// ACL entries may already be absent after a partial installation
			// or a previous uninstall; removal is intentionally idempotent.
			_, _ = a.Deps.run(ctx, "setfacl", "-x", "u:"+cfg.AIUser, path)
			_, _ = a.Deps.run(ctx, "setfacl", "-x", "u:"+cfg.OwnerUser, path)
			_, _ = a.Deps.run(ctx, "setfacl", "-x", "g:"+users.SharedGroup, path)
			if entry.IsDir() {
				_, _ = a.Deps.run(ctx, "setfacl", "-k", path)
				if sharedGID >= 0 && fileGID(path) == sharedGID {
					_, _ = a.Deps.run(ctx, "chmod", "g-s", path)
				}
			}
			return nil
		})
	}
	_ = a.RevokeOwnerDeny(ctx, cfg)
	problems = append(problems, a.removeAlias(ctx, cfg))
	return errors.Join(problems...)
}

func (a ACL) removeAlias(ctx context.Context, cfg config.Config) error {
	var problems []error
	_, _ = a.Deps.run(ctx, "systemctl", "disable", "--now", services.SharedUnitName)
	if a.Deps.ok(ctx, "findmnt", "-M", cfg.SharedSource) {
		if _, err := a.Deps.run(ctx, "umount", cfg.SharedSource); err != nil {
			problems = append(problems, fmt.Errorf("unmount shared alias: %w", err))
		}
	}
	if err := a.removeFstab(cfg); err != nil {
		problems = append(problems, err)
	}
	if err := os.Remove(services.SharedUnitPath); err != nil && !isNotExist(err) {
		problems = append(problems, fmt.Errorf("remove shared alias unit: %w", err))
	}
	_, _ = a.Deps.run(ctx, "systemctl", "daemon-reload")
	if info, err := os.Lstat(cfg.SharedSource); err == nil {
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			if err := os.Remove(cfg.SharedSource); err != nil && !isNotExist(err) {
				problems = append(problems, fmt.Errorf("remove shared alias directory: %w", err))
			}
		}
	}
	return errors.Join(problems...)
}

func (a ACL) removeFstab(cfg config.Config) error {
	data, err := os.ReadFile("/etc/fstab")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read /etc/fstab: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[1] == cfg.SharedSource {
			continue
		}
		kept = append(kept, line)
	}
	return fsx.AtomicWriteFile("/etc/fstab", []byte(strings.Join(kept, "\n")+"\n"), 0o644)
}

func (a ACL) Verify(ctx context.Context, cfg config.Config) error {
	if cfg.SharedMode == config.SharedModeMounted {
		return a.verifyMounted(ctx, cfg)
	}
	result, err := a.Deps.run(ctx, "getfacl", "-cp", cfg.OwnerHome)
	if err != nil {
		return fmt.Errorf("inspect owner home ACL: %w", err)
	}
	wantDeny := "user:" + cfg.AIUser + ":---"
	if !strings.Contains(result.Stdout, wantDeny) {
		return fmt.Errorf("owner home does not deny %s", cfg.AIUser)
	}
	result, err = a.Deps.run(ctx, "getfacl", "-cp", cfg.SharedDir)
	if err != nil {
		return fmt.Errorf("inspect shared ACL: %w", err)
	}
	for _, line := range []string{
		"user:" + cfg.AIUser + ":rwx",
		"group:" + users.SharedGroup + ":rwx",
		"other::---",
		"default:user:" + cfg.AIUser + ":rwx",
		"default:group:" + users.SharedGroup + ":rwx",
		"default:other::---",
	} {
		if !hasLine(result.Stdout, line) {
			return fmt.Errorf("shared ACL is missing %s", line)
		}
	}
	info, err := os.Lstat(cfg.SharedDir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSetgid == 0 {
		return fmt.Errorf("shared tree root is missing setgid")
	}
	if !a.Deps.ok(ctx, "findmnt", "-M", cfg.SharedSource) {
		return fmt.Errorf("shared alias is not mounted")
	}
	options, err := a.Deps.run(ctx, "findmnt", "-n", "-M", cfg.SharedSource, "-o", "OPTIONS")
	if err != nil {
		return err
	}
	if !strings.Contains(options.Stdout, "nosuid") || !strings.Contains(options.Stdout, "nodev") {
		return fmt.Errorf("shared alias is missing nosuid/nodev")
	}
	return verifySharedAliasSource(cfg)
}

// A bind mount exposes the same directory inode on the same filesystem.
// findmnt's SOURCE column can display a device and filesystem-relative path.
func sharedAliasMatches(cfg config.Config) (bool, error) {
	sharedDir, err := os.Lstat(cfg.SharedDir)
	if err != nil {
		return false, fmt.Errorf("inspect shared directory: %w", err)
	}
	alias, err := os.Lstat(cfg.SharedSource)
	if err != nil {
		return false, fmt.Errorf("inspect shared alias: %w", err)
	}
	return sharedDir.IsDir() && alias.IsDir() && os.SameFile(sharedDir, alias), nil
}

func verifySharedAliasSource(cfg config.Config) error {
	matches, err := sharedAliasMatches(cfg)
	if err != nil {
		return err
	}
	if !matches {
		return fmt.Errorf("shared alias %s does not point to %s", cfg.SharedSource, cfg.SharedDir)
	}
	return nil
}

// verifyMounted validates the split VM flow: the macOS tree is already mounted
// by Lima, ownership is supplied by the host filesystem, and the AI account
// reaches it only through the root-managed bind alias.
func (a ACL) verifyMounted(ctx context.Context, cfg config.Config) error {
	if !a.Deps.ok(ctx, "findmnt", "-M", cfg.SharedDir) {
		return fmt.Errorf("mounted shared tree is unavailable: %s", cfg.SharedDir)
	}
	if !a.Deps.ok(ctx, "findmnt", "-M", cfg.SharedSource) {
		return fmt.Errorf("shared alias is not mounted")
	}
	fstype, err := a.Deps.run(ctx, "findmnt", "-n", "-M", cfg.SharedSource, "-o", "FSTYPE")
	if err != nil {
		return err
	}
	fuseAlias := strings.HasPrefix(strings.TrimSpace(fstype.Stdout), "fuse")
	if !fuseAlias {
		options, err := a.Deps.run(ctx, "findmnt", "-n", "-M", cfg.SharedSource, "-o", "OPTIONS")
		if err != nil {
			return err
		}
		if !strings.Contains(options.Stdout, "nosuid") || !strings.Contains(options.Stdout, "nodev") {
			return fmt.Errorf("shared alias is missing nosuid/nodev")
		}
		if err := verifySharedAliasSource(cfg); err != nil {
			return err
		}
	}
	test, err := a.Deps.lookPath("test")
	if err != nil {
		return err
	}
	for _, flag := range []string{"-r", "-w", "-x"} {
		if _, err := a.Deps.runAsAccount(ctx, cfg.AIUser, "", test, systemEnv(), []string{flag, cfg.SharedSource}); err != nil {
			return fmt.Errorf("AI account cannot access the mounted shared tree: %w", err)
		}
	}
	// The alias is the only path exposed to the sandbox before enter wraps it;
	// the owner home itself must remain untraversable.
	if _, err := a.Deps.runAsAccount(ctx, cfg.AIUser, "", test, systemEnv(), []string{"!", "-e", cfg.SharedDir}); err != nil {
		return fmt.Errorf("AI account can reach the mounted tree without the alias: %w", err)
	}
	return nil
}

func requireRealPath(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if resolved != path {
		return fmt.Errorf("must not traverse symlinks: %s resolves to %s", path, resolved)
	}
	return nil
}

func groupID(name string) int {
	group, err := user.LookupGroup(name)
	if err != nil {
		return -1
	}
	value, err := strconv.Atoi(group.Gid)
	if err != nil {
		return -1
	}
	return value
}

func fileOwnerIDs(path string) (int, int, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}

func fileGID(path string) int {
	info, err := os.Lstat(path)
	if err != nil {
		return -1
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(stat.Gid)
}

func hasLine(output, wanted string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == wanted {
			return true
		}
	}
	return false
}

func backupFile(root, source string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read backup source %s: %w", source, err)
	}
	dir := filepath.Join(root, time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	destination := filepath.Join(dir, filepath.Base(source))
	if err := os.WriteFile(destination, data, 0o600); err != nil {
		return fmt.Errorf("write backup %s: %w", destination, err)
	}
	return nil
}
