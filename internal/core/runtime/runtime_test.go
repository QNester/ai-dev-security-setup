package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/config"
)

func TestCandidatePathRejectsTraversal(t *testing.T) {
	if _, err := CandidatePath("/opt/ai-tools/runtime", "../bin"); err == nil {
		t.Fatal("traversal was accepted")
	}
	if _, err := CandidatePath("relative", ".local/bin/claude"); err == nil {
		t.Fatal("relative root was accepted")
	}
	got, err := CandidatePath("/opt/ai-tools/runtime", ".local/bin/claude")
	if err != nil {
		t.Fatal(err)
	}
	if got != "/opt/ai-tools/runtime/.local/bin/claude" {
		t.Fatalf("got %q", got)
	}
}

func TestInstallerEnvironmentCannotSeeOwnerHome(t *testing.T) {
	cfg := config.Default("linux", "alice", "/home/alice")
	env := strings.Join(InstallerEnv(cfg, "/opt/ai-tools/runtime", "/opt/ai-tools/node"), "\n")
	if strings.Contains(env, "/home/alice") {
		t.Fatalf("installer environment leaked owner home: %s", env)
	}
	if !strings.Contains(env, "HOME=/opt/ai-tools/runtime") {
		t.Fatalf("installer HOME is wrong: %s", env)
	}
	if !strings.Contains(env, "PI_TELEMETRY=0") {
		t.Fatalf("installer telemetry is not disabled: %s", env)
	}
	if !strings.Contains(env, "CODEX_NON_INTERACTIVE=1") {
		t.Fatalf("Codex non-interactive mode is not set: %s", env)
	}
}

func TestInstallerForRejectsUnknownCLI(t *testing.T) {
	if _, err := InstallerFor("unknown"); err == nil {
		t.Fatal("unknown CLI was accepted")
	}
}

func TestPiUsesManagedInstallLayout(t *testing.T) {
	paths := CandidatePaths("pi")
	if len(paths) == 0 || paths[0] != ".pi/agent/bin/pi" {
		t.Fatalf("unexpected Pi candidates: %v", paths)
	}
	installer, err := InstallerFor("pi")
	if err != nil {
		t.Fatal(err)
	}
	if installer.URL != "https://pi.dev/install.sh" || installer.Shell != "/bin/sh" {
		t.Fatalf("unexpected Pi installer: %+v", installer)
	}
}

func TestCodexUsesStandaloneLayout(t *testing.T) {
	paths := CandidatePaths("codex")
	if len(paths) != 1 || paths[0] != ".local/bin/codex" {
		t.Fatalf("unexpected Codex candidates: %v", paths)
	}
	installer, err := InstallerFor("codex")
	if err != nil {
		t.Fatal(err)
	}
	if installer.URL != "https://chatgpt.com/codex/install.sh" || installer.Shell != "/bin/sh" {
		t.Fatalf("unexpected Codex installer: %+v", installer)
	}
}

func TestSecretNamesRemoveCodexAuthButKeepPackages(t *testing.T) {
	var auth, codexDir bool
	for _, name := range SecretNames() {
		if name == ".codex/auth.json" {
			auth = true
		}
		if name == ".codex" {
			codexDir = true
		}
	}
	if !auth {
		t.Fatal("Codex auth.json is not excluded from the sealed runtime")
	}
	if codexDir {
		t.Fatal("Codex packages directory must be preserved in the sealed runtime")
	}
}

func TestRemoveSecretsKeepsCodexPackagesAndRejectsSymlinkParent(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".codex", "packages", "standalone"), 0o755); err != nil {
		t.Fatal(err)
	}
	auth := filepath.Join(root, ".codex", "auth.json")
	if err := os.WriteFile(auth, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSecrets(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(auth); !os.IsNotExist(err) {
		t.Fatalf("Codex auth.json was not removed (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(root, ".codex", "packages", "standalone")); err != nil {
		t.Fatalf("Codex packages directory was removed: %v", err)
	}

	outside := t.TempDir()
	target := filepath.Join(outside, "auth.json")
	if err := os.WriteFile(target, []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(linked, ".codex")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSecrets(linked); err == nil {
		t.Fatal("symlinked Codex parent was accepted")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("symlink traversal removed a file outside staging: %v", err)
	}
}

func TestSandboxEnvDisablesPiUpdateAndTelemetry(t *testing.T) {
	cfg := config.Default("linux", "alice", "/home/alice")
	env := SandboxEnv(cfg)
	if env["PI_SKIP_VERSION_CHECK"] != "1" {
		t.Fatalf("Pi version check is not disabled: %v", env)
	}
	if env["PI_TELEMETRY"] != "0" {
		t.Fatalf("Pi telemetry is not disabled: %v", env)
	}
}

func TestWritableRootsIncludeAgentLocations(t *testing.T) {
	cfg := config.Default("linux", "alice", "/home/alice")
	roots := strings.Join(WritableRoots(cfg), ",")
	for _, path := range []string{cfg.AIHome, cfg.SharedDir, cfg.SharedSource, cfg.TmpRoot} {
		if !strings.Contains(roots, path) {
			t.Fatalf("missing writable root %s", path)
		}
	}
}
