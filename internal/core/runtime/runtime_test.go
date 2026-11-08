package runtime

import (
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
