package configapply

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/configgen"
)

func testOptions(t *testing.T) (Options, string, string) {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if current.Uid == "0" {
		t.Skip("config apply tests need a non-root account for ownership")
	}
	root := t.TempDir()
	bundle := filepath.Join(root, "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	generated, err := configgen.Generate(configgen.Spec{
		Tools:  []string{"pi", "codex"},
		Models: []configgen.Model{{Alias: "sonnet", Upstream: "anthropic/claude-sonnet-4-5"}},
		APIKey: "sk-original-upstream",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range generated.Paths() {
		path := filepath.Join(bundle, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, generated.Files[rel], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ownerHome := filepath.Join(root, "owner")
	aiHome := filepath.Join(root, "ai")
	if err := os.Mkdir(ownerHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(aiHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default("linux", current.Username, ownerHome)
	cfg.AIUser = current.Username
	cfg.AIHome = aiHome
	return Options{BundleDir: bundle, Config: cfg}, ownerHome, aiHome
}

func TestApplyInstallsBundleAndMergesSecrets(t *testing.T) {
	options, ownerHome, aiHome := testOptions(t)
	secretsPath := filepath.Join(aiHome, ".secrets", "env")
	if err := os.MkdirAll(filepath.Dir(secretsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("LITELLM_API_KEY=existing-key\nOTHER=keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Apply(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.GeneratedKey {
		t.Fatal("apply must reuse the key already present in AI secrets")
	}
	if len(result.Applied) < 4 {
		t.Fatalf("unexpected applied paths: %v", result.Applied)
	}
	for _, path := range []string{
		filepath.Join(ownerHome, ".config", "ai-sandbox", "litellm", "config.yaml"),
		filepath.Join(ownerHome, ".config", "ai-sandbox", "litellm", "env"),
		filepath.Join(aiHome, ".pi", "agent", "models.json"),
		filepath.Join(aiHome, ".pi", "agent", "settings.json"),
		filepath.Join(aiHome, ".codex", "config.toml"),
		secretsPath,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o", path, info.Mode().Perm())
		}
	}
	env, err := os.ReadFile(filepath.Join(ownerHome, ".config", "ai-sandbox", "litellm", "env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), "LITELLM_MASTER_KEY=existing-key") {
		t.Fatalf("gateway env did not reuse the AI key: %s", env)
	}
	secrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"LITELLM_API_KEY=existing-key", "OTHER=keep", "LITELLM_MASTER_KEY=existing-key"} {
		if !strings.Contains(string(secrets), want) {
			t.Fatalf("secrets missing %q:\n%s", want, secrets)
		}
	}
}

func TestApplyGeneratesKeyOnce(t *testing.T) {
	options, _, aiHome := testOptions(t)
	first, err := Apply(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if !first.GeneratedKey {
		t.Fatal("first apply should generate a key")
	}
	second, err := Apply(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if second.GeneratedKey {
		t.Fatal("second apply must reuse the installed key")
	}
	secrets, err := os.ReadFile(filepath.Join(aiHome, ".secrets", "env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "LITELLM_API_KEY=sk-") {
		t.Fatalf("secrets missing generated key:\n%s", secrets)
	}
}

func TestApplyRollsBackOnFailure(t *testing.T) {
	options, ownerHome, aiHome := testOptions(t)
	// A regular file where the secrets directory must be makes the final write
	// fail after every other destination has already been replaced.
	if err := os.WriteFile(filepath.Join(aiHome, ".secrets"), []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(context.Background(), options); err == nil {
		t.Fatal("expected apply to fail")
	}
	for _, path := range []string{
		filepath.Join(ownerHome, ".config", "ai-sandbox", "litellm", "config.yaml"),
		filepath.Join(ownerHome, ".config", "ai-sandbox", "litellm", "env"),
		filepath.Join(aiHome, ".pi", "agent", "models.json"),
		filepath.Join(aiHome, ".pi", "agent", "settings.json"),
		filepath.Join(aiHome, ".codex", "config.toml"),
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("rollback left %s behind (err=%v)", path, err)
		}
	}
}

func TestApplyDryRunWritesNothing(t *testing.T) {
	options, ownerHome, aiHome := testOptions(t)
	options.DryRun = true
	result, err := Apply(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if !result.DryRun || len(result.Applied) == 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	for _, path := range []string{
		filepath.Join(ownerHome, ".config", "ai-sandbox", "litellm", "config.yaml"),
		filepath.Join(aiHome, ".pi", "agent", "models.json"),
		filepath.Join(aiHome, ".codex", "config.toml"),
		filepath.Join(aiHome, ".secrets", "env"),
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("dry run created %s", path)
		}
	}
}

func TestApplyRejectsWritableGatewayConfig(t *testing.T) {
	options, _, _ := testOptions(t)
	configPath := filepath.Join(options.BundleDir, "litellm", "config.yaml")
	if err := os.Chmod(configPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(context.Background(), options); err == nil {
		t.Fatal("expected a mode error for the upstream key file")
	}
}
