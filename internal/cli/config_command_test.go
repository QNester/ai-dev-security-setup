package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigGenerateWritesBundle(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "bundle")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	app, stdout, stderr := testApp()
	code := app.Run(context.Background(), "sandboxctl", []string{
		"config", "generate",
		"--tool", "all",
		"--model", "sonnet=anthropic/claude-sonnet-4-5",
		"--model", "haiku=anthropic/claude-haiku-4-5",
		"--api-key", "sk-original-upstream",
		"--gateway", "http://127.0.0.1:4000/v1",
		"--context-window", "200000",
		"--output", out,
	})
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "sk-original-upstream") {
		t.Fatal("stdout leaked the original upstream API key")
	}
	for _, path := range []string{
		"litellm/config.yaml",
		"secrets.env.example",
		"home/.claude/settings.json",
		"home/.kimi-code/config.toml",
		"home/.pi/agent/models.json",
		"home/.pi/agent/settings.json",
		"home/.config/opencode/opencode.json",
		"home/.config/opencode/ai-sandbox-litellm.json",
	} {
		full := filepath.Join(out, filepath.FromSlash(path))
		data, err := os.ReadFile(full)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		info, err := os.Stat(full)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o", path, info.Mode().Perm())
		}
		if path == "litellm/config.yaml" && !strings.Contains(string(data), "sk-original-upstream") {
			t.Fatal("LiteLLM config does not contain the original upstream key")
		}
		if path == "secrets.env.example" && strings.Contains(string(data), "sk-original-upstream") {
			t.Fatal("secrets example contains the original upstream key")
		}
	}
}

func TestConfigGenerateRequiresAPIKey(t *testing.T) {
	app, _, stderr := testApp()
	code := app.Run(context.Background(), "sandboxctl", []string{
		"config", "generate",
		"--tool", "pi",
		"--model", "anthropic/claude-sonnet-4-5",
		"--output", "-",
		"--json",
	})
	if code != ExitUsage {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
}

func TestConfigGenerateClaudeRejectsOpenAIProtocol(t *testing.T) {
	app, _, _ := testApp()
	code := app.Run(context.Background(), "sandboxctl", []string{
		"config", "generate",
		"--tool", "claude",
		"--model", "anthropic/claude-sonnet-4-5",
		"--api-key", "sk-original-upstream",
		"--protocol", "openai",
		"--output", "-",
	})
	if code != ExitUsage {
		t.Fatalf("code=%d", code)
	}
}
