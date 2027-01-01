package cli

import (
	"bufio"
	"bytes"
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
		"home/.codex/config.toml",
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

func TestParseToolSelection(t *testing.T) {
	cases := []struct {
		input string
		want  []string
	}{
		{"pi", []string{"pi"}},
		{"1,3", []string{"claude", "pi"}},
		{"5", []string{"codex"}},
		{"6", []string{"claude", "kimi", "pi", "opencode", "codex"}},
		{"all", []string{"claude", "kimi", "pi", "opencode", "codex"}},
		{"PI, pi", []string{"pi"}},
	}
	for _, tc := range cases {
		got, err := parseToolSelection(tc.input)
		if err != nil {
			t.Fatalf("%q: %v", tc.input, err)
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("%q: got %v want %v", tc.input, got, tc.want)
		}
	}
	if _, err := parseToolSelection("0"); err == nil {
		t.Fatal("expected an error for an out-of-range index")
	}
	if _, err := parseToolSelection("unknown"); err == nil {
		t.Fatal("expected an error for an unknown CLI")
	}
}

func TestConfigPrompterCollectsModels(t *testing.T) {
	out := new(bytes.Buffer)
	p := &configPrompter{
		reader: bufio.NewReader(strings.NewReader(
			"\n" +
				"=broken\n" +
				"sonnet=anthropic/claude-sonnet-4-5\n" +
				"haiku=anthropic/claude-haiku-4-5\n" +
				"sonnet=anthropic/duplicate\n" +
				"\n")),
		out: out,
	}
	models, err := p.models()
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 2 {
		t.Fatalf("got %d models: %v", len(models), models)
	}
	if models[0].Alias != "sonnet" || models[1].Alias != "haiku" {
		t.Fatalf("unexpected models: %v", models)
	}
	if !strings.Contains(out.String(), "At least one model is required") {
		t.Fatalf("missing empty-input hint: %s", out.String())
	}
	if !strings.Contains(out.String(), "duplicate model alias") {
		t.Fatalf("missing duplicate hint: %s", out.String())
	}
}

func TestConfigPrompterToolsDefaultsToAll(t *testing.T) {
	out := new(bytes.Buffer)
	p := &configPrompter{
		reader: bufio.NewReader(strings.NewReader("\n")),
		out:    out,
	}
	tools, err := p.tools()
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != len([]string{"claude", "kimi", "pi", "opencode", "codex"}) {
		t.Fatalf("unexpected tools: %v", tools)
	}
}

func TestConfigGenerateNonTerminalStaysStrict(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	app, _, stderr := testApp()
	app.Stdin = reader
	code := app.Run(context.Background(), "sandboxctl", []string{
		"config", "generate",
		"--tool", "pi",
		"--output", "-",
	})
	if code != ExitUsage {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "at least one --model") {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestConfigApplyRequiresBundle(t *testing.T) {
	app, _, stderr := testApp()
	app.EUID = 0
	code := app.Run(context.Background(), "sandboxctl", []string{"config", "apply"})
	if code != ExitUsage {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "--bundle") {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestConfigApplyRequiresInstalledState(t *testing.T) {
	app, _, stderr := testApp()
	app.EUID = 0
	code := app.Run(context.Background(), "sandboxctl", []string{
		"config", "apply", "--bundle", t.TempDir(),
	})
	if code != ExitFailure {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "installed sandbox") {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestGatewayRequiresSubcommand(t *testing.T) {
	app, _, stderr := testApp()
	code := app.Run(context.Background(), "sandboxctl", []string{"gateway"})
	if code != ExitUsage {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
}

func TestConfigPrompterAPIHost(t *testing.T) {
	out := new(bytes.Buffer)
	p := &configPrompter{
		reader: bufio.NewReader(strings.NewReader(
			"not-a-url\n" +
				"http://example.com/v1\n" +
				"https://api.example.com/\n")),
		out: out,
	}
	host, err := p.apiHost(false)
	if err != nil {
		t.Fatal(err)
	}
	if host != "https://api.example.com" {
		t.Fatalf("got %q", host)
	}
	if !strings.Contains(out.String(), "HTTP(S) URL") || !strings.Contains(out.String(), "must use HTTPS") {
		t.Fatalf("missing validation hints:\n%s", out.String())
	}
}

func TestConfigPrompterAPIHostAllowsInsecure(t *testing.T) {
	p := &configPrompter{
		reader: bufio.NewReader(strings.NewReader("http://192.0.2.10:4000/v1\n")),
		out:    new(bytes.Buffer),
	}
	host, err := p.apiHost(true)
	if err != nil {
		t.Fatal(err)
	}
	if host != "http://192.0.2.10:4000/v1" {
		t.Fatalf("got %q", host)
	}
}

func TestGatewayUpBundleRequiresInstalledState(t *testing.T) {
	app, _, stderr := testApp()
	app.EUID = 0
	code := app.Run(context.Background(), "sandboxctl", []string{
		"gateway", "up", "--bundle", t.TempDir(),
	})
	if code != ExitFailure {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "installed sandbox") {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}
