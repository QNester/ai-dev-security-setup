package configgen

import (
	"encoding/json"
	"strings"
	"testing"
)

func testSpec(tools ...string) Spec {
	return Spec{
		Tools:         tools,
		GatewayURL:    "http://127.0.0.1:4000/v1",
		UpstreamBase:  "https://api.example.com/v1",
		Provider:      "gateway",
		GatewayKeyEnv: "LITELLM_API_KEY",
		APIKey:        "sk-original-upstream",
		Models: []Model{
			{Alias: "sonnet", Upstream: "anthropic/claude-sonnet-4-5"},
			{Alias: "haiku", Upstream: "anthropic/claude-haiku-4-5"},
		},
		ContextWindow: 200000,
		MaxOutput:     32000,
	}
}

func TestGenerateAllTools(t *testing.T) {
	spec := testSpec("all")
	bundle, err := Generate(spec)
	if err != nil {
		t.Fatal(err)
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
		if _, ok := bundle.Files[path]; !ok {
			t.Fatalf("missing generated file %s", path)
		}
	}

	litellm := string(bundle.Files["litellm/config.yaml"])
	for _, want := range []string{
		`api_key: "sk-original-upstream"`,
		`model: "anthropic/claude-sonnet-4-5"`,
		`api_base: "https://api.example.com/v1"`,
		`model_name: "sonnet"`,
	} {
		if !strings.Contains(litellm, want) {
			t.Fatalf("litellm config missing %q:\n%s", want, litellm)
		}
	}
	if strings.Contains(string(bundle.Files["secrets.env.example"]), "sk-original-upstream") {
		t.Fatal("secrets example contains the original upstream key")
	}

	var claude map[string]any
	if err := json.Unmarshal(bundle.Files["home/.claude/settings.json"], &claude); err != nil {
		t.Fatal(err)
	}
	env, _ := claude["env"].(map[string]any)
	if env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:4000" {
		t.Fatalf("unexpected Claude base URL: %v", env)
	}
	if env["ANTHROPIC_MODEL"] != "sonnet" || env["ANTHROPIC_SMALL_FAST_MODEL"] != "sonnet" {
		t.Fatalf("unexpected Claude models: %v", env)
	}
	if strings.Contains(string(bundle.Files["home/.claude/settings.json"]), "sk-original-upstream") {
		t.Fatal("Claude config contains the original upstream key")
	}

	kimi := string(bundle.Files["home/.kimi-code/config.toml"])
	for _, want := range []string{
		`default_model = "sonnet"`,
		`[providers."gateway"]`,
		`type = "openai"`,
		`api_key_env = "LITELLM_API_KEY"`,
		`max_context_size = 200000`,
	} {
		if !strings.Contains(kimi, want) {
			t.Fatalf("Kimi config missing %q:\n%s", want, kimi)
		}
	}

	var pi map[string]any
	if err := json.Unmarshal(bundle.Files["home/.pi/agent/models.json"], &pi); err != nil {
		t.Fatal(err)
	}
	providers, _ := pi["providers"].(map[string]any)
	provider, _ := providers["gateway"].(map[string]any)
	if provider["baseUrl"] != "http://127.0.0.1:4000/v1" ||
		provider["api"] != "openai-completions" ||
		provider["apiKey"] != "$LITELLM_API_KEY" {
		t.Fatalf("unexpected Pi provider: %v", provider)
	}
	var piSettings map[string]any
	if err := json.Unmarshal(bundle.Files["home/.pi/agent/settings.json"], &piSettings); err != nil {
		t.Fatal(err)
	}
	if piSettings["defaultProvider"] != "gateway" || piSettings["defaultModel"] != "sonnet" {
		t.Fatalf("unexpected Pi settings: %v", piSettings)
	}

	var openCode map[string]any
	if err := json.Unmarshal(bundle.Files["home/.config/opencode/opencode.json"], &openCode); err != nil {
		t.Fatal(err)
	}
	if openCode["model"] != "gateway/sonnet" {
		t.Fatalf("unexpected OpenCode model: %v", openCode["model"])
	}

	codex := string(bundle.Files["home/.codex/config.toml"])
	for _, want := range []string{
		`model = "sonnet"`,
		`model_provider = "gateway"`,
		`model_context_window = 200000`,
		`check_for_update_on_startup = false`,
		`[model_providers."gateway"]`,
		`name = "gateway"`,
		`base_url = "http://127.0.0.1:4000/v1"`,
		`env_key = "LITELLM_API_KEY"`,
		`wire_api = "responses"`,
		"[analytics]\nenabled = false",
		"[feedback]\nenabled = false",
	} {
		if !strings.Contains(codex, want) {
			t.Fatalf("Codex config missing %q:\n%s", want, codex)
		}
	}
	for _, unwanted := range []string{"sk-original-upstream", "model_max_output_tokens"} {
		if strings.Contains(codex, unwanted) {
			t.Fatalf("Codex config unexpectedly contains %q:\n%s", unwanted, codex)
		}
	}
}

func TestParseModel(t *testing.T) {
	model, err := ParseModel("anthropic/claude-sonnet-4-5")
	if err != nil {
		t.Fatal(err)
	}
	if model.Alias != "claude-sonnet-4-5" || model.Upstream != "anthropic/claude-sonnet-4-5" {
		t.Fatalf("model=%+v", model)
	}
	model, err = ParseModel("sonnet=anthropic/claude-sonnet-4-5")
	if err != nil {
		t.Fatal(err)
	}
	if model.Alias != "sonnet" {
		t.Fatalf("alias=%q", model.Alias)
	}
	if _, err := ParseModel("anthropic/claude with space"); err == nil {
		t.Fatal("model with whitespace was accepted")
	}
}

func TestClaudeRejectsOpenAIProtocol(t *testing.T) {
	spec := testSpec("claude")
	spec.Protocol = ProtocolOpenAI
	if _, err := Generate(spec); err == nil || !strings.Contains(err.Error(), "Anthropic") {
		t.Fatalf("Claude with OpenAI protocol was accepted: %v", err)
	}
}

func TestCodexUsesResponsesProtocol(t *testing.T) {
	for _, protocol := range []string{"", ProtocolOpenAIResponses} {
		spec := testSpec("codex")
		spec.Protocol = protocol
		bundle, err := Generate(spec)
		if err != nil {
			t.Fatalf("protocol %q: %v", protocol, err)
		}
		codex := string(bundle.Files["home/.codex/config.toml"])
		if !strings.Contains(codex, `wire_api = "responses"`) {
			t.Fatalf("protocol %q: Codex config does not use Responses:\n%s", protocol, codex)
		}
	}
}

func TestCodexRejectsNonResponsesProtocol(t *testing.T) {
	for _, protocol := range []string{ProtocolOpenAI, ProtocolAnthropic} {
		spec := testSpec("codex")
		spec.Protocol = protocol
		if _, err := Generate(spec); err == nil || !strings.Contains(err.Error(), "Responses") {
			t.Fatalf("Codex with protocol %q was accepted: %v", protocol, err)
		}
	}
}

func TestCodexRejectsReservedProvider(t *testing.T) {
	for _, provider := range []string{
		"amazon-bedrock", "amazon-bedrock-runtime", "gcp", "openai", "ollama", "lmstudio",
	} {
		spec := testSpec("codex")
		spec.Provider = provider
		if _, err := Generate(spec); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("Codex provider %q was accepted: %v", provider, err)
		}
	}
	spec := testSpec("pi")
	spec.Provider = "openai"
	if _, err := Generate(spec); err != nil {
		t.Fatalf("non-Codex generation rejected a Codex-reserved provider: %v", err)
	}
}

func TestGenerateAllUsesAnthropicForClaude(t *testing.T) {
	spec := testSpec("all")
	spec.Protocol = ProtocolOpenAI
	bundle, err := Generate(spec)
	if err != nil {
		t.Fatalf("all-tool generation with an OpenAI protocol failed: %v", err)
	}
	if !strings.Contains(string(bundle.Files["home/.claude/settings.json"]), `"ANTHROPIC_BASE_URL"`) {
		t.Fatal("Claude config was not generated")
	}
	if !strings.Contains(string(bundle.Files["home/.codex/config.toml"]), `wire_api = "responses"`) {
		t.Fatal("Codex config was not adapted to Responses")
	}
}

func TestGenerateRejectsInsecureGateway(t *testing.T) {
	spec := testSpec("pi")
	spec.GatewayURL = "http://gateway.example.com/v1"
	if _, err := Generate(spec); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("insecure gateway was accepted: %v", err)
	}
	spec.AllowInsecureHTTP = true
	if _, err := Generate(spec); err != nil {
		t.Fatalf("explicit insecure gateway was rejected: %v", err)
	}
}

func TestGenerateRejectsDuplicateAlias(t *testing.T) {
	spec := testSpec("pi")
	spec.Models = []Model{
		{Alias: "same", Upstream: "anthropic/one"},
		{Alias: "same", Upstream: "anthropic/two"},
	}
	if _, err := Generate(spec); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate alias was accepted: %v", err)
	}
}

func TestAnthropicGatewayOverride(t *testing.T) {
	spec := testSpec("claude")
	spec.AnthropicGatewayURL = "https://claude-gateway.example.com"
	bundle, err := Generate(spec)
	if err != nil {
		t.Fatal(err)
	}
	var claude map[string]any
	if err := json.Unmarshal(bundle.Files["home/.claude/settings.json"], &claude); err != nil {
		t.Fatal(err)
	}
	env, _ := claude["env"].(map[string]any)
	if env["ANTHROPIC_BASE_URL"] != "https://claude-gateway.example.com" {
		t.Fatalf("base URL=%v", env["ANTHROPIC_BASE_URL"])
	}
}
