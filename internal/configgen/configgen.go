// Package configgen builds LiteLLM and per-installer gateway configuration.
package configgen

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/QNester/ai-dev-security-setup/internal/config"
)

// Protocol values accepted by the installer generators.
const (
	ProtocolAnthropic       = "anthropic"
	ProtocolOpenAI          = "openai"
	ProtocolOpenAIResponses = "openai-responses"
)

const (
	// DefaultGatewayURL is the default LiteLLM endpoint exposed to installers.
	DefaultGatewayURL = "http://127.0.0.1:4000/v1"
	// DefaultGatewayKeyEnv is the environment variable installer configs read.
	DefaultGatewayKeyEnv = "LITELLM_API_KEY"
	// DefaultContextWindow is used when the caller does not supply one.
	DefaultContextWindow = 200000
)

var (
	providerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	aliasPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$`)
	upstreamPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+~-]*$`)
	envPattern      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Model maps an installer-facing alias to a LiteLLM upstream model string.
type Model struct {
	Alias    string
	Upstream string
}

// Spec describes the generated LiteLLM and installer configuration.
type Spec struct {
	Tools               []string
	GatewayURL          string
	AnthropicGatewayURL string
	UpstreamBase        string
	Provider            string
	GatewayKeyEnv       string
	Protocol            string
	Models              []Model
	APIKey              string
	ContextWindow       int
	MaxOutput           int
	SmallModel          string
	AllowInsecureHTTP   bool
}

// Bundle contains generated files keyed by their relative output path.
type Bundle struct {
	Files map[string][]byte
}

// Paths returns the bundle paths in stable order.
func (b Bundle) Paths() []string {
	paths := make([]string, 0, len(b.Files))
	for path := range b.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// ParseModel accepts "UPSTREAM" or "ALIAS=UPSTREAM". Without an explicit
// alias, the last path component of the upstream model is used.
func ParseModel(value string) (Model, error) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return Model{}, errors.New("model must not be empty")
	}
	alias, upstream := "", raw
	if index := strings.Index(raw, "="); index >= 0 {
		if index == 0 || index == len(raw)-1 {
			return Model{}, fmt.Errorf("model %q must use ALIAS=UPSTREAM", raw)
		}
		alias, upstream = strings.TrimSpace(raw[:index]), strings.TrimSpace(raw[index+1:])
	}
	if upstream == "" {
		return Model{}, errors.New("upstream model must not be empty")
	}
	if !upstreamPattern.MatchString(upstream) {
		return Model{}, fmt.Errorf("invalid upstream model %q", upstream)
	}
	if alias == "" {
		parts := strings.Split(upstream, "/")
		alias = parts[len(parts)-1]
	}
	if !aliasPattern.MatchString(alias) {
		return Model{}, fmt.Errorf("invalid model alias %q; use ALIAS=UPSTREAM", alias)
	}
	return Model{Alias: alias, Upstream: upstream}, nil
}

// Generate validates the spec and renders the LiteLLM config, installer
// configs, and a secrets example.
func Generate(spec Spec) (Bundle, error) {
	normalized, err := normalize(spec)
	if err != nil {
		return Bundle{}, err
	}
	files := map[string][]byte{
		"litellm/config.yaml": litellmConfig(normalized),
		"secrets.env.example": secretsExample(normalized),
	}
	for _, tool := range normalized.Tools {
		if tool == "claude" && len(normalized.Tools) == 1 &&
			normalized.Protocol != "" && normalized.Protocol != ProtocolAnthropic {
			return Bundle{}, errors.New("only an Anthropic-compatible gateway is supported for Claude Code")
		}
		if tool == "codex" && len(normalized.Tools) == 1 &&
			normalized.Protocol != "" && normalized.Protocol != ProtocolOpenAIResponses {
			return Bundle{}, errors.New("only a Responses-compatible gateway is supported for Codex CLI")
		}
		protocol, err := protocolFor(tool, normalized.Protocol)
		if err != nil {
			return Bundle{}, err
		}
		switch tool {
		case "claude":
			files["home/.claude/settings.json"] = claudeSettings(normalized)
		case "kimi":
			files["home/.kimi-code/config.toml"] = kimiConfig(normalized, protocol)
		case "pi":
			models, settings := piConfig(normalized, protocol)
			files["home/.pi/agent/models.json"] = models
			files["home/.pi/agent/settings.json"] = settings
		case "opencode":
			config := openCodeConfig(normalized, protocol)
			files["home/.config/opencode/opencode.json"] = config
			// sandboxctl install points OPENCODE_CONFIG at this path; write the
			// same non-secret config there so a generated bundle works with an
			// existing installation.
			files["home/.config/opencode/ai-sandbox-litellm.json"] = config
		case "codex":
			files["home/.codex/config.toml"] = codexConfig(normalized)
		default:
			return Bundle{}, fmt.Errorf("unsupported CLI %q", tool)
		}
	}
	return Bundle{Files: files}, nil
}

func normalize(spec Spec) (Spec, error) {
	tools, err := normalizeTools(spec.Tools)
	if err != nil {
		return Spec{}, err
	}
	spec.Tools = tools
	if spec.GatewayURL == "" {
		spec.GatewayURL = DefaultGatewayURL
	}
	spec.GatewayURL, err = normalizeBaseURL(spec.GatewayURL, spec.AllowInsecureHTTP, "gateway")
	if err != nil {
		return Spec{}, err
	}
	if spec.AnthropicGatewayURL != "" {
		spec.AnthropicGatewayURL, err = normalizeBaseURL(spec.AnthropicGatewayURL, spec.AllowInsecureHTTP, "anthropic gateway")
		if err != nil {
			return Spec{}, err
		}
	}
	if spec.UpstreamBase != "" {
		spec.UpstreamBase, err = normalizeBaseURL(spec.UpstreamBase, spec.AllowInsecureHTTP, "upstream")
		if err != nil {
			return Spec{}, err
		}
	}
	if spec.Provider == "" {
		spec.Provider = "gateway"
	}
	if !providerPattern.MatchString(spec.Provider) {
		return Spec{}, fmt.Errorf("invalid provider name %q", spec.Provider)
	}
	if contains(tools, "codex") && codexReservedProvider(spec.Provider) {
		return Spec{}, fmt.Errorf("provider %q is reserved by Codex; choose a different --provider", spec.Provider)
	}
	if spec.GatewayKeyEnv == "" {
		spec.GatewayKeyEnv = DefaultGatewayKeyEnv
	}
	if !envPattern.MatchString(spec.GatewayKeyEnv) {
		return Spec{}, fmt.Errorf("invalid gateway key environment variable %q", spec.GatewayKeyEnv)
	}
	if spec.Protocol != "" {
		switch spec.Protocol {
		case ProtocolAnthropic, ProtocolOpenAI, ProtocolOpenAIResponses:
		default:
			return Spec{}, fmt.Errorf("unsupported protocol %q", spec.Protocol)
		}
	}
	if spec.APIKey == "" {
		return Spec{}, errors.New("the original upstream API key is required for the LiteLLM config")
	}
	if strings.ContainsAny(spec.APIKey, "\r\n\x00") {
		return Spec{}, errors.New("the upstream API key must not contain control characters")
	}
	if len(spec.Models) == 0 {
		return Spec{}, errors.New("at least one model is required")
	}
	seen := make(map[string]bool, len(spec.Models))
	for i, model := range spec.Models {
		if !aliasPattern.MatchString(model.Alias) {
			return Spec{}, fmt.Errorf("invalid model alias %q", model.Alias)
		}
		if !upstreamPattern.MatchString(model.Upstream) {
			return Spec{}, fmt.Errorf("invalid upstream model %q", model.Upstream)
		}
		if seen[model.Alias] {
			return Spec{}, fmt.Errorf("duplicate model alias %q", model.Alias)
		}
		seen[model.Alias] = true
		spec.Models[i] = model
	}
	if spec.SmallModel != "" && !seen[spec.SmallModel] {
		return Spec{}, fmt.Errorf("small model %q is not one of the generated model aliases", spec.SmallModel)
	}
	if spec.ContextWindow < 0 {
		return Spec{}, errors.New("context window must not be negative")
	}
	if spec.ContextWindow == 0 {
		spec.ContextWindow = DefaultContextWindow
	}
	if spec.MaxOutput < 0 {
		return Spec{}, errors.New("max output must not be negative")
	}
	return spec, nil
}

func normalizeTools(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, errors.New("at least one tool is required")
	}
	seen := make(map[string]bool)
	tools := make([]string, 0, len(values))
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		tools = append(tools, name)
	}
	for _, value := range values {
		for _, field := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n'
		}) {
			name := strings.ToLower(strings.TrimSpace(field))
			if name == "all" {
				for _, supported := range config.SupportedCLIs {
					add(supported)
				}
				continue
			}
			if !contains(config.SupportedCLIs, name) {
				return nil, fmt.Errorf("unsupported CLI %q", field)
			}
			add(name)
		}
	}
	if len(tools) == 0 {
		return nil, errors.New("at least one tool is required")
	}
	return tools, nil
}

func protocolFor(tool, requested string) (string, error) {
	if tool == "claude" {
		return ProtocolAnthropic, nil
	}
	if tool == "codex" {
		return ProtocolOpenAIResponses, nil
	}
	if requested == "" {
		return ProtocolOpenAI, nil
	}
	return requested, nil
}

func normalizeBaseURL(raw string, allowInsecure bool, label string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("%s must be an HTTP(S) URL", label)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%s must not contain credentials, query, or fragment", label)
	}
	if u.Scheme == "http" && !allowInsecure {
		host := u.Hostname()
		if !strings.EqualFold(host, "localhost") {
			address, err := netip.ParseAddr(host)
			if err != nil || !address.IsLoopback() {
				return "", fmt.Errorf("%s must use HTTPS for non-loopback hosts", label)
			}
		}
	}
	return strings.TrimRight(raw, "/"), nil
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func codexReservedProvider(name string) bool {
	switch name {
	case "amazon-bedrock", "amazon-bedrock-runtime", "gcp", "openai", "ollama", "lmstudio":
		return true
	default:
		return false
	}
}

func litellmConfig(spec Spec) []byte {
	var builder strings.Builder
	builder.WriteString("# Generated by sandboxctl. Contains the original upstream API key.\n")
	builder.WriteString("# Keep this file mode 0600 and do not commit it.\n")
	builder.WriteString("model_list:\n")
	for _, model := range spec.Models {
		builder.WriteString("  - model_name: ")
		builder.WriteString(yamlQuote(model.Alias))
		builder.WriteString("\n    litellm_params:\n      model: ")
		builder.WriteString(yamlQuote(model.Upstream))
		builder.WriteString("\n      api_key: ")
		builder.WriteString(yamlQuote(spec.APIKey))
		builder.WriteString("\n")
		if spec.UpstreamBase != "" {
			builder.WriteString("      api_base: ")
			builder.WriteString(yamlQuote(spec.UpstreamBase))
			builder.WriteString("\n")
		}
	}
	builder.WriteString("general_settings:\n  master_key: os.environ/LITELLM_MASTER_KEY\n")
	return []byte(builder.String())
}

func claudeSettings(spec Spec) []byte {
	small := spec.SmallModel
	if small == "" {
		small = spec.Models[0].Alias
	}
	settings := map[string]any{
		"$schema": "https://json.schemastore.org/claude-code-settings.json",
		"env": map[string]string{
			"ANTHROPIC_BASE_URL":                       anthropicBaseURL(spec),
			"ANTHROPIC_MODEL":                          spec.Models[0].Alias,
			"ANTHROPIC_SMALL_FAST_MODEL":               small,
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		},
	}
	return marshalJSON(settings)
}

func anthropicBaseURL(spec Spec) string {
	if spec.AnthropicGatewayURL != "" {
		return strings.TrimRight(spec.AnthropicGatewayURL, "/")
	}
	base := strings.TrimRight(spec.GatewayURL, "/")
	if strings.HasSuffix(base, "/v1") {
		return strings.TrimSuffix(base, "/v1")
	}
	return base
}

func kimiConfig(spec Spec, protocol string) []byte {
	providerType := "openai"
	baseURL := spec.GatewayURL
	switch protocol {
	case ProtocolAnthropic:
		providerType = "anthropic"
		baseURL = anthropicBaseURL(spec)
	case ProtocolOpenAIResponses:
		providerType = "openai_responses"
	}
	var builder strings.Builder
	builder.WriteString("# Generated by sandboxctl; non-secret gateway configuration.\n")
	builder.WriteString("telemetry = false\n")
	builder.WriteString("default_model = ")
	builder.WriteString(tomlQuote(spec.Models[0].Alias))
	builder.WriteString("\n\n[providers.")
	builder.WriteString(tomlQuote(spec.Provider))
	builder.WriteString("]\ntype = ")
	builder.WriteString(tomlQuote(providerType))
	builder.WriteString("\nbase_url = ")
	builder.WriteString(tomlQuote(baseURL))
	builder.WriteString("\napi_key_env = ")
	builder.WriteString(tomlQuote(spec.GatewayKeyEnv))
	builder.WriteString("\n")
	for _, model := range spec.Models {
		builder.WriteString("\n[models.")
		builder.WriteString(tomlQuote(model.Alias))
		builder.WriteString("]\nprovider = ")
		builder.WriteString(tomlQuote(spec.Provider))
		builder.WriteString("\nmodel = ")
		builder.WriteString(tomlQuote(model.Alias))
		builder.WriteString("\nmax_context_size = ")
		builder.WriteString(strconv.Itoa(spec.ContextWindow))
		if spec.MaxOutput > 0 {
			builder.WriteString("\nmax_output_size = ")
			builder.WriteString(strconv.Itoa(spec.MaxOutput))
		}
		builder.WriteString("\ncapabilities = [\"tool_use\"]\n")
	}
	return []byte(builder.String())
}

func piConfig(spec Spec, protocol string) ([]byte, []byte) {
	api := "openai-completions"
	baseURL := spec.GatewayURL
	switch protocol {
	case ProtocolAnthropic:
		api = "anthropic-messages"
		baseURL = anthropicBaseURL(spec)
	case ProtocolOpenAIResponses:
		api = "openai-responses"
	}
	models := make([]piModel, 0, len(spec.Models))
	for _, model := range spec.Models {
		entry := piModel{
			ID:            model.Alias,
			Name:          model.Alias,
			ContextWindow: spec.ContextWindow,
		}
		if spec.MaxOutput > 0 {
			entry.MaxTokens = spec.MaxOutput
		}
		models = append(models, entry)
	}
	value := piModelsFile{
		Schema: "https://pi.dev/schemas/models.schema.json",
		Providers: map[string]piProvider{
			spec.Provider: {
				Name:    spec.Provider,
				BaseURL: baseURL,
				API:     api,
				APIKey:  "$" + spec.GatewayKeyEnv,
				Models:  models,
			},
		},
	}
	settings := map[string]string{
		"defaultProvider": spec.Provider,
		"defaultModel":    spec.Models[0].Alias,
	}
	return marshalJSON(value), marshalJSON(settings)
}

func openCodeConfig(spec Spec, protocol string) []byte {
	packageName := "@opencode/ai/providers/openai-compatible"
	baseURL := spec.GatewayURL
	switch protocol {
	case ProtocolAnthropic:
		packageName = "@opencode/ai/providers/anthropic-compatible"
		baseURL = anthropicBaseURL(spec)
	case ProtocolOpenAIResponses:
		packageName = "@opencode/ai/providers/openai-compatible/responses"
	}
	models := make(map[string]openCodeModel, len(spec.Models))
	for _, model := range spec.Models {
		entry := openCodeModel{Name: model.Alias}
		if spec.ContextWindow > 0 || spec.MaxOutput > 0 {
			entry.Limit = &openCodeLimit{Context: spec.ContextWindow, Output: spec.MaxOutput}
		}
		models[model.Alias] = entry
	}
	value := openCodeFile{
		Schema: "https://opencode.ai/config.json",
		Model:  spec.Provider + "/" + spec.Models[0].Alias,
		Providers: map[string]openCodeProvider{
			spec.Provider: {
				Name:     spec.Provider,
				Env:      []string{spec.GatewayKeyEnv},
				Package:  packageName,
				Settings: map[string]string{"baseURL": baseURL},
				Models:   models,
			},
		},
	}
	return marshalJSON(value)
}

func codexConfig(spec Spec) []byte {
	var builder strings.Builder
	builder.WriteString("# Generated by sandboxctl; non-secret gateway configuration.\n")
	builder.WriteString("model = ")
	builder.WriteString(tomlQuote(spec.Models[0].Alias))
	builder.WriteString("\nmodel_provider = ")
	builder.WriteString(tomlQuote(spec.Provider))
	builder.WriteString("\nmodel_context_window = ")
	builder.WriteString(strconv.Itoa(spec.ContextWindow))
	builder.WriteString("\ncheck_for_update_on_startup = false\n\n[model_providers.")
	builder.WriteString(tomlQuote(spec.Provider))
	builder.WriteString("]\nname = ")
	builder.WriteString(tomlQuote(spec.Provider))
	builder.WriteString("\nbase_url = ")
	builder.WriteString(tomlQuote(spec.GatewayURL))
	builder.WriteString("\nenv_key = ")
	builder.WriteString(tomlQuote(spec.GatewayKeyEnv))
	builder.WriteString("\nwire_api = \"responses\"\n\n[analytics]\nenabled = false\n\n[feedback]\nenabled = false\n")
	return []byte(builder.String())
}

func secretsExample(spec Spec) []byte {
	var builder strings.Builder
	builder.WriteString("# Generated by sandboxctl. Copy into the AI account's ~/.secrets/env (mode 0600).\n")
	builder.WriteString("# The original upstream API key belongs only in litellm/config.yaml.\n")
	builder.WriteString("# For a single-user local LiteLLM, the gateway key may equal the master key.\n")
	builder.WriteString("LITELLM_MASTER_KEY=\n")
	if len(spec.Tools) > 1 || (len(spec.Tools) == 1 && spec.Tools[0] != "claude") {
		builder.WriteString(spec.GatewayKeyEnv)
		builder.WriteString("=\n")
	}
	if contains(spec.Tools, "claude") && spec.GatewayKeyEnv != "ANTHROPIC_AUTH_TOKEN" {
		builder.WriteString("ANTHROPIC_AUTH_TOKEN=\n")
	}
	return []byte(builder.String())
}

func marshalJSON(value any) []byte {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return []byte("{}\n")
	}
	return append(data, '\n')
}

func yamlQuote(value string) string { return strconv.Quote(value) }

func tomlQuote(value string) string { return strconv.Quote(value) }

type piModelsFile struct {
	Schema    string                `json:"$schema"`
	Providers map[string]piProvider `json:"providers"`
}

type piProvider struct {
	Name    string    `json:"name"`
	BaseURL string    `json:"baseUrl"`
	API     string    `json:"api"`
	APIKey  string    `json:"apiKey"`
	Models  []piModel `json:"models"`
}

type piModel struct {
	ID            string `json:"id"`
	Name          string `json:"name,omitempty"`
	ContextWindow int    `json:"contextWindow,omitempty"`
	MaxTokens     int    `json:"maxTokens,omitempty"`
}

type openCodeFile struct {
	Schema    string                      `json:"$schema"`
	Model     string                      `json:"model"`
	Providers map[string]openCodeProvider `json:"providers"`
}

type openCodeProvider struct {
	Name     string                   `json:"name,omitempty"`
	Env      []string                 `json:"env,omitempty"`
	Package  string                   `json:"package"`
	Settings map[string]string        `json:"settings,omitempty"`
	Models   map[string]openCodeModel `json:"models"`
}

type openCodeModel struct {
	Name  string         `json:"name,omitempty"`
	Limit *openCodeLimit `json:"limit,omitempty"`
}

type openCodeLimit struct {
	Context int `json:"context,omitempty"`
	Output  int `json:"output,omitempty"`
}
