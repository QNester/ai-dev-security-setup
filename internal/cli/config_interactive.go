package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/configgen"
)

// configPrompter reads the values missing from a config generate invocation.
// It is only used when stdin is an interactive terminal and --json is absent;
// scripts and tests keep the strict flag-only behaviour.
type configPrompter struct {
	reader *bufio.Reader
	out    io.Writer
	tty    *os.File
}

func (a *App) configPrompter() *configPrompter {
	file, _ := a.Stdin.(*os.File)
	return &configPrompter{
		reader: bufio.NewReader(a.Stdin),
		out:    a.Stderr,
		tty:    file,
	}
}

// canPromptConfig reports whether missing required flags may be collected
// interactively. JSON output and non-terminal stdin are always non-interactive.
func (a *App) canPromptConfig() bool {
	if a.jsonErrors {
		return false
	}
	file, ok := a.Stdin.(*os.File)
	return ok && isTerminal(file)
}

func (p *configPrompter) tools() ([]string, error) {
	fmt.Fprintln(p.out, "Select the CLI to configure:")
	for index, name := range config.SupportedCLIs {
		fmt.Fprintf(p.out, "  %d) %s\n", index+1, name)
	}
	fmt.Fprintf(p.out, "  %d) all\n", len(config.SupportedCLIs)+1)
	for {
		line, err := p.line("CLI [all]: ")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			line = "all"
		}
		tools, err := parseToolSelection(line)
		if err != nil {
			fmt.Fprintf(p.out, "  %v\n", err)
			continue
		}
		return tools, nil
	}
}

func (p *configPrompter) models() ([]configgen.Model, error) {
	fmt.Fprintln(p.out, "Enter models as [ALIAS=]PROVIDER/MODEL,")
	fmt.Fprintln(p.out, "for example sonnet=anthropic/claude-sonnet-4-5.")
	fmt.Fprintln(p.out, "Submit an empty line when finished.")
	parsed := make([]configgen.Model, 0, 2)
	seen := make(map[string]bool, 2)
	for {
		line, err := p.line(fmt.Sprintf("Model %d: ", len(parsed)+1))
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			if len(parsed) == 0 {
				fmt.Fprintln(p.out, "  At least one model is required.")
				continue
			}
			return parsed, nil
		}
		model, err := configgen.ParseModel(line)
		if err != nil {
			fmt.Fprintf(p.out, "  %v\n", err)
			continue
		}
		if seen[model.Alias] {
			fmt.Fprintf(p.out, "  duplicate model alias %q\n", model.Alias)
			continue
		}
		seen[model.Alias] = true
		parsed = append(parsed, model)
	}
}

// apiHost asks for an optional upstream LiteLLM api_base. An empty line keeps
// the provider default.
func (p *configPrompter) apiHost(allowInsecure bool) (string, error) {
	for {
		line, err := p.line("API host (optional upstream api_base, Enter to skip): ")
		if err != nil {
			return "", err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return "", nil
		}
		parsed, err := url.Parse(line)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			fmt.Fprintln(p.out, "  API host must be an HTTP(S) URL")
			continue
		}
		if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			fmt.Fprintln(p.out, "  API host must not contain credentials, query, or fragment")
			continue
		}
		if parsed.Scheme == "http" && !allowInsecure {
			host := parsed.Hostname()
			address, err := netip.ParseAddr(host)
			if !strings.EqualFold(host, "localhost") && (err != nil || !address.IsLoopback()) {
				fmt.Fprintln(p.out, "  non-loopback API hosts must use HTTPS (or pass --allow-insecure-http)")
				continue
			}
		}
		return strings.TrimRight(line, "/"), nil
	}
}

func (p *configPrompter) apiKey() (string, error) {
	for {
		key, err := p.secret("Upstream API key (input hidden): ")
		if err != nil {
			return "", err
		}
		key = strings.TrimSpace(key)
		if key == "" {
			fmt.Fprintln(p.out, "  API key must not be empty.")
			continue
		}
		if strings.ContainsAny(key, "\r\n\x00") {
			fmt.Fprintln(p.out, "  API key must not contain control characters.")
			continue
		}
		return key, nil
	}
}

func (p *configPrompter) line(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt)
	line, err := p.reader.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && line != "" {
			return strings.TrimRight(line, "\r\n"), nil
		}
		if errors.Is(err, io.EOF) {
			return "", errors.New("interactive input closed")
		}
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (p *configPrompter) secret(prompt string) (string, error) {
	if p.tty == nil {
		return "", errors.New("interactive terminal unavailable")
	}
	fmt.Fprint(p.out, prompt)
	restore, err := disableEcho(p.tty)
	if err != nil {
		return "", fmt.Errorf("disable terminal echo: %w", err)
	}
	line, readErr := p.reader.ReadString('\n')
	restore()
	fmt.Fprintln(p.out)
	if readErr != nil {
		if errors.Is(readErr, io.EOF) && line != "" {
			return strings.TrimRight(line, "\r\n"), nil
		}
		if errors.Is(readErr, io.EOF) {
			return "", errors.New("interactive input closed")
		}
		return "", readErr
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// parseToolSelection accepts names, 1-based menu numbers, and "all".
func parseToolSelection(value string) ([]string, error) {
	fields := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	if len(fields) == 0 {
		return nil, errors.New("at least one CLI is required")
	}
	seen := make(map[string]bool, len(fields))
	tools := make([]string, 0, len(fields))
	add := func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		tools = append(tools, name)
	}
	for _, field := range fields {
		name := strings.ToLower(strings.TrimSpace(field))
		if number, err := strconv.Atoi(name); err == nil {
			switch {
			case number >= 1 && number <= len(config.SupportedCLIs):
				add(config.SupportedCLIs[number-1])
			case number == len(config.SupportedCLIs)+1:
				for _, supported := range config.SupportedCLIs {
					add(supported)
				}
			default:
				return nil, fmt.Errorf("invalid CLI selection %q", field)
			}
			continue
		}
		if name == "all" {
			for _, supported := range config.SupportedCLIs {
				add(supported)
			}
			continue
		}
		if !containsCLI(config.SupportedCLIs, name) {
			return nil, fmt.Errorf("unsupported CLI %q", field)
		}
		add(name)
	}
	return tools, nil
}
