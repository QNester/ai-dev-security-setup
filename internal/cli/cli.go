// Package cli implements the sandboxctl command-line interface.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/QNester/ai-dev-security-setup/internal/bootstrap"
	"github.com/QNester/ai-dev-security-setup/internal/buildinfo"
	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/configapply"
	"github.com/QNester/ai-dev-security-setup/internal/configgen"
	coreruntime "github.com/QNester/ai-dev-security-setup/internal/core/runtime"
	"github.com/QNester/ai-dev-security-setup/internal/core/shared"
	"github.com/QNester/ai-dev-security-setup/internal/fsx"
	"github.com/QNester/ai-dev-security-setup/internal/gateway"
	"github.com/QNester/ai-dev-security-setup/internal/plan"
	"github.com/QNester/ai-dev-security-setup/internal/platform/base"
	"github.com/QNester/ai-dev-security-setup/internal/platform/darwin"
	"github.com/QNester/ai-dev-security-setup/internal/platform/detect"
	"github.com/QNester/ai-dev-security-setup/internal/platform/linux"
	"github.com/QNester/ai-dev-security-setup/internal/platform/vm"
	"github.com/QNester/ai-dev-security-setup/internal/runner"
	"github.com/QNester/ai-dev-security-setup/internal/state"
)

const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitUsage       = 2
	ExitUnavailable = 3
)

type App struct {
	Stdout       io.Writer
	Stderr       io.Writer
	Stdin        io.Reader
	Getenv       func(string) string
	Platform     string
	Arch         string
	EUID         int
	Detector     *detect.Detector
	jsonErrors   bool
	noColor      bool
	forceColor   bool
	forceSpinner bool
}

type commonFlags struct {
	dryRun     bool
	yes        bool
	json       bool
	noColor    bool
	verbose    bool
	backend    string
	backendSet bool
	configPath string
	statePath  string
}

type vmFlags struct {
	artifact    string
	artifactSHA string
	name        string
	cpus        int
	memory      string
	disk        string
	keepVM      bool
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }

func (s *stringListFlag) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("value must not be empty")
	}
	*s = append(*s, value)
	return nil
}

func New(stdout, stderr io.Writer) *App {
	return &App{
		Stdout: stdout, Stderr: stderr, Stdin: os.Stdin, Getenv: os.Getenv,
		Platform: runtime.GOOS, Arch: runtime.GOARCH, EUID: os.Geteuid(),
	}
}

func (a *App) Run(ctx context.Context, argv0 string, args []string) int {
	a.jsonErrors = false
	a.noColor = false
	for _, arg := range args {
		if arg == "--json" {
			a.jsonErrors = true
		} else if value, ok := strings.CutPrefix(arg, "--json="); ok {
			enabled, err := strconv.ParseBool(value)
			a.jsonErrors = err == nil && enabled
		} else if arg == "--no-color" {
			a.noColor = true
		} else if value, ok := strings.CutPrefix(arg, "--no-color="); ok {
			enabled, err := strconv.ParseBool(value)
			a.noColor = err == nil && enabled
		}
	}
	args = dispatchSymlink(filepath.Base(argv0), args)
	if len(args) == 0 {
		a.printUsage()
		return ExitUsage
	}
	var err error
	switch args[0] {
	case "help", "-h", "--help":
		a.printUsage()
		return ExitOK
	case "version", "--version":
		err = a.runVersion(args[1:])
	case "config":
		err = a.runConfig(ctx, args[1:])
	case "gateway":
		err = a.runGateway(ctx, args[1:])
	case "doctor":
		err = a.runDoctor(ctx, args[1:])
	case "install":
		err = a.runInstall(ctx, args[1:])
	case "update":
		err = a.runUpdate(ctx, args[1:])
	case "uninstall":
		err = a.runUninstall(ctx, args[1:])
	case "status":
		err = a.runStatus(args[1:])
	case "review":
		err = a.runReview(ctx, args[1:])
	case "enter":
		err = a.runEnter(ctx, args[1:])
	default:
		err = fmt.Errorf("unknown command %q", args[0])
		return a.fail(ExitUsage, err)
	}
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, plan.ErrNotImplemented) {
		return a.fail(ExitUnavailable, err)
	}
	var exitErr *exitError
	if errors.As(err, &exitErr) {
		return a.fail(exitErr.code, exitErr.err)
	}
	return a.fail(ExitFailure, err)
}

func dispatchSymlink(name string, args []string) []string {
	if strings.HasSuffix(name, "-secure") {
		tool := strings.TrimSuffix(name, "-secure")
		switch tool {
		case "claude", "kimi", "pi", "opencode", "codex":
			return append([]string{"enter", "--tool", tool, "--"}, args...)
		}
	}
	if name == "ai-review-file" {
		return append([]string{"review"}, args...)
	}
	return args
}

func (a *App) runVersion(args []string) error {
	fs := newFlagSet("version")
	var jsonOutput bool
	fs.BoolVar(&jsonOutput, "json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("version takes no positional arguments"))
	}
	info := buildinfo.Current()
	if jsonOutput {
		return writeJSON(a.Stdout, info)
	}
	revision := info.Revision
	if revision == "" {
		revision = "unknown"
	}
	fmt.Fprintf(a.Stdout, "sandboxctl %s (%s)\n", info.Version, revision)
	return nil
}

func (a *App) runConfig(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError(errors.New("config requires the generate or apply subcommand"))
	}
	switch args[0] {
	case "generate":
		return a.runConfigGenerate(args[1:])
	case "apply":
		return a.runConfigApply(ctx, args[1:])
	case "help", "-h", "--help":
		a.printUsage()
		return nil
	default:
		return usageError(fmt.Errorf("unknown config subcommand %q", args[0]))
	}
}

func (a *App) runConfigGenerate(args []string) error {
	var (
		tools         stringListFlag
		models        stringListFlag
		apiKey        string
		apiKeyFile    string
		gateway       string
		anthropicBase string
		upstream      string
		provider      string
		protocol      string
		gatewayKeyEnv string
		smallModel    string
		output        string
		contextWindow int
		maxOutput     int
		force         bool
		allowInsecure bool
		jsonOutput    bool
	)
	fs := newFlagSet("config generate")
	fs.Var(&tools, "tool", "claude, kimi, pi, opencode, codex, or all (repeatable)")
	fs.Var(&models, "model", "ALIAS=PROVIDER/MODEL (repeatable)")
	fs.StringVar(&apiKey, "api-key", "", "original upstream API key written to litellm/config.yaml")
	fs.StringVar(&apiKeyFile, "api-key-file", "", "read the original upstream API key from a file")
	fs.StringVar(&gateway, "gateway", configgen.DefaultGatewayURL, "gateway base URL used by installers")
	fs.StringVar(&anthropicBase, "anthropic-gateway", "", "Anthropic-compatible gateway base URL for Claude")
	fs.StringVar(&upstream, "upstream", "", "optional upstream api_base for LiteLLM")
	fs.StringVar(&upstream, "upstream-base", "", "alias for --upstream")
	fs.StringVar(&provider, "provider", "gateway", "installer provider ID")
	fs.StringVar(&protocol, "protocol", "", "anthropic, openai, or openai-responses (Codex requires openai-responses)")
	fs.StringVar(&gatewayKeyEnv, "gateway-key-env", configgen.DefaultGatewayKeyEnv, "env var installer configs use")
	fs.StringVar(&smallModel, "small-model", "", "Claude small/fast model alias")
	fs.StringVar(&output, "output", "-", "output directory, or - for stdout")
	fs.IntVar(&contextWindow, "context-window", configgen.DefaultContextWindow, "model context window")
	fs.IntVar(&maxOutput, "max-output", 0, "optional model output limit")
	fs.BoolVar(&force, "force", false, "overwrite existing files in the output directory")
	fs.BoolVar(&allowInsecure, "allow-insecure-http", false, "allow plain HTTP for non-loopback gateways")
	fs.BoolVar(&jsonOutput, "json", false, "machine-readable manifest")
	fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("config generate takes no positional arguments"))
	}
	// Missing required values are collected interactively only in a real
	// terminal and only when JSON output is not requested. Scripts keep the
	// strict flag-only behaviour and a predictable exit code.
	var prompter *configPrompter
	if a.canPromptConfig() &&
		(len(tools) == 0 || len(models) == 0 || upstream == "" ||
			(apiKey == "" && apiKeyFile == "")) {
		prompter = a.configPrompter()
	}
	if len(tools) == 0 {
		if prompter == nil {
			return usageError(errors.New("config generate requires --tool"))
		}
		selected, err := prompter.tools()
		if err != nil {
			return usageError(err)
		}
		tools = selected
	}
	parsed := make([]configgen.Model, 0, len(models))
	if len(models) == 0 {
		if prompter == nil {
			return usageError(errors.New("config generate requires at least one --model"))
		}
		selected, err := prompter.models()
		if err != nil {
			return usageError(err)
		}
		parsed = selected
	} else {
		for _, value := range models {
			model, err := configgen.ParseModel(value)
			if err != nil {
				return usageError(err)
			}
			parsed = append(parsed, model)
		}
	}
	if upstream == "" && prompter != nil {
		value, err := prompter.apiHost(allowInsecure)
		if err != nil {
			return usageError(err)
		}
		upstream = value
	}
	if apiKey == "" && apiKeyFile == "" {
		if prompter == nil {
			return usageError(errors.New("--api-key or --api-key-file is required; the original key is written to litellm/config.yaml"))
		}
		key, err := prompter.apiKey()
		if err != nil {
			return usageError(err)
		}
		apiKey = key
	}
	originalKey, err := loadAPIKey(apiKey, apiKeyFile)
	if err != nil {
		return usageError(err)
	}
	bundle, err := configgen.Generate(configgen.Spec{
		Tools:               tools,
		GatewayURL:          gateway,
		AnthropicGatewayURL: anthropicBase,
		UpstreamBase:        upstream,
		Provider:            provider,
		GatewayKeyEnv:       gatewayKeyEnv,
		Protocol:            protocol,
		Models:              parsed,
		APIKey:              originalKey,
		ContextWindow:       contextWindow,
		MaxOutput:           maxOutput,
		SmallModel:          smallModel,
		AllowInsecureHTTP:   allowInsecure,
	})
	if err != nil {
		return usageError(err)
	}
	if output == "" || output == "-" {
		return a.printConfigBundle(bundle, jsonOutput)
	}
	return a.writeConfigBundle(bundle, output, force, jsonOutput)
}

func (a *App) runConfigApply(ctx context.Context, args []string) error {
	var common commonFlags
	var bundleDir string
	fs := newFlagSet("config apply")
	addCommonFlags(fs, &common)
	fs.StringVar(&bundleDir, "bundle", "", "generated bundle directory")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("config apply takes no positional arguments"))
	}
	if bundleDir == "" {
		return usageError(errors.New("config apply requires --bundle"))
	}
	if a.EUID != 0 {
		absolute, err := filepath.Abs(bundleDir)
		if err != nil {
			return err
		}
		forwarded := append([]string{"apply"}, args...)
		forwarded = append(forwarded, "--bundle", absolute)
		if common.configPath != "" {
			path, err := filepath.Abs(common.configPath)
			if err != nil {
				return err
			}
			forwarded = append(forwarded, "--config", path)
		}
		if common.statePath != "" {
			path, err := filepath.Abs(common.statePath)
			if err != nil {
				return err
			}
			forwarded = append(forwarded, "--state", path)
		}
		return a.reexecWithSudo("config", forwarded)
	}
	store, err := a.stateStore(common)
	if err != nil {
		return err
	}
	saved, err := store.Load()
	if err != nil {
		return fmt.Errorf("config apply requires an installed sandbox: %w", err)
	}
	if saved.Platform != a.Platform {
		return fmt.Errorf("state platform %q does not match current platform %q", saved.Platform, a.Platform)
	}
	options, err := a.configApplyOptions(saved, bundleDir, common.dryRun)
	if err != nil {
		return err
	}
	result, err := configapply.Apply(ctx, options)
	if err != nil {
		return err
	}
	if !common.dryRun {
		gatewayOptions := gateway.Options{Config: saved.Config, Out: a.Stderr}
		if status, inspectErr := gateway.Inspect(ctx, gatewayOptions); inspectErr == nil && status.Running {
			if _, restartErr := gateway.Up(ctx, gateway.Options{
				Config: saved.Config, ForceRestart: true, Out: a.Stderr,
			}); restartErr != nil {
				return fmt.Errorf("config applied, but the running gateway could not be restarted: %w", restartErr)
			}
		}
	}
	if common.json {
		return writeJSON(a.Stdout, result)
	}
	action := "applied"
	if result.DryRun {
		action = "would apply"
	}
	fmt.Fprintf(a.Stdout, "%s %d files\n", action, len(result.Applied))
	for _, path := range result.Applied {
		fmt.Fprintf(a.Stdout, "  %s\n", path)
	}
	if result.GeneratedKey {
		fmt.Fprintln(a.Stdout, "generated a new LiteLLM gateway key")
	}
	fmt.Fprintf(a.Stdout, "gateway config: %s\n", result.GatewayConfig)
	fmt.Fprintln(a.Stdout, "next: sandboxctl gateway up")
	return nil
}

func (a *App) configApplyOptions(saved state.State, bundleDir string, dryRun bool) (configapply.Options, error) {
	options := configapply.Options{
		BundleDir: bundleDir,
		Config:    saved.Config,
		DryRun:    dryRun,
	}
	if saved.Backend == "vm" {
		if saved.VM == nil {
			return options, errors.New("saved VM state is incomplete")
		}
		guestConfig := saved.VM.GuestConfig
		if guestConfig.Version == 0 {
			guestConfig = vm.GuestConfig(saved.Config)
		}
		provider := vm.Lima{Owner: saved.Config.OwnerUser, Root: a.EUID == 0, EUID: a.EUID}
		options.Guest = &configapply.GuestOptions{
			Config:   guestConfig,
			Provider: provider,
			Lima:     a.vmLimaConfig(saved.Config, *saved.VM, vmFlags{}),
		}
	}
	return options, nil
}

func (a *App) runGateway(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError(errors.New("gateway requires the up, down, or status subcommand"))
	}
	switch args[0] {
	case "up", "down", "status":
		return a.runGatewayOperation(ctx, args[0], args[1:])
	case "help", "-h", "--help":
		a.printUsage()
		return nil
	default:
		return usageError(fmt.Errorf("unknown gateway subcommand %q", args[0]))
	}
}

func (a *App) runGatewayOperation(ctx context.Context, operation string, args []string) error {
	var common commonFlags
	var bundleDir, bind string
	fs := newFlagSet("gateway " + operation)
	addCommonFlags(fs, &common)
	if operation == "up" {
		fs.StringVar(&bundleDir, "bundle", "", "apply this generated bundle before starting")
		fs.StringVar(&bind, "bind", "", "bind address for LiteLLM (for example 0.0.0.0)")
	}
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(fmt.Errorf("gateway %s takes no positional arguments", operation))
	}
	if bundleDir != "" && a.EUID != 0 {
		absolute, err := filepath.Abs(bundleDir)
		if err != nil {
			return err
		}
		forwarded := append([]string{operation}, args...)
		forwarded = append(forwarded, "--bundle", absolute)
		if common.configPath != "" {
			path, err := filepath.Abs(common.configPath)
			if err != nil {
				return err
			}
			forwarded = append(forwarded, "--config", path)
		}
		if common.statePath != "" {
			path, err := filepath.Abs(common.statePath)
			if err != nil {
				return err
			}
			forwarded = append(forwarded, "--state", path)
		}
		return a.reexecWithSudo("gateway", forwarded)
	}
	cfg, err := a.loadConfig(common)
	if err != nil {
		return err
	}
	var savedState state.State
	haveState := false
	if store, storeErr := a.stateStore(common); storeErr == nil {
		if saved, loadErr := store.Load(); loadErr == nil && saved.Platform == a.Platform {
			cfg = saved.Config
			savedState = saved
			haveState = true
		}
	}
	if bundleDir != "" {
		if !haveState {
			return errors.New("gateway up --bundle requires an installed sandbox")
		}
		options, err := a.configApplyOptions(savedState, bundleDir, common.dryRun)
		if err != nil {
			return err
		}
		result, err := configapply.Apply(ctx, options)
		if err != nil {
			return err
		}
		action := "applied"
		if result.DryRun {
			action = "would apply"
		}
		fmt.Fprintf(a.Stderr, "%s %d config files\n", action, len(result.Applied))
		cfg = savedState.Config
	}
	options := gateway.Options{
		Config: cfg, DryRun: common.dryRun, Out: a.Stderr,
		ForceRestart: bundleDir != "", Bind: bind,
	}
	var status gateway.Status
	switch operation {
	case "up":
		status, err = gateway.Up(ctx, options)
	case "down":
		status, err = gateway.Down(ctx, options)
	default:
		status, err = gateway.Inspect(ctx, options)
	}
	if err != nil {
		return err
	}
	if common.json {
		return writeJSON(a.Stdout, status)
	}
	state := "stopped"
	switch {
	case status.DryRun && operation == "up":
		state = "would start"
	case status.Started:
		state = "started"
	case status.Running && status.Healthy:
		state = "running"
	case status.Running:
		state = "running (unhealthy)"
	case status.Stale:
		state = "stale pid file"
	}
	fmt.Fprintf(a.Stdout, "LiteLLM gateway: %s\n", status.URL)
	fmt.Fprintf(a.Stdout, "  status: %s\n", state)
	if status.PID > 0 {
		fmt.Fprintf(a.Stdout, "  pid:    %d\n", status.PID)
	}
	fmt.Fprintf(a.Stdout, "  config: %s\n", status.ConfigPath)
	fmt.Fprintf(a.Stdout, "  log:    %s\n", status.LogPath)
	return nil
}

func (a *App) printConfigBundle(bundle configgen.Bundle, jsonOutput bool) error {
	if _, ok := bundle.Files["litellm/config.yaml"]; ok {
		fmt.Fprintln(a.Stderr, "warning: litellm/config.yaml contains the original upstream API key; keep the output private")
	}
	if jsonOutput {
		files := make(map[string]string, len(bundle.Files))
		for _, path := range bundle.Paths() {
			files[path] = string(bundle.Files[path])
		}
		return writeJSON(a.Stdout, map[string]any{"files": files})
	}
	for _, path := range bundle.Paths() {
		fmt.Fprintf(a.Stdout, "# %s\n", path)
		if _, err := a.Stdout.Write(bundle.Files[path]); err != nil {
			return err
		}
		if !strings.HasSuffix(string(bundle.Files[path]), "\n") {
			fmt.Fprintln(a.Stdout)
		}
		fmt.Fprintln(a.Stdout)
	}
	return nil
}

func (a *App) writeConfigBundle(bundle configgen.Bundle, output string, force, jsonOutput bool) error {
	root, err := filepath.Abs(output)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(root); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("output must be a real directory: %s", root)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("output directory must not be group/other writable: %s", root)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	} else {
		return err
	}
	written := make([]string, 0, len(bundle.Files))
	for _, relative := range bundle.Paths() {
		if !safeBundlePath(relative) {
			return fmt.Errorf("unsafe generated path %q", relative)
		}
		path := filepath.Join(root, filepath.FromSlash(relative))
		if !force {
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("output file already exists: %s (use --force)", path)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := fsx.AtomicWriteFileInRoot(root, path, bundle.Files[relative], 0o600); err != nil {
			return fmt.Errorf("write %s: %w", relative, err)
		}
		written = append(written, relative)
	}
	if _, ok := bundle.Files["litellm/config.yaml"]; ok {
		fmt.Fprintln(a.Stderr, "warning: litellm/config.yaml contains the original upstream API key; keep it mode 0600")
	}
	if jsonOutput {
		return writeJSON(a.Stdout, map[string]any{"output": root, "files": written})
	}
	fmt.Fprintf(a.Stdout, "generated %d files in %s\n", len(written), root)
	for _, relative := range written {
		fmt.Fprintf(a.Stdout, "  %s\n", relative)
	}
	return nil
}

func safeBundlePath(relative string) bool {
	if relative == "" || filepath.IsAbs(relative) || filepath.Clean(filepath.FromSlash(relative)) != filepath.FromSlash(relative) {
		return false
	}
	for _, part := range strings.Split(relative, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func loadAPIKey(inline, path string) (string, error) {
	if inline != "" && path != "" {
		return "", errors.New("use only one of --api-key and --api-key-file")
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read API key file: %w", err)
		}
		key := strings.TrimRight(string(data), "\r\n")
		if key == "" {
			return "", errors.New("API key file is empty")
		}
		if strings.ContainsAny(key, "\r\n\x00") {
			return "", errors.New("API key file must contain a single line")
		}
		return key, nil
	}
	if strings.TrimSpace(inline) == "" {
		return "", errors.New("--api-key or --api-key-file is required; the original key is written to litellm/config.yaml")
	}
	if strings.ContainsAny(inline, "\r\n\x00") {
		return "", errors.New("API key must not contain control characters")
	}
	return inline, nil
}

func (a *App) runDoctor(ctx context.Context, args []string) error {
	var common commonFlags
	var fix bool
	fs := newFlagSet("doctor")
	addCommonFlags(fs, &common)
	fs.BoolVar(&fix, "fix", false, "install missing prerequisites")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("doctor takes no positional arguments"))
	}
	detector := detect.NewDetector()
	if a.Detector != nil {
		detector = *a.Detector
	}
	detector.GOOS = a.Platform
	detector.GOARCH = a.Arch
	if _, err := detect.ResolveBackend(a.Platform, common.backend); err != nil {
		return usageError(err)
	}
	if fix {
		if common.json {
			return usageError(errors.New("doctor --fix cannot be combined with --json"))
		}
		if !common.dryRun && !common.yes {
			return usageError(errors.New("doctor --fix requires --yes (or --dry-run)"))
		}
		var fixSpinner *spinner
		if a.Platform != "darwin" {
			// Homebrew prints its own progress; apt is silent, so only the
			// Linux package step gets a spinner.
			fixSpinner = a.startSpinner("installing missing prerequisites...")
		}
		err := bootstrap.Fix(ctx, bootstrap.Options{
			GOOS: a.Platform, EUID: a.EUID, LookPath: exec.LookPath, Getenv: a.Getenv,
			Stdout: a.Stdout, Stderr: a.Stderr, DryRun: common.dryRun,
		}, common.backend)
		fixSpinner.Stop()
		if err != nil {
			return err
		}
	}
	spin := a.startSpinner("inspecting host capabilities...")
	report, err := detector.Inspect(common.backend)
	spin.Stop()
	if err != nil {
		return err
	}
	if common.json {
		if err := writeJSON(a.Stdout, report); err != nil {
			return err
		}
	} else {
		color := a.colored(a.Stdout)
		if color {
			fmt.Fprintf(a.Stdout, "%ssandboxctl doctor%s\n", ansiBold, ansiReset)
			fmt.Fprintf(a.Stdout, "%s%s%s\n", ansiDim, strings.Repeat("─", 52), ansiReset)
			fmt.Fprintf(a.Stdout, "  %sOS       %s/%s%s\n", ansiDim, report.OS, report.Arch, ansiReset)
			fmt.Fprintf(a.Stdout, "  %sBackend  %s%s\n\n", ansiDim, report.Backend, ansiReset)
			for _, check := range report.Checks {
				fmt.Fprintf(a.Stdout, "  %s%s%s %-20s %s\n",
					doctorColor(check.Status), doctorIcon(check.Status), ansiReset, check.Name, check.Detail)
			}
			for _, warning := range report.Warnings {
				fmt.Fprintf(a.Stdout, "  %s!%s %s\n", ansiYellow, ansiReset, warning)
			}
			if report.Healthy() {
				fmt.Fprintf(a.Stdout, "\n  %s✔ host is ready%s\n", ansiGreen, ansiReset)
			}
		} else {
			fmt.Fprintf(a.Stdout, "OS: %s/%s\nBackend: %s\n", report.OS, report.Arch, report.Backend)
			for _, check := range report.Checks {
				fmt.Fprintf(a.Stdout, "%-7s %s: %s\n", strings.ToUpper(check.Status), check.Name, check.Detail)
			}
			for _, warning := range report.Warnings {
				fmt.Fprintf(a.Stdout, "WARNING %s\n", warning)
			}
			if report.Healthy() {
				fmt.Fprintln(a.Stdout, "host is ready")
			}
		}
	}
	if !report.Healthy() {
		return &exitError{code: ExitFailure, err: errors.New("doctor found required capabilities that are unavailable")}
	}
	return nil
}

func (a *App) runInstall(ctx context.Context, args []string) error {
	var common commonFlags
	var vmOptions vmFlags
	var cliList, ownerUser, ownerHome, sharedDir string
	var skipCLI bool
	fs := newFlagSet("install")
	addCommonFlags(fs, &common)
	addVMInstallFlags(fs, &vmOptions)
	fs.BoolVar(&skipCLI, "skip-cli", false, "verify and keep the existing sealed CLI runtime")
	fs.StringVar(&cliList, "cli", "", "comma-separated CLIs: claude,kimi,pi,opencode,codex")
	fs.StringVar(&ownerUser, "owner-user", "", "workstation owner account")
	fs.StringVar(&ownerHome, "owner-home", "", "workstation owner home")
	fs.StringVar(&sharedDir, "shared-dir", "", "shared project tree")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("install takes no positional arguments"))
	}
	cfg, err := a.loadConfig(common)
	if err != nil {
		return err
	}
	if cliList != "" {
		cfg.CLIs, err = config.ParseCLIList(cliList)
		if err != nil {
			return usageError(err)
		}
	}
	if ownerUser != "" {
		cfg.OwnerUser = ownerUser
	}
	if ownerHome != "" {
		cfg.OwnerHome = filepath.Clean(ownerHome)
		if sharedDir == "" {
			cfg.SharedDir = filepath.Join(cfg.OwnerHome, "Developer")
		}
		cfg.OwnerSSHKey = filepath.Join(cfg.OwnerHome, ".ssh", "ai-dev-deploy")
	}
	if sharedDir != "" {
		cfg.SharedDir = filepath.Clean(sharedDir)
	}
	resolvedBackend, err := detect.ResolveBackend(a.Platform, cfg.Backend)
	if err != nil {
		return usageError(err)
	}
	if resolvedBackend == "vm" {
		if vmOptions.cpus <= 0 {
			return usageError(errors.New("--vm-cpus must be positive"))
		}
		if vmOptions.artifact == "" {
			vmOptions.artifact = a.Getenv("SANDBOXCTL_LINUX_ARTIFACT")
		}
		if vmOptions.artifact == "" {
			vmOptions.artifact = vm.DefaultArtifact(a.Arch)
		}
	}
	if common.dryRun {
		if err := cfg.Validate(); err != nil {
			return err
		}
		if resolvedBackend == "vm" {
			if err := vm.ValidateConfig(a.vmLimaConfig(cfg, state.VM{}, vmOptions)); err != nil {
				return usageError(fmt.Errorf("invalid VM configuration: %w", err))
			}
		}
	} else if err := cfg.ValidateSystem(a.Platform); err != nil {
		return err
	}
	if !common.dryRun {
		if a.EUID != 0 {
			return errors.New("installing requires root; run with sudo")
		}
		if !common.yes {
			return usageError(errors.New("refusing to change the system without --yes"))
		}
	}
	backends, err := a.backends()
	if err != nil {
		return err
	}
	store := state.Store{Path: cfg.StatePath}
	if resolvedBackend == "vm" {
		lifecycle := a.vmLifecycle(cfg, state.VM{}, vmOptions, skipCLI)
		if common.verbose {
			lifecycle.SetVerbose(a.Stderr)
		}
		value := plan.VMInstall(cfg, plan.VMDeps{
			Host: lifecycle, Launchers: backends.Launchers, Store: store,
			Platform: a.Platform, Backend: resolvedBackend,
		})
		if _, err := a.executePlan(ctx, value, common.dryRun, common.verbose); err != nil {
			return err
		}
		return a.printPlan(value, common)
	}
	value := plan.Install(cfg, plan.Deps{
		Backends: backends, Store: store,
		Platform: a.Platform, Backend: resolvedBackend, SkipRuntime: skipCLI,
	})
	if _, err := a.executePlan(ctx, value, common.dryRun, common.verbose); err != nil {
		return err
	}
	return a.printPlan(value, common)
}

func (a *App) vmLimaConfig(cfg config.Config, record state.VM, options vmFlags) vm.Config {
	instance := options.name
	if instance == "" {
		instance = record.Instance
	}
	if instance == "" {
		instance = vm.DefaultInstance
	}
	guestShared := record.GuestSharedDir
	if guestShared == "" {
		guestShared = vm.GuestSharedDir
	}
	cpus := options.cpus
	if cpus <= 0 {
		cpus = record.CPUs
	}
	if cpus <= 0 {
		cpus = 4
	}
	memory := options.memory
	if memory == "" {
		memory = record.Memory
	}
	if memory == "" {
		memory = "8GiB"
	}
	disk := options.disk
	if disk == "" {
		disk = record.Disk
	}
	if disk == "" {
		disk = "60GiB"
	}
	return vm.Config{
		Instance: instance, Arch: a.Arch, CPUs: cpus,
		Memory: memory, Disk: disk,
		SharedDir: cfg.SharedDir, GuestSharedDir: guestShared,
	}
}

func (a *App) vmLifecycle(cfg config.Config, record state.VM, options vmFlags, skipCLI bool) *vm.Lifecycle {
	if options.artifact == "" {
		options.artifact = a.Getenv("SANDBOXCTL_LINUX_ARTIFACT")
	}
	if options.artifact == "" {
		options.artifact = vm.DefaultArtifact(a.Arch)
	}
	if record.GuestConfig.Version == 0 {
		record.GuestConfig = vm.GuestConfig(cfg)
	}
	lifecycle := vm.NewLifecycle(
		cfg, record, a.vmLimaConfig(cfg, record, options),
		options.artifact, options.artifactSHA, buildinfo.Current(), skipCLI,
	)
	return lifecycle
}

func (a *App) runUpdate(ctx context.Context, args []string) error {
	return a.runStatePlan(ctx, "update", args)
}

func (a *App) runUninstall(ctx context.Context, args []string) error {
	return a.runStatePlan(ctx, "uninstall", args)
}

func (a *App) runStatePlan(ctx context.Context, operation string, args []string) error {
	var common commonFlags
	var vmOptions vmFlags
	var skipCLI bool
	fs := newFlagSet(operation)
	addCommonFlags(fs, &common)
	if operation == "update" {
		fs.BoolVar(&skipCLI, "skip-cli", false, "verify and keep the existing sealed CLI runtime")
		addVMUpdateFlags(fs, &vmOptions)
	} else {
		addVMUninstallFlags(fs, &vmOptions)
	}
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(fmt.Errorf("%s takes no positional arguments", operation))
	}
	store, err := a.stateStore(common)
	if err != nil {
		return err
	}
	st, err := store.Load()
	if err != nil {
		return fmt.Errorf("load state for %s: %w", operation, err)
	}
	if st.Platform != a.Platform {
		return fmt.Errorf("state platform %q does not match current platform %q", st.Platform, a.Platform)
	}
	if !common.dryRun {
		if a.EUID != 0 {
			return fmt.Errorf("%s requires root; run with sudo", operation)
		}
		if !common.yes {
			return usageError(fmt.Errorf("refusing to change the system without --yes"))
		}
	}
	backends, err := a.backends()
	if err != nil {
		return err
	}
	if st.Backend == "vm" {
		if st.VM == nil {
			return errors.New("saved VM state is incomplete")
		}
		lifecycle := a.vmLifecycle(st.Config, *st.VM, vmOptions, skipCLI)
		if common.verbose {
			lifecycle.SetVerbose(a.Stderr)
		}
		if err := vm.ValidateConfig(a.vmLimaConfig(st.Config, *st.VM, vmOptions)); err != nil {
			return usageError(fmt.Errorf("invalid saved VM configuration: %w", err))
		}
		if operation == "uninstall" && st.VM.Version != "" {
			// Restoring a missing guest artifact for uninstall must match the
			// identity recorded at install time, not a later host binary.
			lifecycle.Expected = buildinfo.Info{Version: st.VM.Version, Revision: st.VM.Revision}
			if vmOptions.artifactSHA == "" {
				lifecycle.ArtifactSHA256 = st.VM.ArtifactSHA256
			}
		}
		vmDeps := plan.VMDeps{
			Host: lifecycle, Launchers: backends.Launchers, HostRemoval: backends.Host,
			Store: store, Platform: st.Platform, Backend: st.Backend,
			Previous: st, KeepVM: vmOptions.keepVM,
		}
		var value plan.Plan
		if operation == "update" {
			value = plan.VMUpdate(st, vmDeps)
		} else {
			value = plan.VMUninstall(st, vmDeps)
		}
		if _, err := a.executePlan(ctx, value, common.dryRun, common.verbose); err != nil {
			return err
		}
		return a.printPlan(value, common)
	}
	deps := plan.Deps{Backends: backends, Store: store, Platform: st.Platform, Backend: st.Backend, SkipRuntime: skipCLI}
	var value plan.Plan
	if operation == "update" {
		value = plan.Update(st, deps)
	} else {
		value = plan.Uninstall(st, deps)
	}
	if _, err := a.executePlan(ctx, value, common.dryRun, common.verbose); err != nil {
		return err
	}
	return a.printPlan(value, common)
}

func (a *App) runStatus(args []string) error {
	var common commonFlags
	fs := newFlagSet("status")
	addCommonFlags(fs, &common)
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("status takes no positional arguments"))
	}
	store, err := a.stateStore(common)
	if err != nil {
		return err
	}
	st, err := store.Load()
	if errors.Is(err, os.ErrNotExist) {
		if common.json {
			return writeJSON(a.Stdout, map[string]bool{"installed": false})
		}
		if a.colored(a.Stdout) {
			fmt.Fprintf(a.Stdout, "%ssandboxctl status%s\n", ansiBold, ansiReset)
			fmt.Fprintf(a.Stdout, "%s%s%s\n", ansiDim, strings.Repeat("─", 52), ansiReset)
			fmt.Fprintf(a.Stdout, "  %s● not installed%s\n", ansiYellow, ansiReset)
		} else {
			fmt.Fprintln(a.Stdout, "not installed")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if st.Platform != a.Platform {
		return fmt.Errorf("state platform %q does not match current platform %q", st.Platform, a.Platform)
	}
	if common.json {
		return writeJSON(a.Stdout, map[string]any{"installed": true, "state": st})
	}
	if a.colored(a.Stdout) {
		fmt.Fprintf(a.Stdout, "%ssandboxctl status%s\n", ansiBold, ansiReset)
		fmt.Fprintf(a.Stdout, "%s%s%s\n", ansiDim, strings.Repeat("─", 52), ansiReset)
		fmt.Fprintf(a.Stdout, "  %s✔ installed%s\n", ansiGreen, ansiReset)
		fmt.Fprintf(a.Stdout, "  %splatform  %s%s\n", ansiDim, st.Platform, ansiReset)
		fmt.Fprintf(a.Stdout, "  %sbackend   %s%s\n", ansiDim, st.Backend, ansiReset)
		fmt.Fprintf(a.Stdout, "  %sclis      %s%s\n", ansiDim, strings.Join(st.Runtime.CLIs, ", "), ansiReset)
		if st.VM != nil {
			fmt.Fprintf(a.Stdout, "  %svm        %s (%s)%s\n", ansiDim, st.VM.Instance, st.VM.Provider, ansiReset)
		}
	} else {
		fmt.Fprintf(a.Stdout, "installed: platform=%s backend=%s clis=%s\n",
			st.Platform, st.Backend, strings.Join(st.Runtime.CLIs, ","))
		if st.VM != nil {
			fmt.Fprintf(a.Stdout, "vm: provider=%s instance=%s\n", st.VM.Provider, st.VM.Instance)
		}
	}
	return nil
}

func (a *App) runReview(ctx context.Context, args []string) error {
	var common commonFlags
	fs := newFlagSet("review")
	addCommonFlags(fs, &common)
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 1 || !filepath.IsAbs(fs.Arg(0)) {
		return usageError(errors.New("review requires one absolute file path"))
	}
	if common.json {
		return usageError(errors.New("review emits model text; --json is not supported"))
	}
	if a.Platform != "linux" && a.Platform != "darwin" {
		return fmt.Errorf("sandboxed review is not available on %s yet: %w", a.Platform, plan.ErrNotImplemented)
	}
	if a.EUID != 0 {
		return a.reexecWithSudo("review", args)
	}
	if store, storeErr := a.stateStore(common); storeErr == nil {
		if st, loadErr := store.Load(); loadErr == nil {
			if st.Platform != a.Platform {
				return fmt.Errorf("state platform %q does not match current platform %q", st.Platform, a.Platform)
			}
			if st.Backend == "vm" {
				if st.VM == nil {
					return errors.New("saved VM state is incomplete")
				}
				if !containsCLI(st.Runtime.CLIs, "claude") {
					return errors.New("review requires the claude CLI to be installed")
				}
				reviewCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
				defer cancel()
				lifecycle := a.vmLifecycle(st.Config, *st.VM, vmFlags{}, false)
				if common.verbose {
					lifecycle.SetVerbose(a.Stderr)
				}
				return lifecycle.Review(reviewCtx, fs.Arg(0), a.Stdout, a.Stderr)
			}
		}
	}
	cfg, clis, err := a.reviewConfig(common)
	if err != nil {
		return err
	}
	if !containsCLI(clis, "claude") {
		return errors.New("review requires the claude CLI to be installed")
	}
	backends, err := a.backends()
	if err != nil {
		return err
	}
	reviewCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	prepared, err := backends.Review.Prepare(reviewCtx, cfg, fs.Arg(0))
	if err != nil {
		return err
	}
	if prepared.Cleanup != nil {
		defer prepared.Cleanup()
	}
	argv, err := backends.Sandbox.Wrap(reviewCtx, prepared.Spec)
	if err != nil {
		return err
	}
	credential, err := credentialFor(cfg.AIUser)
	if err != nil {
		return err
	}
	_, err = (runner.OSRunner{}).Run(reviewCtx, runner.Command{
		Path:       argv[0],
		Args:       argv[1:],
		Env:        []string{},
		ExtraFiles: prepared.Files,
		Credential: credential,
		Stdout:     a.Stdout,
		Stderr:     a.Stderr,
	})
	if err != nil {
		return fmt.Errorf("review failed: %w", err)
	}
	return nil
}

func (a *App) runEnter(ctx context.Context, args []string) error {
	var common commonFlags
	var tool, startDir string
	fs := newFlagSet("enter")
	addCommonFlags(fs, &common)
	fs.StringVar(&tool, "tool", "", "claude, kimi, pi, opencode, or codex")
	fs.StringVar(&startDir, "start-dir", "", "starting directory inside the shared tree")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	tools, err := config.ParseCLIList(tool)
	if err != nil || len(tools) != 1 {
		return usageError(errors.New("enter requires exactly one --tool"))
	}
	tool = tools[0]
	if startDir != "" && !filepath.IsAbs(startDir) {
		return usageError(errors.New("start-dir must be absolute"))
	}
	if a.Platform != "linux" && a.Platform != "darwin" {
		return fmt.Errorf("sandbox entry is not available on %s: %w", a.Platform, plan.ErrNotImplemented)
	}
	if a.EUID != 0 {
		return a.reexecWithSudo("enter", args)
	}
	store, err := a.stateStore(common)
	if err != nil {
		return err
	}
	st, err := store.Load()
	if err != nil {
		return fmt.Errorf("load state for enter: %w", err)
	}
	if st.Platform != a.Platform {
		return fmt.Errorf("state platform %q does not match current platform %q", st.Platform, a.Platform)
	}
	if st.Backend == "vm" {
		if st.VM == nil {
			return errors.New("saved VM state is incomplete")
		}
		if !containsCLI(st.Runtime.CLIs, tool) {
			return fmt.Errorf("%s is not installed", tool)
		}
		if startDir == "" {
			if wd, err := os.Getwd(); err == nil {
				if resolved, err := filepath.EvalSymlinks(wd); err == nil && shared.InsideShared(st.Config, resolved) {
					startDir = wd
				}
			}
		}
		lifecycle := a.vmLifecycle(st.Config, *st.VM, vmFlags{}, false)
		if common.verbose {
			lifecycle.SetVerbose(a.Stderr)
		}
		return lifecycle.Enter(ctx, tool, startDir, fs.Args(), a.Stdin, a.Stdout, a.Stderr)
	}
	if a.Platform == "darwin" && st.Backend != "seatbelt" {
		return errors.New("unsupported macOS backend in saved state")
	}
	if !containsCLI(st.Runtime.CLIs, tool) {
		return fmt.Errorf("%s is not installed", tool)
	}
	if startDir == "" {
		if wd, err := os.Getwd(); err == nil {
			if resolved, err := resolveStartDir(st.Config, wd); err == nil {
				startDir = resolved
			}
		}
	}
	resolvedStart, err := resolveStartDir(st.Config, startDir)
	if err != nil {
		return err
	}
	spec, err := buildEnterSpec(st, a.Platform, tool, resolvedStart, fs.Args())
	if err != nil {
		return err
	}
	backends, err := a.backends()
	if err != nil {
		return err
	}
	argv, err := backends.Sandbox.Wrap(ctx, spec)
	if err != nil {
		return err
	}
	return execAsAI(a.Platform, st.Config.AIUser, argv)
}

func (a *App) reexecWithSudo(command string, args []string) error {
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return fmt.Errorf("%s must be started through sudo or as root", command)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Do not re-enter through the argv0 launcher symlink (pi-secure,
	// ai-review-file, ...): sudo would see the symlink name and dispatch the
	// command a second time, leaking launcher arguments into the tool.
	if resolved, resolveErr := filepath.EvalSymlinks(self); resolveErr == nil {
		self = resolved
	}
	argv := append([]string{sudo, self, command}, args...)
	return syscall.Exec(sudo, argv, os.Environ())
}

func credentialFor(username string) (*syscall.Credential, error) {
	account, err := user.Lookup(username)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", username, err)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse UID for %s: %w", username, err)
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse GID for %s: %w", username, err)
	}
	groupIDs, err := account.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("read groups for %s: %w", username, err)
	}
	groups := make([]uint32, 0, len(groupIDs))
	for _, value := range groupIDs {
		parsed, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("parse group ID %q: %w", value, err)
		}
		groups = append(groups, uint32(parsed))
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}, nil
}

func execAsAI(platform, user string, argv []string) error {
	if len(argv) == 0 {
		return errors.New("empty sandbox command")
	}
	candidates := []string{"runuser", "sudo"}
	if platform == "darwin" {
		candidates = []string{"sudo", "runuser"}
	}
	dropper := ""
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			dropper = path
			break
		}
	}
	if dropper == "" {
		return errors.New("runuser or sudo is required to drop privileges")
	}
	args := []string{dropper, "-u", user, "--"}
	args = append(args, argv...)
	return syscall.Exec(dropper, args, os.Environ())
}

func buildEnterSpec(st state.State, platform, tool, startDir string, args []string) (base.Spec, error) {
	cfg := st.Config
	program := filepath.Join(cfg.RuntimeRoot, "bin", tool)
	if info, err := os.Stat(program); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return base.Spec{}, fmt.Errorf("missing executable: %s", program)
	}
	readOnly := coreruntime.ReadOnlyPaths(cfg)
	var mounts []base.BindMount
	var writable []string
	if platform == "darwin" {
		writable = []string{cfg.SharedDir}
	} else {
		mounts = []base.BindMount{{
			Source: cfg.SharedSource, Target: cfg.SharedDir, ReadOnly: false,
		}}
	}
	if resolved, ok := coreruntime.ResolvConf(); ok && platform == "linux" {
		mounts = append(mounts, base.BindMount{
			Source: resolved, Target: "/etc/resolv.conf", ReadOnly: true,
		})
	}
	env := coreruntime.SandboxEnv(cfg)
	if platform == "darwin" {
		env["TMPDIR"] = cfg.TmpRoot
	}
	if _, err := os.Stat(coreruntime.OpenCodeConfigPath(cfg)); err == nil {
		env["OPENCODE_CONFIG"] = coreruntime.OpenCodeConfigPath(cfg)
	}
	argv := sandboxEntrypoint(cfg, program, args)
	return base.Spec{
		Argv:          argv,
		Cwd:           startDir,
		Env:           env,
		ReadOnlyPaths: readOnly,
		WritablePaths: writable,
		BindMounts:    mounts,
		Home:          cfg.AIHome,
		Tmp:           cfg.TmpRoot,
		Workspace:     cfg.SharedDir,
		RuntimeRoot:   cfg.RuntimeRoot,
		Network:       base.NetworkOpen,
		ReviewFD:      -1,
	}, nil
}

func sandboxEntrypoint(cfg config.Config, program string, args []string) []string {
	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/usr/bin/bash"
	}
	script := `load=$1
secrets=$2
shift 2
if [[ $load == 1 && -f $secrets ]]; then
    set -a
    . "$secrets" || {
        printf "Cannot load secrets file: %s\n" "$secrets" >&2
        exit 1
    }
    set +a
fi
if [[ -z ${LITELLM_API_KEY:-} && -n ${LITTLE_LLM_API_KEY:-} ]]; then
    LITELLM_API_KEY=$LITTLE_LLM_API_KEY
    export LITELLM_API_KEY
fi
exec "$@"`
	argv := []string{shell, "--noprofile", "--norc", "-c", script, "sandboxctl", "1", coreruntime.SecretsPath(cfg), program}
	return append(argv, args...)
}

func resolveStartDir(cfg config.Config, raw string) (string, error) {
	if raw == "" {
		return cfg.SharedDir, nil
	}
	if !filepath.IsAbs(raw) || filepath.Clean(raw) != raw {
		return "", errors.New("start-dir must be a clean absolute path")
	}
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("resolve start-dir: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", errors.New("start-dir must be a directory")
	}
	switch {
	case shared.InsideShared(cfg, resolved):
		rel, err := filepath.Rel(cfg.SharedDir, resolved)
		if err != nil {
			return "", err
		}
		return filepath.Join(cfg.SharedDir, rel), nil
	case resolved == cfg.SharedSource || strings.HasPrefix(resolved, cfg.SharedSource+string(filepath.Separator)):
		rel, err := filepath.Rel(cfg.SharedSource, resolved)
		if err != nil {
			return "", err
		}
		return filepath.Join(cfg.SharedDir, rel), nil
	default:
		return "", errors.New("start-dir must be inside the shared tree")
	}
}

func containsCLI(clis []string, wanted string) bool {
	for _, cli := range clis {
		if cli == wanted {
			return true
		}
	}
	return false
}

func (a *App) backends() (base.Backends, error) {
	switch a.Platform {
	case "linux":
		return linux.BackendsWithDeps(linux.Deps{}), nil
	case "darwin":
		return darwin.Backends(), nil
	default:
		return base.Backends{}, fmt.Errorf("unsupported platform %q", a.Platform)
	}
}

func (a *App) loadConfig(common commonFlags) (config.Config, error) {
	var cfg config.Config
	var err error
	if common.configPath != "" {
		cfg, err = config.Load(common.configPath)
	} else {
		var owner, home string
		owner, home, err = a.owner()
		cfg = config.Default(a.Platform, owner, home)
	}
	if err != nil {
		return config.Config{}, err
	}
	if common.backendSet || common.configPath == "" {
		cfg.Backend = common.backend
	}
	if common.statePath != "" || common.configPath == "" {
		cfg.StatePath = a.statePath(common)
	}
	return cfg, nil
}

func (a *App) owner() (string, string, error) {
	name := a.Getenv("SUDO_USER")
	if name == "" {
		name = a.Getenv("USER")
	}
	if name == "" {
		return "", "", errors.New("cannot determine owner; set USER or use --config")
	}
	account, err := user.Lookup(name)
	if err != nil {
		return "", "", fmt.Errorf("look up owner %s: %w", name, err)
	}
	return name, account.HomeDir, nil
}

func (a *App) statePath(common commonFlags) string {
	if common.statePath != "" {
		return common.statePath
	}
	if a.Platform == "darwin" {
		return "/Library/Application Support/ai-sandbox/state.json"
	}
	return "/var/lib/ai-sandbox/state.json"
}

func (a *App) stateStore(common commonFlags) (state.Store, error) {
	if common.statePath == "" && common.configPath != "" {
		cfg, err := config.Load(common.configPath)
		if err != nil {
			return state.Store{}, fmt.Errorf("load config for state path: %w", err)
		}
		return state.Store{Path: cfg.StatePath}, nil
	}
	return state.Store{Path: a.statePath(common)}, nil
}

func (a *App) executePlan(ctx context.Context, value plan.Plan, dryRun, verbose bool) (plan.Result, error) {
	if dryRun {
		return plan.Execute(ctx, value, true)
	}
	if verbose {
		return plan.ExecuteWithProgress(ctx, value, false, func(phase, name string) {
			fmt.Fprintf(a.Stderr, "==> %s: %s\n", phase, name)
		})
	}
	spin := a.startSpinner(value.Operation + ": starting")
	defer spin.Stop()
	return plan.ExecuteWithProgress(ctx, value, false, func(phase, name string) {
		if phase == "rollback" {
			spin.Set(value.Operation + " · rollback: " + name)
			return
		}
		spin.Set(value.Operation + " · " + name)
	})
}

func (a *App) reviewConfig(common commonFlags) (config.Config, []string, error) {
	store, err := a.stateStore(common)
	if err == nil {
		if st, loadErr := store.Load(); loadErr == nil {
			if st.Platform != a.Platform {
				return config.Config{}, nil, fmt.Errorf("state platform %q does not match current platform %q", st.Platform, a.Platform)
			}
			return st.Config, st.Runtime.CLIs, nil
		} else if errors.Is(loadErr, os.ErrNotExist) {
			if common.statePath != "" {
				return config.Config{}, nil, fmt.Errorf("state not found: %w", loadErr)
			}
		} else {
			return config.Config{}, nil, fmt.Errorf("load state for review: %w", loadErr)
		}
	} else if common.statePath != "" || common.configPath != "" {
		return config.Config{}, nil, err
	}
	cfg, err := a.loadConfig(common)
	if err != nil {
		return config.Config{}, nil, err
	}
	return cfg, cfg.CLIs, nil
}

func (a *App) printPlan(value plan.Plan, common commonFlags) error {
	result := plan.Result{Operation: value.Operation, DryRun: common.dryRun}
	for _, action := range value.Actions {
		result.Steps = append(result.Steps, action.Name())
	}
	if common.json {
		return writeJSON(a.Stdout, result)
	}
	status := "applied"
	if common.dryRun {
		status = "dry-run"
	}
	if a.colored(a.Stdout) {
		fmt.Fprintf(a.Stdout, "%ssandboxctl%s\n", ansiBold, ansiReset)
		fmt.Fprintf(a.Stdout, "%s%s%s\n", ansiDim, strings.Repeat("─", 52), ansiReset)
		fmt.Fprintf(a.Stdout, "%s✔%s %s %s\n", ansiGreen, ansiReset, value.Operation, status)
		for index, action := range value.Actions {
			fmt.Fprintf(a.Stdout, "  %s%2d.%s %s\n", ansiDim, index+1, ansiReset, action.Name())
		}
		label := "actions"
		if common.dryRun {
			label = "planned actions"
		}
		fmt.Fprintf(a.Stdout, "\n  %s%d %s%s\n", ansiDim, len(value.Actions), label, ansiReset)
		return nil
	}
	fmt.Fprintf(a.Stdout, "%s (%s)\n", value.Operation, status)
	for _, action := range value.Actions {
		fmt.Fprintf(a.Stdout, "  - %s\n", action.Name())
	}
	return nil
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func addVMInstallFlags(fs *flag.FlagSet, value *vmFlags) {
	fs.StringVar(&value.artifact, "linux-artifact", "", "Linux sandboxctl binary for the VM guest")
	fs.StringVar(&value.artifactSHA, "linux-artifact-sha256", "", "expected SHA-256 of the Linux guest artifact")
	fs.StringVar(&value.name, "vm-name", vm.DefaultInstance, "Lima instance name")
	fs.IntVar(&value.cpus, "vm-cpus", 4, "guest CPU count")
	fs.StringVar(&value.memory, "vm-memory", "8GiB", "guest memory")
	fs.StringVar(&value.disk, "vm-disk", "60GiB", "guest disk size")
}

func addVMUpdateFlags(fs *flag.FlagSet, value *vmFlags) {
	fs.StringVar(&value.artifact, "linux-artifact", "", "Linux sandboxctl binary for the VM guest")
	fs.StringVar(&value.artifactSHA, "linux-artifact-sha256", "", "expected SHA-256 of the Linux guest artifact")
}

func addVMUninstallFlags(fs *flag.FlagSet, value *vmFlags) {
	fs.StringVar(&value.artifact, "linux-artifact", "", "Linux sandboxctl binary for the VM guest")
	fs.StringVar(&value.artifactSHA, "linux-artifact-sha256", "", "expected SHA-256 of the Linux guest artifact")
	fs.BoolVar(&value.keepVM, "keep-vm", false, "keep the Lima instance after guest uninstall")
}

func addCommonFlags(fs *flag.FlagSet, common *commonFlags) {
	if common.backend == "" {
		common.backend = "auto"
	}
	fs.BoolVar(&common.dryRun, "dry-run", common.dryRun, "show planned actions without changing the system")
	fs.BoolVar(&common.yes, "yes", common.yes, "apply without confirmation")
	fs.BoolVar(&common.yes, "y", common.yes, "alias for --yes")
	fs.BoolVar(&common.json, "json", common.json, "machine-readable JSON output")
	fs.BoolVar(&common.noColor, "no-color", common.noColor, "disable ANSI colors")
	fs.BoolVar(&common.verbose, "verbose", common.verbose, "enable verbose diagnostics")
	fs.Func("backend", "native, vm, or auto", func(value string) error {
		common.backend = value
		common.backendSet = true
		return nil
	})
	fs.StringVar(&common.configPath, "config", common.configPath, "load a JSON configuration")
	fs.StringVar(&common.statePath, "state", common.statePath, "override the state file path")
}

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

func (a *App) colored(writer io.Writer) bool {
	if a.noColor {
		return false
	}
	if a.forceColor {
		return true
	}
	if a.Getenv != nil && a.Getenv("NO_COLOR") != "" {
		return false
	}
	file, ok := writer.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func doctorColor(status string) string {
	switch status {
	case detect.Pass:
		return ansiGreen
	case detect.Warn:
		return ansiYellow
	default:
		return ansiRed
	}
}

func doctorIcon(status string) string {
	switch status {
	case detect.Pass:
		return "✔"
	case detect.Warn:
		return "!"
	default:
		return "✖"
	}
}

func writeJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func usageError(err error) error {
	return &exitError{code: ExitUsage, err: err}
}

func (a *App) fail(code int, err error) int {
	if a.jsonErrors {
		if jsonErr := writeJSON(a.Stderr, map[string]any{
			"error": err.Error(), "exit_code": code,
		}); jsonErr == nil {
			return code
		}
	}
	if a.colored(a.Stderr) {
		color := ansiRed
		symbol := "✖"
		if code == ExitUnavailable {
			color = ansiYellow
			symbol = "●"
		}
		fmt.Fprintf(a.Stderr, "%s%s sandboxctl: %v%s\n", color, symbol, err, ansiReset)
		return code
	}
	fmt.Fprintf(a.Stderr, "sandboxctl: %v\n", err)
	return code
}

func (a *App) printUsage() {
	if a.colored(a.Stdout) {
		fmt.Fprintf(a.Stdout, "%ssandboxctl%s\n", ansiBold, ansiReset)
		fmt.Fprintf(a.Stdout, "%s%s%s\n", ansiDim, strings.Repeat("─", 52), ansiReset)
	}
	fmt.Fprintln(a.Stdout, `Usage: sandboxctl COMMAND [OPTIONS]

Commands:
  version                print the sandboxctl build identity
  config generate        generate LiteLLM and installer gateway configs
  config apply           install a generated bundle into the sandbox
  gateway up|down|status manage the local LiteLLM proxy
  doctor                 inspect host capabilities (read-only)
  doctor --fix --yes     install missing prerequisites
  install --cli LIST     plan or install selected coding CLIs
  update                 update from saved state (requires root + --yes)
  uninstall              remove integration recorded in saved state
  status                 show saved installation state
  review FILE            read-only single-file review
  enter --tool NAME      internal sandbox entry

Mutating commands require root and --yes.
Common options: --dry-run, --yes, --json, --no-color, --verbose,
                --backend native|vm|auto, --config FILE, --state FILE
install/update: --skip-cli keeps the existing sealed runtime.
macOS VM: --linux-artifact PATH, --linux-artifact-sha256 DIGEST,
          --vm-name NAME, --vm-cpus N, --vm-memory SIZE, --vm-disk SIZE
uninstall: --keep-vm keeps the Lima instance after guest cleanup.
config generate: --tool LIST --model [ALIAS=]PROVIDER/MODEL
                 --api-key KEY|--api-key-file FILE [--output DIR]
                 missing values and an optional API host are prompted for
                 in a terminal
config apply: --bundle DIR (installs configs and gateway key)
gateway: up [--bundle DIR] applies configs and starts LiteLLM in the
         background; down stops it; status reports pid, config, log, health`)
}
