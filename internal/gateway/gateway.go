// Package gateway manages the local LiteLLM proxy started by sandboxctl.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/fsx"
	"github.com/QNester/ai-dev-security-setup/internal/runner"
)

const (
	// DefaultPort is used when the configured gateway URL has no port.
	DefaultPort = "4000"
	// StopTimeout is how long a graceful shutdown may take.
	StopTimeout = 10 * time.Second
	// StartTimeout is how long LiteLLM may take to answer /v1/models.
	StartTimeout = 30 * time.Second
	logTailBytes = 8 << 10
)

// Paths are the owner-owned files managed by config apply and gateway.
type Paths struct {
	Dir    string
	Config string
	Env    string
	PID    string
	Log    string
}

// PathsFor returns the managed gateway paths for an owner home.
func PathsFor(ownerHome string) Paths {
	dir := filepath.Join(ownerHome, ".config", "ai-sandbox", "litellm")
	return Paths{
		Dir:    dir,
		Config: filepath.Join(dir, "config.yaml"),
		Env:    filepath.Join(dir, "env"),
		PID:    filepath.Join(dir, "run", "litellm.pid"),
		Log:    filepath.Join(dir, "run", "litellm.log"),
	}
}

// Status describes the managed LiteLLM process.
type Status struct {
	Running    bool   `json:"running"`
	Healthy    bool   `json:"healthy"`
	Stale      bool   `json:"stale,omitempty"`
	PID        int    `json:"pid,omitempty"`
	URL        string `json:"url"`
	ConfigPath string `json:"config_path"`
	EnvPath    string `json:"env_path"`
	LogPath    string `json:"log_path"`
	Started    bool   `json:"started,omitempty"`
	DryRun     bool   `json:"dry_run,omitempty"`
}

// Options configures gateway operations.
type Options struct {
	Config       config.Config
	DryRun       bool
	ForceRestart bool
	Bind         string // optional bind address for LiteLLM
	Binary       string // test override; empty discovers litellm
	LookPath     func(string) (string, error)
	Client       *http.Client
	Out          io.Writer
}

// Up starts LiteLLM in the background and waits until it answers the models
// endpoint. Starting an already healthy instance is a no-op.
func Up(ctx context.Context, options Options) (Status, error) {
	paths, host, port, endpoint, key, err := prepare(options)
	if err != nil {
		return Status{}, err
	}
	status := Status{
		URL: options.Config.LiteLLMBaseURL, ConfigPath: paths.Config, EnvPath: paths.Env,
		LogPath: paths.Log, DryRun: options.DryRun,
	}
	existing, err := Inspect(ctx, options)
	if err != nil {
		return Status{}, err
	}
	if existing.Running && existing.Healthy && !options.ForceRestart {
		existing.Started = false
		return existing, nil
	}
	if existing.Running {
		if _, err := Down(ctx, options); err != nil {
			return Status{}, fmt.Errorf("stop running gateway: %w", err)
		}
	}
	if options.DryRun {
		return status, nil
	}
	if status.Stale {
		_ = os.Remove(paths.PID)
	}
	uid, gid, err := ownerIDs(options.Config)
	if err != nil {
		return Status{}, err
	}
	if err := ensureOwnerDir(paths.Dir, uid, gid); err != nil {
		return Status{}, err
	}
	if err := ensureOwnerDir(filepath.Dir(paths.PID), uid, gid); err != nil {
		return Status{}, err
	}
	logFile, err := openOwnerFile(paths.Log, uid, gid)
	if err != nil {
		return Status{}, fmt.Errorf("open LiteLLM log: %w", err)
	}
	defer logFile.Close()

	binary, err := litellmBinary(ctx, options, uid, gid)
	if err != nil {
		return Status{}, err
	}
	command := exec.Command(binary, "--config", paths.Config, "--host", host, "--port", port)
	command.Env = []string{
		"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
		"HOME=" + options.Config.OwnerHome,
		"LITELLM_MASTER_KEY=" + key,
		"LITELLM_LOG=INFO",
		"PYTHONUNBUFFERED=1",
	}
	command.Stdin = nil
	command.Stdout = logFile
	command.Stderr = logFile
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if os.Geteuid() == 0 {
		command.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	if err := command.Start(); err != nil {
		return Status{}, fmt.Errorf("start LiteLLM: %w", err)
	}
	pid := command.Process.Pid
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()

	if err := writeOwnerFile(paths.PID, []byte(strconv.Itoa(pid)+"\n"), uid, gid); err != nil {
		kill(pid)
		return Status{}, err
	}
	if err := waitHealthy(ctx, options.Client, healthEndpoint(endpoint, host), key, exited); err != nil {
		kill(pid)
		_ = os.Remove(paths.PID)
		return Status{}, fmt.Errorf("LiteLLM did not become ready: %w%s", err, logSuffix(paths.Log))
	}
	status.Running = true
	status.Healthy = true
	status.PID = pid
	status.Started = true
	return status, nil
}

// Down stops a managed LiteLLM process.
func Down(ctx context.Context, options Options) (Status, error) {
	paths := PathsFor(options.Config.OwnerHome)
	status, err := Inspect(ctx, options)
	if err != nil {
		return Status{}, err
	}
	if !status.Running {
		if status.Stale && !options.DryRun {
			_ = os.Remove(paths.PID)
		}
		return status, nil
	}
	if options.DryRun {
		return status, nil
	}
	if options.Config.OwnerUser == "root" {
		return Status{}, errors.New("refusing to manage a gateway owned by root")
	}
	pid := status.PID
	term := func() error {
		if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil {
			return syscall.Kill(pid, syscall.SIGTERM)
		}
		return nil
	}
	if err := term(); err != nil && !errors.Is(err, syscall.ESRCH) {
		return Status{}, err
	}
	deadline := time.Now().Add(StopTimeout)
	for time.Now().Before(deadline) {
		if !alive(pid) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if alive(pid) {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	_ = os.Remove(paths.PID)
	status.Running = false
	status.Healthy = false
	status.PID = 0
	return status, nil
}

// Inspect reports the managed process without mutating it.
func Inspect(ctx context.Context, options Options) (Status, error) {
	paths := PathsFor(options.Config.OwnerHome)
	status := Status{
		URL: options.Config.LiteLLMBaseURL, ConfigPath: paths.Config,
		EnvPath: paths.Env, LogPath: paths.Log,
	}
	data, err := fsx.SafeOpenRegular(paths.PID)
	if errors.Is(err, os.ErrNotExist) {
		return status, nil
	}
	if err != nil {
		return Status{}, fmt.Errorf("read gateway pid: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(data, 64))
	closeErr := data.Close()
	if readErr != nil {
		return Status{}, readErr
	}
	if closeErr != nil {
		return Status{}, closeErr
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return Status{}, errors.New("gateway pid file is invalid")
	}
	status.PID = pid
	if !alive(pid) || !processMatches(pid, paths.Config) {
		status.Stale = true
		status.PID = 0
		return status, nil
	}
	status.Running = true
	key, err := readEnvKey(paths.Env)
	if err != nil {
		return status, nil
	}
	client := options.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	healthURL := endpoint(options.Config.LiteLLMBaseURL)
	if parsed, parseErr := url.Parse(options.Config.LiteLLMBaseURL); parseErr == nil {
		healthURL = healthEndpoint(healthURL, parsed.Hostname())
	}
	status.Healthy = healthy(ctx, client, healthURL, key)
	if !status.Healthy {
		status.Healthy = healthy(ctx, client, healthEndpoint(healthURL, "127.0.0.1"), key)
	}
	return status, nil
}

func prepare(options Options) (Paths, string, string, string, string, error) {
	paths := PathsFor(options.Config.OwnerHome)
	if info, err := os.Lstat(paths.Config); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Paths{}, "", "", "", "", fmt.Errorf(
				"LiteLLM config is missing: %s\nrun: sudo sandboxctl config apply --bundle DIR\nor:  sudo sandboxctl gateway up --bundle DIR",
				paths.Config,
			)
		}
		return Paths{}, "", "", "", "", err
	} else if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return Paths{}, "", "", "", "", errors.New("LiteLLM config must be a mode 0600 regular file")
	}
	parsed, err := url.Parse(options.Config.LiteLLMBaseURL)
	if err != nil || parsed.Host == "" {
		return Paths{}, "", "", "", "", errors.New("invalid litellm_base_url")
	}
	if parsed.Scheme != "http" {
		return Paths{}, "", "", "", "", errors.New("managed LiteLLM supports only http gateway URLs")
	}
	host := parsed.Hostname()
	if host == "" {
		host = "127.0.0.1"
	}
	if options.Bind != "" {
		host = options.Bind
	}
	port := parsed.Port()
	if port == "" {
		port = DefaultPort
	}
	key, err := readEnvKey(paths.Env)
	if err != nil {
		return Paths{}, "", "", "", "", err
	}
	return paths, host, port, endpoint(options.Config.LiteLLMBaseURL), key, nil
}

func endpoint(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	path := strings.TrimRight(parsed.Path, "/")
	if !strings.HasSuffix(path, "/v1") {
		path += "/v1"
	}
	parsed.Path = path + "/models"
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func healthHost(host string) string {
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		return "127.0.0.1"
	}
	return host
}

func healthEndpoint(raw, bindHost string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := healthHost(bindHost)
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if port := parsed.Port(); port != "" {
		parsed.Host = host + ":" + port
	} else {
		parsed.Host = host
	}
	return parsed.String()
}

func readEnvKey(path string) (string, error) {
	file, err := fsx.SafeOpenRegular(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("gateway environment is missing: %s (run sandboxctl config apply)", path)
		}
		return "", fmt.Errorf("read gateway environment: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("gateway environment must be mode 0600")
	}
	data, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		name, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(name) != "LITELLM_MASTER_KEY" {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value == "" {
			return "", errors.New("LITELLM_MASTER_KEY is empty")
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return "", errors.New("LITELLM_MASTER_KEY contains control characters")
		}
		return value, nil
	}
	return "", errors.New("LITELLM_MASTER_KEY is missing from the gateway environment")
}

func ownerIDs(cfg config.Config) (int, int, error) {
	if cfg.OwnerUser == "" || cfg.OwnerUser == "root" {
		return 0, 0, errors.New("gateway must be owned by the workstation owner, not root")
	}
	account, err := user.Lookup(cfg.OwnerUser)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return 0, 0, err
	}
	if os.Geteuid() != 0 && os.Geteuid() != uid {
		return 0, 0, errors.New("run gateway as the workstation owner or through sudo")
	}
	return uid, gid, nil
}

func litellmBinary(ctx context.Context, options Options, uid, gid int) (string, error) {
	if options.Binary != "" {
		if !filepath.IsAbs(options.Binary) {
			return "", errors.New("LiteLLM binary override must be absolute")
		}
		return options.Binary, nil
	}
	lookPath := options.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if path, err := lookPath("litellm"); err == nil && filepath.IsAbs(path) {
		return path, nil
	}
	for _, path := range []string{
		"/opt/homebrew/bin/litellm",
		"/usr/local/bin/litellm",
		filepath.Join(options.Config.OwnerHome, ".local", "bin", "litellm"),
	} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path, nil
		}
	}
	return installLiteLLM(ctx, options, uid, gid)
}

// installLiteLLM provisions a private virtual environment for the owner
// account. The operator should not have to install the Python package by hand.
func installLiteLLM(ctx context.Context, options Options, uid, gid int) (string, error) {
	venv := filepath.Join(options.Config.OwnerHome, ".local", "share", "ai-sandbox", "litellm-venv")
	binary := filepath.Join(venv, "bin", "litellm")
	if info, err := os.Stat(binary); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
		return binary, nil
	}
	python, err := findPython(options)
	if err != nil {
		return "", err
	}
	if err := ensureOwnerDir(filepath.Dir(venv), uid, gid); err != nil {
		return "", err
	}
	out := options.Out
	if out == nil {
		out = io.Discard
	}
	fmt.Fprintf(out, "installing LiteLLM into %s\n", venv)
	env := []string{
		"HOME=" + options.Config.OwnerHome,
		"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
		"PIP_NO_INPUT=1",
	}
	run := func(args ...string) (runner.Result, error) {
		command := runner.Command{Path: python, Args: args, Env: env, Stdout: out, Stderr: out, MaxOutputBytes: 4 << 20}
		if os.Geteuid() == 0 {
			command.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
		}
		return (runner.OSRunner{}).Run(ctx, command)
	}
	if _, err := run("-m", "venv", venv); err != nil {
		return "", fmt.Errorf("create LiteLLM virtual environment: %w", err)
	}
	pip := filepath.Join(venv, "bin", "python")
	if _, err := (runner.OSRunner{}).Run(ctx, runner.Command{
		Path: pip, Args: []string{"-m", "pip", "install", "--no-input", "litellm[proxy]"},
		Env: env, Stdout: out, Stderr: out, MaxOutputBytes: 4 << 20,
		Credential: credentialIfRoot(uid, gid),
	}); err != nil {
		return "", fmt.Errorf("install LiteLLM: %w", err)
	}
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", errors.New("LiteLLM installation finished without a litellm executable")
	}
	return binary, nil
}

func findPython(options Options) (string, error) {
	lookPath := options.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if path, err := lookPath("python3"); err == nil && filepath.IsAbs(path) {
		return path, nil
	}
	for _, path := range []string{"/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path, nil
		}
	}
	return "", errors.New("python3 is required to install LiteLLM")
}

func credentialIfRoot(uid, gid int) *syscall.Credential {
	if os.Geteuid() != 0 {
		return nil
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
}

func waitHealthy(ctx context.Context, client *http.Client, endpoint, key string, exited <-chan error) error {
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	deadline := time.Now().Add(StartTimeout)
	for {
		select {
		case err := <-exited:
			if err == nil {
				err = errors.New("process exited")
			}
			return err
		default:
		}
		if healthy(ctx, client, endpoint, key) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for /v1/models")
		}
		select {
		case err := <-exited:
			if err == nil {
				err = errors.New("process exited")
			}
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func healthy(ctx context.Context, client *http.Client, endpoint, key string) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	request.Header.Set("Authorization", "Bearer "+key)
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	return response.StatusCode >= 200 && response.StatusCode < 300
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func processMatches(pid int, configPath string) bool {
	var commandLine string
	if data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil {
		commandLine = strings.ReplaceAll(string(data), "\x00", " ")
	} else {
		result, err := (runner.OSRunner{}).Run(context.Background(), runner.Command{
			Path: "/bin/ps", Args: []string{"-p", strconv.Itoa(pid), "-o", "command="},
			Env: []string{"PATH=/usr/bin:/bin"},
		})
		if err != nil {
			return false
		}
		commandLine = result.Stdout
	}
	return strings.Contains(commandLine, "litellm") && strings.Contains(commandLine, configPath)
}

func kill(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func ensureOwnerDir(path string, uid, gid int) error {
	var created []string
	current := path
	for {
		info, err := os.Lstat(current)
		if err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s is not a real directory", current)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		created = append(created, current)
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	for index := len(created) - 1; index >= 0; index-- {
		if err := os.Mkdir(created[index], 0o700); err != nil {
			return err
		}
		if err := os.Chown(created[index], uid, gid); err != nil {
			return err
		}
	}
	if err := os.Chown(path, uid, gid); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func openOwnerFile(path string, uid, gid int) (*os.File, error) {
	if err := ensureOwnerDir(filepath.Dir(path), uid, gid); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chown(uid, gid); err != nil {
		file.Close()
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func writeOwnerFile(path string, data []byte, uid, gid int) error {
	if err := ensureOwnerDir(filepath.Dir(path), uid, gid); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".sandboxctl-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if err := file.Chown(uid, gid); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

func logSuffix(path string) string {
	file, err := fsx.SafeOpenRegular(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return ""
	}
	offset := info.Size() - logTailBytes
	if offset < 0 {
		offset = 0
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(file, logTailBytes))
	if err != nil || len(data) == 0 {
		return ""
	}
	return "\n" + strings.TrimSpace(string(data))
}
