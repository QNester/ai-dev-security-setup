package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func testOptions(t *testing.T) (Options, Paths) {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if current.Uid == "0" {
		t.Skip("gateway process tests need a non-root account")
	}
	ownerHome := t.TempDir()
	cfg := config.Default("linux", current.Username, ownerHome)
	cfg.LiteLLMBaseURL = "http://127.0.0.1:1/v1"
	paths := PathsFor(ownerHome)
	if err := os.MkdirAll(paths.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, []byte("model_list: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Env, []byte("LITELLM_MASTER_KEY=sk-test-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Options{Config: cfg}, paths
}

func TestEndpoint(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:4000/v1":        "http://127.0.0.1:4000/v1/models",
		"http://127.0.0.1:4000":           "http://127.0.0.1:4000/v1/models",
		"http://127.0.0.1:4000/openai/v1": "http://127.0.0.1:4000/openai/v1/models",
	}
	for input, want := range cases {
		if got := endpoint(input); got != want {
			t.Fatalf("%s: got %s want %s", input, got, want)
		}
	}
}

func TestHealthEndpointUsesLoopbackForWildcard(t *testing.T) {
	got := healthEndpoint("http://0.0.0.0:4000/v1/models", "0.0.0.0")
	if got != "http://127.0.0.1:4000/v1/models" {
		t.Fatalf("got %s", got)
	}
}

func TestReadEnvKeyRejectsWorldReadable(t *testing.T) {
	options, paths := testOptions(t)
	if _, err := readEnvKey(paths.Env); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.Env, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnvKey(paths.Env); err == nil {
		t.Fatal("expected a mode error")
	}
	_ = options
}

func TestInspectWithoutPID(t *testing.T) {
	options, _ := testOptions(t)
	status, err := Inspect(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if status.Running || status.Stale {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestInspectStalePID(t *testing.T) {
	options, paths := testOptions(t)
	if err := os.MkdirAll(filepath.Dir(paths.PID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.PID, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	status, err := Inspect(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Stale || status.Running {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestUpDownWithFakeLiteLLM(t *testing.T) {
	options, paths := testOptions(t)
	options.Config.LiteLLMBaseURL = "http://127.0.0.1:4000/v1"
	options.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(nil)),
			Request:    request,
		}, nil
	})}

	script := filepath.Join(t.TempDir(), "litellm")
	body := "#!/bin/sh\nsleep 300\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	options.Binary = script
	t.Cleanup(func() { _, _ = Down(context.Background(), options) })

	status, err := Up(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Running || !status.Healthy || !status.Started || status.PID <= 0 {
		t.Fatalf("unexpected up status: %+v", status)
	}
	if content, err := os.ReadFile(paths.PID); err != nil || !strings.Contains(string(content), fmt.Sprint(status.PID)) {
		t.Fatalf("pid file mismatch: %q err=%v", content, err)
	}
	inspected, err := Inspect(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if !inspected.Running || !inspected.Healthy {
		t.Fatalf("unexpected inspect status: %+v", inspected)
	}
	forced := options
	forced.ForceRestart = true
	restarted, err := Up(context.Background(), forced)
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.Started || !restarted.Running || !restarted.Healthy {
		t.Fatalf("unexpected forced restart status: %+v", restarted)
	}
	if _, err := Down(context.Background(), options); err != nil {
		t.Fatal(err)
	}
	after, err := Inspect(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if after.Running || after.Stale {
		t.Fatalf("gateway still running: %+v", after)
	}
}
