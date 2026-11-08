package vm

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/runner"
)

type fakeRunner struct {
	commands [][]string
	full     []runner.Command
	run      func(runner.Command) (runner.Result, error)
}

func (f *fakeRunner) Run(_ context.Context, command runner.Command) (runner.Result, error) {
	f.commands = append(f.commands, append([]string{command.Path}, command.Args...))
	f.full = append(f.full, command)
	if f.run != nil {
		return f.run(command)
	}
	return runner.Result{}, nil
}

func limaDeps(fake *fakeRunner) Lima {
	return Lima{
		Runner: fake,
		LookPath: func(name string) (string, error) {
			if name == "limactl" {
				return "/opt/homebrew/bin/limactl", nil
			}
			return "", errors.New("missing")
		},
	}
}

func TestLimaEnsureCreatesInstanceConfig(t *testing.T) {
	var config string
	created := false
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		switch command.Args[0] {
		case "list":
			if !created {
				return runner.Result{Stdout: "[]\n"}, nil
			}
			return runner.Result{Stdout: `{"name":"sandboxctl","arch":"aarch64","config":{"user":{"passwordlessSudo":true},"mounts":[{"location":"/Users/alice/Developer","mountPoint":"/home/sandbox-owner/Developer","writable":true}]}}` + "\n"}, nil
		case "create":
			data, err := os.ReadFile(command.Args[len(command.Args)-1])
			if err != nil {
				t.Fatal(err)
			}
			config = string(data)
			created = true
		}
		return runner.Result{}, nil
	}}
	cfg := Config{
		SharedDir: "/Users/alice/Developer", GuestSharedDir: "/home/sandbox-owner/Developer",
		Arch: "arm64", CPUs: 2,
	}
	if err := (limaDeps(fake)).Ensure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(config, "/Users/alice/Developer") || strings.Contains(config, "location: \"~\"") {
		t.Fatalf("unexpected lima config:\n%s", config)
	}
	if !strings.Contains(config, "ubuntu-24.04-minimal-cloudimg-arm64.img") || strings.Contains(config, "cloudimg-aarch64") {
		t.Fatalf("unexpected image URL:\n%s", config)
	}
	if !strings.Contains(config, ubuntuImageDigests["arm64"]) {
		t.Fatalf("missing pinned image digest:\n%s", config)
	}
	if !strings.Contains(config, ubuntuCloudRelease) {
		t.Fatalf("image is not pinned to a dated release:\n%s", config)
	}
	if !strings.Contains(config, "mountPoint: \"/home/sandbox-owner/Developer\"") {
		t.Fatalf("missing guest mount point:\n%s", config)
	}
	if !strings.Contains(config, "containerd:\n  system: false\n  user: false") {
		t.Fatalf("missing containerd disable policy:\n%s", config)
	}
	if len(fake.commands) != 4 || fake.commands[0][1] != "--version" ||
		fake.commands[2][1] != "create" || fake.commands[3][1] != "list" {
		t.Fatalf("commands=%v", fake.commands)
	}
}

func TestLimaDeletesNewInstanceThatViolatesPolicy(t *testing.T) {
	calls := 0
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		switch command.Args[0] {
		case "list":
			calls++
			if calls == 1 {
				return runner.Result{Stdout: "[]\n"}, nil
			}
			return runner.Result{Stdout: `{"name":"sandboxctl","arch":"aarch64","config":{"user":{"passwordlessSudo":true},"mounts":[` +
				`{"location":"/Users/alice/Developer","mountPoint":"/home/sandbox-owner/Developer","writable":true},` +
				`{"location":"/Users/alice","mountPoint":"/Users/alice","writable":false}]}}` + "\n"}, nil
		}
		return runner.Result{}, nil
	}}
	err := (limaDeps(fake)).Ensure(context.Background(), Config{
		SharedDir: "/Users/alice/Developer", GuestSharedDir: "/home/sandbox-owner/Developer", Arch: "arm64",
	})
	if err == nil || !strings.Contains(err.Error(), "violates the VM policy") {
		t.Fatalf("unexpected error: %v", err)
	}
	last := fake.commands[len(fake.commands)-1]
	if strings.Join(last, " ") != "/opt/homebrew/bin/limactl delete --force sandboxctl" {
		t.Fatalf("unsafe instance was not removed: %v", fake.commands)
	}
}

func TestLimaVerboseStreamsCreateAndStart(t *testing.T) {
	fake := &fakeRunner{}
	value := limaDeps(fake)
	var output bytes.Buffer
	value.Verbose = true
	value.Stream = &output

	if err := value.run(context.Background(), "start", "--name", "sandboxctl", "--tty=false"); err != nil {
		t.Fatal(err)
	}
	last := fake.full[len(fake.full)-1]
	if last.Stdout == nil || last.Stderr == nil {
		t.Fatalf("start output was not streamed: %+v", last)
	}

	if err := value.run(context.Background(), "list", "--json"); err != nil {
		t.Fatal(err)
	}
	last = fake.full[len(fake.full)-1]
	if last.Stdout != nil || last.Stderr != nil {
		t.Fatalf("non-start output was streamed: %+v", last)
	}
}

func TestLimaPinsImagePerArchitecture(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		data, err := renderLimaConfig(Config{
			SharedDir: "/Users/alice/Developer", GuestSharedDir: "/home/sandbox-owner/Developer", Arch: arch,
		})
		if err != nil {
			t.Fatal(err)
		}
		imageArch := arch
		if !strings.Contains(string(data), "cloudimg-"+imageArch+".img") ||
			!strings.Contains(string(data), ubuntuImageDigests[imageArch]) {
			t.Fatalf("unpinned %s config:\n%s", arch, data)
		}
	}
}

func TestLimaStartSkipsCreateForExistingInstance(t *testing.T) {
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		if command.Args[0] == "list" {
			return runner.Result{Stdout: `{"name":"sandboxctl","config":{"user":{"passwordlessSudo":true},"mounts":[{"location":"/shared","mountPoint":"/shared","writable":true}]}}` + "\n"}, nil
		}
		return runner.Result{}, nil
	}}
	if err := (limaDeps(fake)).Start(context.Background(), Config{SharedDir: "/shared"}); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"/opt/homebrew/bin/limactl", "--version"},
		{"/opt/homebrew/bin/limactl", "list", "--json"},
		{"/opt/homebrew/bin/limactl", "start", "--name", "sandboxctl", "--tty=false"},
	}
	if !reflect.DeepEqual(fake.commands, want) {
		t.Fatalf("commands=%v want=%v", fake.commands, want)
	}
}

func TestLimaStartSkipsAlreadyRunningInstance(t *testing.T) {
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		if command.Args[0] == "list" {
			return runner.Result{Stdout: `{"name":"sandboxctl","status":"Running","config":{"mounts":[{"location":"/shared","mountPoint":"/shared","writable":true}]}}` + "\n"}, nil
		}
		return runner.Result{}, nil
	}}
	if err := (limaDeps(fake)).Start(context.Background(), Config{SharedDir: "/shared"}); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"/opt/homebrew/bin/limactl", "--version"},
		{"/opt/homebrew/bin/limactl", "list", "--json"},
	}
	if !reflect.DeepEqual(fake.commands, want) {
		t.Fatalf("commands=%v want=%v", fake.commands, want)
	}
}

func TestLimaRejectsExistingInstanceWithUnexpectedMount(t *testing.T) {
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		if command.Args[0] == "list" {
			return runner.Result{Stdout: `{"name":"sandboxctl","config":{"user":{"passwordlessSudo":true},"mounts":[` +
				`{"location":"/Users/alice/Developer","mountPoint":"/home/sandbox-owner/Developer","writable":true},` +
				`{"location":"/Users/alice","mountPoint":"/Users/alice","writable":false}]}}` + "\n"}, nil
		}
		return runner.Result{}, nil
	}}
	err := (limaDeps(fake)).Start(context.Background(), Config{
		SharedDir: "/Users/alice/Developer", GuestSharedDir: "/home/sandbox-owner/Developer",
	})
	if err == nil || !strings.Contains(err.Error(), "exactly the shared tree") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyInstancePolicies(t *testing.T) {
	shared := "/Users/alice/Developer"
	guest := "/home/sandbox-owner/Developer"
	cfg := Config{SharedDir: shared, GuestSharedDir: guest, Arch: "arm64"}
	yes, no := true, false
	mountPoint := guest
	valid := func() InstanceInfo {
		return InstanceInfo{
			Name: "sandboxctl",
			Arch: "aarch64",
			Config: &LimaConfig{Mounts: []MountInfo{{
				Location: shared, MountPoint: &mountPoint, Writable: &yes,
			}}},
		}
	}
	if err := verifyInstance(cfg, valid()); err != nil {
		t.Fatalf("valid instance rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*InstanceInfo)
		want   string
	}{
		{"missing config", func(info *InstanceInfo) {
			info.Config = nil
		}, "did not report the instance configuration"},
		{"wrong arch", func(info *InstanceInfo) {
			info.Arch = "x86_64"
		}, "architecture"},
		{"read-only mount", func(info *InstanceInfo) {
			info.Config.Mounts[0].Writable = &no
		}, "not writable"},
		{"wrong mount point", func(info *InstanceInfo) {
			other := "/tmp"
			info.Config.Mounts[0].MountPoint = &other
		}, "does not mount the shared tree"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := valid()
			tc.mutate(&info)
			err := verifyInstance(cfg, info)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestParseInstancesAcceptsJSONLines(t *testing.T) {
	values, err := parseInstances(`{"name":"one","config":{"mounts":[]}}
{"name":"two","arch":"aarch64"}
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 || values[0].Name != "one" || values[1].Arch != "aarch64" {
		t.Fatalf("values=%+v", values)
	}
}

func TestLimaShellUsesCleanEnvironment(t *testing.T) {
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		if command.Args[0] == "list" {
			return runner.Result{Stdout: `{"name":"sandboxctl","config":{"user":{"passwordlessSudo":true},"mounts":[{"location":"/shared","mountPoint":"/shared","writable":true}]}}` + "\n"}, nil
		}
		return runner.Result{}, nil
	}}
	err := (limaDeps(fake)).Shell(context.Background(), Config{SharedDir: "/shared"}, ShellOptions{
		Dir: "/tmp", Env: []string{"HOME=/home/ai-dev"}, Argv: []string{"/usr/bin/true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	last := fake.commands[len(fake.commands)-1]
	if !strings.Contains(strings.Join(last, "\x00"), "shell\x00--workdir\x00/tmp\x00--tty=false\x00sandboxctl\x00--\x00/usr/bin/env\x00-i\x00HOME=/home/ai-dev\x00/usr/bin/true") {
		t.Fatalf("unexpected shell argv: %v", last)
	}
}

func TestLimaDeleteUsesForce(t *testing.T) {
	fake := &fakeRunner{}
	if err := (limaDeps(fake)).Delete(context.Background(), Config{}); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"/opt/homebrew/bin/limactl", "delete", "--force", "sandboxctl"}}
	if !reflect.DeepEqual(fake.commands, want) {
		t.Fatalf("commands=%v", fake.commands)
	}
}

func TestLimaRequiresLimactl(t *testing.T) {
	value := Lima{LookPath: func(string) (string, error) { return "", errors.New("missing") }}
	if err := value.Available(context.Background()); err == nil {
		t.Fatal("missing limactl was accepted")
	}
}

func TestParseLimaVersion(t *testing.T) {
	cases := map[string]string{
		"limactl version 2.0.1\n":         "2.0.1",
		"limactl version 2.1.0-alpha.0\n": "2.1.0",
		"limactl version 1.0\n":           "1.0.0",
	}
	for input, want := range cases {
		got, ok := parseLimaVersion(input)
		if !ok || got != want {
			t.Fatalf("parseLimaVersion(%q)=%q,%v want %q", input, got, ok, want)
		}
	}
	if !versionAtLeast("1.0.0", "1.0.0") || !versionAtLeast("2.10.0", "2.9.9") || versionAtLeast("0.23.2", "1.0.0") {
		t.Fatal("version comparison is incorrect")
	}
}

func TestLimaRejectsOldVersion(t *testing.T) {
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		if command.Args[0] == "--version" {
			return runner.Result{Stdout: "limactl version 0.23.2\n"}, nil
		}
		return runner.Result{}, nil
	}}
	err := (limaDeps(fake)).Ensure(context.Background(), Config{SharedDir: "/Users/alice/Developer"})
	if err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("old Lima version was accepted: %v", err)
	}
}

func TestLimaRunsAsOwnerWhenRoot(t *testing.T) {
	fake := &fakeRunner{run: func(command runner.Command) (runner.Result, error) {
		if strings.Contains(strings.Join(command.Args, " "), " list ") {
			return runner.Result{Stdout: `{"name":"sandboxctl","config":{"user":{"passwordlessSudo":true},"mounts":[{"location":"/Users/alice/Developer","mountPoint":"/Users/alice/Developer","writable":true}]}}` + "\n"}, nil
		}
		return runner.Result{}, nil
	}}
	value := Lima{
		Runner: fake, Owner: "alice", Root: true,
		LookPath: func(name string) (string, error) {
			switch name {
			case "limactl":
				return "/opt/homebrew/bin/limactl", nil
			case "sudo":
				return "/usr/bin/sudo", nil
			default:
				return "", errors.New("missing")
			}
		},
	}
	if err := value.Start(context.Background(), Config{SharedDir: "/Users/alice/Developer"}); err != nil {
		t.Fatal(err)
	}
	last := fake.commands[len(fake.commands)-1]
	if strings.Join(last[:6], " ") != "/usr/bin/sudo -H --preserve-env=PATH -u alice --" {
		t.Fatalf("unexpected owner wrapper: %v", last)
	}
}
