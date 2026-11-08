// Package buildinfo exposes the version identity of a sandboxctl binary.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

// Version can be overridden at build time with
// -ldflags "-X github.com/QNester/ai-dev-security-setup/internal/buildinfo.Version=v1.2.3".
var Version = "devel"

// Info is the machine-readable identity used to match a host binary with the
// Linux guest artifact that it is allowed to execute inside a VM.
type Info struct {
	Version  string `json:"version"`
	Revision string `json:"revision"`
	Modified bool   `json:"modified"`
}

// Current reads the version and VCS identity embedded by the Go toolchain.
func Current() Info {
	info := Info{Version: Version}
	build, ok := debug.ReadBuildInfo()
	if !ok {
		return info
	}
	if info.Version == "devel" && build.Main.Version != "" && build.Main.Version != "(devel)" {
		info.Version = build.Main.Version
	}
	for _, setting := range build.Settings {
		switch setting.Key {
		case "vcs.revision":
			info.Revision = setting.Value
		case "vcs.modified":
			info.Modified = strings.EqualFold(setting.Value, "true")
		}
	}
	return info
}

// SameArtifact reports whether a guest artifact was built from the same source
// as the host binary. If either binary carries a VCS revision, both must match.
func (i Info) SameArtifact(other Info) bool {
	if i.Version != other.Version {
		return false
	}
	if i.Revision != "" || other.Revision != "" {
		return i.Revision == other.Revision
	}
	return true
}
