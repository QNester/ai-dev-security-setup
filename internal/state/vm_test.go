package state

import (
	"strings"
	"testing"

	"github.com/QNester/ai-dev-security-setup/internal/config"
)

func vmStateFixture() State {
	host := config.Default("darwin", "alice", "/Users/alice")
	guest := config.Default("linux", "sandbox-owner", "/home/sandbox-owner")
	guest.AIUser = host.AIUser
	guest.SharedMode = config.SharedModeMounted
	guest.AIUID = 501
	record := &VM{
		Provider: "lima", Instance: "sandboxctl", OwnerUser: host.OwnerUser,
		CPUs: 4, Memory: "8GiB", Disk: "60GiB",
		GuestOwner: "sandbox-owner", GuestSharedDir: guest.SharedDir,
		GuestStatePath: guest.StatePath, ArtifactSHA256: strings.Repeat("a", 64),
		Version: "v1", Revision: "rev", GuestConfig: guest,
	}
	return State{
		Version: Version, Platform: "darwin", Backend: "vm", Config: host,
		Shared:  Shared{Path: host.SharedDir, ACL: "vm"},
		Runtime: Runtime{Path: host.RuntimeRoot, CLIs: host.CLIs},
		VM:      record,
	}
}

func TestVMStateValidates(t *testing.T) {
	if err := vmStateFixture().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestVMStateRequiresRecord(t *testing.T) {
	value := vmStateFixture()
	value.VM = nil
	if err := value.Validate(); err == nil {
		t.Fatal("missing VM record was accepted")
	}
}

func TestVMStateRequiresLowercaseDigest(t *testing.T) {
	value := vmStateFixture()
	value.VM.ArtifactSHA256 = strings.Repeat("A", 64)
	if err := value.Validate(); err == nil {
		t.Fatal("uppercase digest was accepted")
	}
}

func TestVMStateChecksGuestPaths(t *testing.T) {
	value := vmStateFixture()
	value.VM.GuestStatePath = "/var/lib/ai-sandbox/other.json"
	if err := value.Validate(); err == nil {
		t.Fatal("mismatched guest state path was accepted")
	}
}

func TestVMStateRejectsUnsafeInstanceName(t *testing.T) {
	value := vmStateFixture()
	value.VM.Instance = "-sandboxctl"
	if err := value.Validate(); err == nil {
		t.Fatal("unsafe instance name was accepted")
	}
}
