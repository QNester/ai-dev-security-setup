package state

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/QNester/ai-dev-security-setup/internal/config"
)

var (
	sha256Pattern         = regexp.MustCompile(`^[a-f0-9]{64}$`)
	limaInstanceStateName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
)

func (s State) validateVM() []error {
	if s.Backend != "vm" {
		if s.VM != nil {
			return []error{errors.New("VM record is only valid for the vm backend")}
		}
		return nil
	}
	if s.Platform != "darwin" {
		return []error{errors.New("vm backend is only valid on macOS")}
	}
	record := s.VM
	if record == nil {
		return []error{errors.New("vm backend requires a VM record")}
	}
	var problems []error
	if record.Provider != "lima" {
		problems = append(problems, fmt.Errorf("unsupported VM provider %q", record.Provider))
	}
	if !limaInstanceStateName.MatchString(record.Instance) {
		problems = append(problems, errors.New("VM instance must be a valid Lima instance name"))
	}
	if record.OwnerUser != s.Config.OwnerUser {
		problems = append(problems, errors.New("VM owner does not match the host owner"))
	}
	if record.CPUs <= 0 {
		problems = append(problems, errors.New("VM CPU count must be positive"))
	}
	if record.Memory == "" {
		problems = append(problems, errors.New("VM memory size is required"))
	}
	if record.Disk == "" {
		problems = append(problems, errors.New("VM disk size is required"))
	}
	if record.GuestOwner == "" || !resourceNamePattern.MatchString(record.GuestOwner) {
		problems = append(problems, errors.New("guest owner must be a valid resource name"))
	}
	if record.GuestOwner == s.Config.AIUser {
		problems = append(problems, errors.New("guest owner and AI user must differ"))
	}
	if !sha256Pattern.MatchString(record.ArtifactSHA256) {
		problems = append(problems, errors.New("guest artifact digest must be a lowercase SHA-256"))
	}
	if record.Version == "" {
		problems = append(problems, errors.New("guest artifact version is required"))
	}
	if err := record.GuestConfig.ValidateSystem("linux"); err != nil {
		problems = append(problems, fmt.Errorf("invalid guest config: %w", err))
	}
	if record.GuestConfig.StatePath != record.GuestStatePath {
		problems = append(problems, errors.New("guest state path does not match guest config"))
	}
	if record.GuestConfig.SharedDir != record.GuestSharedDir {
		problems = append(problems, errors.New("guest shared path does not match guest config"))
	}
	if record.GuestConfig.AIUser != s.Config.AIUser {
		problems = append(problems, errors.New("guest AI user does not match host configuration"))
	}
	if record.GuestConfig.SharedMode != "" && record.GuestConfig.SharedMode != config.SharedModeMounted {
		problems = append(problems, errors.New("guest shared mode must be mounted"))
	}
	if record.GuestConfig.SharedMode == config.SharedModeMounted && record.GuestConfig.AIUID <= 0 {
		problems = append(problems, errors.New("guest AI UID must be resolved"))
	}
	if record.GuestOwner != record.GuestConfig.OwnerUser {
		problems = append(problems, errors.New("guest owner does not match guest config"))
	}
	if s.Shared.Alias != "" {
		problems = append(problems, errors.New("macOS vm state must not record a host shared alias"))
	}
	return problems
}
