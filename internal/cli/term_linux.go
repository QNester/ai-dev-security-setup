//go:build linux

package cli

import "syscall"

const (
	termiosRead  = syscall.TCGETS
	termiosWrite = syscall.TCSETS
)
