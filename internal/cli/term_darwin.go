//go:build darwin

package cli

import "syscall"

const (
	termiosRead  = syscall.TIOCGETA
	termiosWrite = syscall.TIOCSETA
)
