//go:build linux || darwin

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

// isTerminal reports whether file is an interactive terminal.
func isTerminal(file *os.File) bool {
	_, err := getTermios(int(file.Fd()))
	return err == nil
}

// disableEcho turns off terminal echo for the duration of secret input and
// returns a function that restores the previous state.
func disableEcho(file *os.File) (func(), error) {
	fd := int(file.Fd())
	old, err := getTermios(fd)
	if err != nil {
		return nil, err
	}
	next := *old
	next.Lflag &^= syscall.ECHO
	if err := setTermios(fd, &next); err != nil {
		return nil, err
	}
	return func() { _ = setTermios(fd, old) }, nil
}

func getTermios(fd int) (*syscall.Termios, error) {
	var term syscall.Termios
	if _, _, errno := syscall.Syscall6(
		syscall.SYS_IOCTL, uintptr(fd), uintptr(termiosRead),
		uintptr(unsafe.Pointer(&term)), 0, 0, 0,
	); errno != 0 {
		return nil, errno
	}
	return &term, nil
}

func setTermios(fd int, term *syscall.Termios) error {
	if _, _, errno := syscall.Syscall6(
		syscall.SYS_IOCTL, uintptr(fd), uintptr(termiosWrite),
		uintptr(unsafe.Pointer(term)), 0, 0, 0,
	); errno != 0 {
		return errno
	}
	return nil
}
