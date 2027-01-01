//go:build !linux && !darwin

package cli

import (
	"errors"
	"os"
)

func isTerminal(*os.File) bool { return false }

func disableEcho(*os.File) (func(), error) {
	return nil, errors.New("hidden terminal input is not supported on this platform")
}
