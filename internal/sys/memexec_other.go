//go:build !linux

package sys

import (
	"fmt"
	"os"
	"syscall"
)

// MemExec on non-Linux platforms falls back to writing to a temp file,
// executing it, and cleaning up. Not truly fileless but functional.
func MemExec(binary []byte, args []string) error {
	f, err := os.CreateTemp("", "burrow-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpFile := f.Name()
	if err := f.Chmod(0700); err != nil {
		f.Close()
		os.Remove(tmpFile)
		return fmt.Errorf("chmod temp: %w", err)
	}
	if _, err := f.Write(binary); err != nil {
		f.Close()
		os.Remove(tmpFile)
		return fmt.Errorf("write temp: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpFile)
		return fmt.Errorf("close temp: %w", err)
	}

	argv := append([]string{tmpFile}, args...)
	execErr := syscall.Exec(tmpFile, argv, os.Environ())
	if execErr != nil {
		os.Remove(tmpFile)
		return execErr
	}
	return nil
}
