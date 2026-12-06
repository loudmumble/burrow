//go:build linux

package sys

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// memfdCreate creates an anonymous in-memory file descriptor using the
// memfd_create syscall. The file exists only in RAM — no disk artifact.
func memfdCreate(name string) (int, error) {
	fd, err := unix.MemfdCreate(name, 0)
	if err != nil {
		return -1, fmt.Errorf("memfd_create: %w", err)
	}
	return fd, nil
}

// MemExec writes a binary to an anonymous memfd and executes it with the
// given arguments. On success, this replaces the current process (execve).
// On failure, it returns an error and the caller should fall back to disk.
func MemExec(binary []byte, args []string) error {
	fd, err := memfdCreate("")
	if err != nil {
		return fmt.Errorf("memfd_create: %w", err)
	}

	f := os.NewFile(uintptr(fd), "memfd")
	if _, err := f.Write(binary); err != nil {
		f.Close()
		return fmt.Errorf("write to memfd: %w", err)
	}
	// Don't close before Exec — we exec from /proc/self/fd/<fd>.

	exePath := fmt.Sprintf("/proc/self/fd/%d", fd)

	// Build argv: [exePath, args...]
	argv := append([]string{exePath}, args...)

	// execve replaces this process entirely.
	err = syscall.Exec(exePath, argv, os.Environ())
	f.Close()
	return err
}
