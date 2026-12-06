//go:build windows

package daemon

import "os/exec"

func setDaemonSysProcAttr(cmd *exec.Cmd) {
	// Windows does not support POSIX Setsid.
}
