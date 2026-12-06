package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func Start(pidFile string) error {
	if pidFile == "" {
		homeDir, err := os.UserHomeDir()
		if err == nil {
			pidFile = filepath.Join(homeDir, ".burrow", "burrow.pid")
		} else {
			pidFile = "/tmp/burrow.pid"
		}
	}

	existingPID, _ := readPIDFile(pidFile)
	if existingPID > 0 {
		if proc, err := os.FindProcess(existingPID); err == nil {
			if err := proc.Signal(syscall.Signal(0)); err == nil {
				return fmt.Errorf("burrow already running with PID %d (pidfile: %s)", existingPID, pidFile)
			}
		}
		os.Remove(pidFile)
	}

	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable: %w", err)
	}

	args := []string{}
	for _, a := range os.Args[1:] {
		if a == "--daemon" || a == "-d" {
			continue
		}
		args = append(args, a)
	}
	args = append(args, "--_child")

	cmd := exec.Command(self, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.Env = append(os.Environ(), "BURROW_DAEMON=1")
	setDaemonSysProcAttr(cmd)

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start daemon: %w", err)
	}

	childPID := cmd.Process.Pid
	if err := writePIDFile(pidFile, childPID); err != nil {
		cmd.Process.Kill()
		return fmt.Errorf("write pid file: %w", err)
	}

	fmt.Printf("[*] Burrow daemon started (PID %d)\n", childPID)
	fmt.Printf("[*] PID file: %s\n", pidFile)
	return nil
}

func IsDaemon() bool {
	return os.Getenv("BURROW_DAEMON") == "1"
}

func IsChild() bool {
	for _, a := range os.Args {
		if a == "--_child" {
			return true
		}
	}
	return false
}

func WaitForSignal() {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	for {
		sig := <-sigChan
		if sig == syscall.SIGHUP {
			continue
		}
		break
	}
}

func Cleanup(pidFile string) {
	if pidFile != "" {
		os.Remove(pidFile)
	}
}

func readPIDFile(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("parse pid: %w", err)
	}
	return pid, nil
}

func writePIDFile(path string, pid int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(strconv.Itoa(pid)), 0644)
}