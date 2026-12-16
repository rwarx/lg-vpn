//go:build linux

package engine

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// detachedAttr puts the engine into its own process group so that it is not
// killed together with the daemon's terminal session, and so that stop can
// signal the whole group.
func detachedAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	return err == syscall.EPERM
}

func terminate(pid int) { _ = syscall.Kill(pid, syscall.SIGTERM) }
func kill(pid int)      { _ = syscall.Kill(pid, syscall.SIGKILL) }

// processMatches verifies /proc/<pid>/cmdline mentions the expected binary,
// which prevents killing an unrelated process after PID reuse.
func processMatches(pid int, needle string) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	return strings.Contains(strings.ReplaceAll(string(b), "\x00", " "), needle)
}
