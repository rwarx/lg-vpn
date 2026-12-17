//go:build !linux

package main

import (
	"errors"
	"os"
	"os/exec"
)

// Developer builds for Windows/macOS: the daemon compiles and the API runs,
// but routing and process control are no-ops. Real deployment is Linux/ARM.

func acquireLock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return func() { f.Close() }, nil
}

func signalList() []os.Signal        { return []os.Signal{os.Interrupt} }
func terminatePID(pid int)           {}
func killPID(pid int)                {}
func alivePID(pid int) bool          { return false }
func pidHasCmdline(int, string) bool { return false }

func startDetached(name string, args ...string) error {
	c := exec.Command(name, args...)
	if err := c.Start(); err != nil {
		return errors.New("не удалось запустить процесс: " + err.Error())
	}
	return c.Process.Release()
}
