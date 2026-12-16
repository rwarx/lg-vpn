//go:build !linux

package engine

import "syscall"

// Non-Linux builds exist for developer machines only (unit tests, UI work).
// The daemon refuses to touch routing outside Linux.
func detachedAttr() *syscall.SysProcAttr { return nil }
func processAlive(pid int) bool          { return false }
func terminate(pid int)                  {}
func kill(pid int)                       {}
func processMatches(pid int, needle string) bool {
	return false
}
