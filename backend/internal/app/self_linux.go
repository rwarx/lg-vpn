//go:build linux

package app

import (
	"os"
	"syscall"
	"time"
)

// terminateSelf asks the running daemon to exit gracefully after a short
// delay. The supervisor then starts the freshly installed binary, which
// restores the network on shutdown and reconnects the tunnel on start.
func terminateSelf() {
	time.Sleep(2 * time.Second)
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Signal(syscall.SIGTERM)
	}
}
