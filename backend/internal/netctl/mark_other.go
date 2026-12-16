//go:build !linux

package netctl

import (
	"context"
	"net"
	"time"
)

// Non-Linux builds are developer-only; marking is a no-op.
func MarkedDialer(mark int, timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout}
}

func MarkedContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout)
}
