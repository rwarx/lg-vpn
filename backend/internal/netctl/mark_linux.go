//go:build linux

package netctl

import (
	"context"
	"net"
	"syscall"
	"time"
)

// soMark is SO_MARK; not exported by syscall on all architectures.
const soMark = 36

// MarkedDialer returns a dialer whose sockets bypass the tunnel via fwmark.
// This is the control plane: subscription refresh, probes and diagnostics must
// work even when the tunnel itself is broken.
func MarkedDialer(mark int, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	d.Control = func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMark, mark)
		})
		if err != nil {
			return err
		}
		return serr
	}
	return d
}

// MarkedContext is a helper for callers that need both dialer and context.
func MarkedContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout)
}
