//go:build !linux

package app

// Developer builds for Windows/macOS never replace installed binaries.
func terminateSelf() {}
