// Package version holds build-time identity of the LG VPN backend.
package version

const (
	// Version is the application (UI + backend) version.
	Version = "0.3.0"
	// BackendVersion is the daemon version.
	BackendVersion = "0.3.0"
	// EngineName is the bundled VPN engine.
	EngineName = "sing-box"
	// EngineVersion is the engine build used by this release.
	EngineVersion = "1.14.9-lgvpn"
	// Protocol is the wire protocol version of the local IPC API.
	APIVersion = 1
)
