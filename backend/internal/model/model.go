package model

import "time"

// Node is one parsed VLESS server from a subscription.
//
// Secret fields (UUID, Reality public key, short id) must never be written to
// logs. They are stored in nodes.json with mode 0600 only.
type Node struct {
	ID   string `json:"id"`   // stable identifier derived from uuid|host|port
	FP   string `json:"fp"`   // secondary fingerprint (uuid|pbk|sni) for re-matching
	Name string `json:"name"` // display name from the subscription fragment

	Host string `json:"host"`
	Port int    `json:"port"`

	UUID string `json:"uuid"`

	// Transport / security
	Network     string `json:"network"`      // tcp | ws | grpc | h2 | http
	Security    string `json:"security"`     // reality | tls | none
	SNI         string `json:"sni"`          //
	Fingerprint string `json:"fingerprint"`  // utls fingerprint, e.g. chrome
	PublicKey   string `json:"public_key"`   // reality pbk
	ShortID     string `json:"short_id"`     // reality sid
	Flow        string `json:"flow"`         // xtls-rprx-vision
	Encryption  string `json:"encryption"`   // vless encryption (usually none)
	ALPN        string `json:"alpn"`         // comma separated
	Path        string `json:"path"`         // ws path
	HostHeader  string `json:"host_header"`  // ws host
	ServiceName string `json:"service_name"` // grpc

	// Optional provider information
	CountryCode string `json:"country_code"` // ISO 3166-1 alpha-2 when derivable
	CountryName string `json:"country_name"` // russian name when derivable

	// Runtime, never persisted as a promise: refreshed by probes.
	LatencyMs int       `json:"latency_ms"`
	Alive     bool      `json:"alive"`
	Checked   bool      `json:"checked"`
	Valid     bool      `json:"valid"`
	LastProbe time.Time `json:"last_probe"`
	LastError string    `json:"last_error,omitempty"`
	// CooldownUntil marks a node that accepted a TCP connection but failed to
	// carry traffic. AUTO skips it until the deadline, so one broken server
	// cannot trap the service in a reconnect loop.
	CooldownUntil time.Time `json:"cooldown_until,omitempty"`
}

// Endpoint returns "host:port" safely (IPv6 hosts are bracketed).
func (n Node) Endpoint() string {
	return joinHostPort(n.Host, n.Port)
}

// Settings are user preferences, persisted in settings.json.
type Settings struct {
	AutoConnect        bool   `json:"auto_connect"`
	AutoSelect         bool   `json:"auto_select"`
	RefreshIntervalMin int    `json:"refresh_interval_min"`
	DNSMode            string `json:"dns_mode"` // tunnel | system
	KillSwitch         bool   `json:"kill_switch"`
	BlockIPv6          bool   `json:"block_ipv6"`
	MTU                int    `json:"mtu"`
	TunStack           string `json:"tun_stack"` // system | gvisor | mixed
	LogLevel           string `json:"log_level"`
	Diagnostics        bool   `json:"diagnostics"`
	SubscriptionURL    string `json:"subscription_url"`
	SelectedNodeID     string `json:"selected_node_id"`
	ProbeTimeoutMS     int    `json:"probe_timeout_ms"`
	HealthCheckSec     int    `json:"health_check_sec"`
	KeepAlive          bool   `json:"keep_alive"`
	// HWID identifies this TV to subscription providers that gate on a client
	// identifier (X-HWID). Generated once and kept for the life of the install.
	HWID string `json:"hwid,omitempty"`
}

// DefaultSettings returns the product defaults.
func DefaultSettings() Settings {
	return Settings{
		AutoConnect:        true,
		AutoSelect:         true,
		RefreshIntervalMin: 60,
		DNSMode:            "tunnel",
		KillSwitch:         false,
		BlockIPv6:          true,
		MTU:                1400,
		TunStack:           "system",
		LogLevel:           "warn",
		Diagnostics:        false,
		ProbeTimeoutMS:     2500,
		HealthCheckSec:     45,
		KeepAlive:          true,
	}
}

// Normalize clamps user supplied settings into safe ranges.
func (s *Settings) Normalize() {
	d := DefaultSettings()
	if s.RefreshIntervalMin < 15 {
		s.RefreshIntervalMin = d.RefreshIntervalMin
	}
	if s.RefreshIntervalMin > 1440 {
		s.RefreshIntervalMin = 1440
	}
	if s.MTU < 1280 || s.MTU > 1500 {
		s.MTU = d.MTU
	}
	switch s.DNSMode {
	case "tunnel", "system":
	default:
		s.DNSMode = d.DNSMode
	}
	switch s.TunStack {
	case "system", "gvisor", "mixed":
	default:
		s.TunStack = d.TunStack
	}
	switch s.LogLevel {
	case "trace", "debug", "info", "warn", "error", "fatal":
	default:
		s.LogLevel = d.LogLevel
	}
	if s.ProbeTimeoutMS < 500 || s.ProbeTimeoutMS > 15000 {
		s.ProbeTimeoutMS = d.ProbeTimeoutMS
	}
	if s.HealthCheckSec < 15 || s.HealthCheckSec > 600 {
		s.HealthCheckSec = d.HealthCheckSec
	}
}

// VPNState enumerates the states exposed to the UI.
type VPNState string

const (
	StateDisconnected VPNState = "disconnected"
	StateConnecting   VPNState = "connecting"
	StateConnected    VPNState = "connected"
	StateReconnecting VPNState = "reconnecting"
	StateUpdating     VPNState = "updating"
	StateError        VPNState = "error"
	StateNoInternet   VPNState = "no_internet"
)

// State is the persisted runtime status (state.json).
type State struct {
	VPN          VPNState  `json:"vpn"`
	Since        time.Time `json:"since"`
	NodeID       string    `json:"node_id"`
	Error        string    `json:"error"`

	LastRefresh        time.Time `json:"last_refresh"`
	LastRefreshAttempt time.Time `json:"last_refresh_attempt"`
	LastRefreshError   string    `json:"last_refresh_error"`

	SubscriptionStatus string `json:"subscription_status"` // ok | error | never
	SubscriptionError  string `json:"subscription_error"`

	ExternalIP  string `json:"external_ip"`
	EnginePID   int    `json:"engine_pid"`
	Reconnects  int    `json:"reconnects"`
	LastBoot    time.Time `json:"last_boot"`
	AutoSwitched string  `json:"auto_switched,omitempty"`
}
