package model

import (
	"strings"
	"time"
)

// Node is one parsed proxy server from a subscription.
//
// Secret fields (credentials, Reality public key, short id) must never be
// written to logs. They are stored in nodes.json with mode 0600 only.
type Node struct {
	ID   string `json:"id"`   // stable identifier derived from protocol, credentials, host, port
	FP   string `json:"fp"`   // secondary fingerprint for re-matching after edits
	Name string `json:"name"` // display name from the subscription fragment

	// Protocol is vless, vmess, trojan, shadowsocks, hysteria2, tuic, socks
	// or http. Legacy nodes.json files have no protocol field and are VLESS.
	Protocol string `json:"protocol,omitempty"`

	Host string `json:"host"`
	Port int    `json:"port"`

	// Credentials. Which fields are used depends on Protocol.
	UUID          string `json:"uuid,omitempty"`
	Password      string `json:"password,omitempty"`
	Username      string `json:"username,omitempty"`
	Method        string `json:"method,omitempty"`         // shadowsocks cipher
	VMessSecurity string `json:"vmess_security,omitempty"` // auto | none | zero | aes-128-cfb | aes-128-gcm | chacha20-poly1305
	AlterID       int    `json:"alter_id,omitempty"`
	SocksVersion  string `json:"socks_version,omitempty"` // 4 | 4a | 5

	// Transport / security
	Network     string `json:"network"`      // tcp | ws | grpc (V2Ray-style protocols)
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

	// Hysteria2 / TUIC options.
	ObfsType          string `json:"obfs_type,omitempty"`          // hysteria2: salamander
	ObfsPassword      string `json:"obfs_password,omitempty"`      //
	UpMbps            int    `json:"up_mbps,omitempty"`            //
	DownMbps          int    `json:"down_mbps,omitempty"`          //
	CongestionControl string `json:"congestion_control,omitempty"` // TUIC: cubic | new_reno | bbr
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`     // TUIC: native | quic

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

// ProtocolID returns the normalized protocol identifier. Empty means VLESS
// for nodes.json files written before Universal Import was added.
func (n Node) ProtocolID() string {
	p := strings.ToLower(strings.TrimSpace(n.Protocol))
	if p == "" {
		return "vless"
	}
	return p
}

// ProtocolLabel returns the human-readable protocol name for the UI.
func (n Node) ProtocolLabel() string {
	switch n.ProtocolID() {
	case "vless":
		return "VLESS"
	case "vmess":
		return "VMess"
	case "trojan":
		return "Trojan"
	case "shadowsocks":
		return "Shadowsocks"
	case "hysteria2":
		return "Hysteria2"
	case "tuic":
		return "TUIC"
	case "socks":
		return "SOCKS"
	case "http":
		return "HTTP"
	default:
		return strings.ToUpper(n.ProtocolID())
	}
}

// TransportLabel returns a short transport description for the UI.
func (n Node) TransportLabel() string {
	switch n.ProtocolID() {
	case "shadowsocks", "socks", "http":
		return "TCP"
	case "hysteria2", "tuic":
		return "QUIC"
	default:
		if n.Network == "" {
			return "TCP"
		}
		return n.Network
	}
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
	VPN    VPNState  `json:"vpn"`
	Since  time.Time `json:"since"`
	NodeID string    `json:"node_id"`
	Error  string    `json:"error"`

	LastRefresh        time.Time `json:"last_refresh"`
	LastRefreshAttempt time.Time `json:"last_refresh_attempt"`
	LastRefreshError   string    `json:"last_refresh_error"`

	SubscriptionStatus string `json:"subscription_status"` // ok | error | never
	SubscriptionError  string `json:"subscription_error"`

	ExternalIP   string    `json:"external_ip"`
	EnginePID    int       `json:"engine_pid"`
	Reconnects   int       `json:"reconnects"`
	LastBoot     time.Time `json:"last_boot"`
	AutoSwitched string    `json:"auto_switched,omitempty"`
}
