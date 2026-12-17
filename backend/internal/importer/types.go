// Package importer parses subscription payloads and proxy URIs/JSON into the
// generic model.Node representation. It is deliberately offline: fetching,
// engine validation and committing belong to the sub and app packages.
package importer

import "lgvpn/internal/model"

// Result carries a parsed node plus warnings that do not invalidate it.
type Result struct {
	Node     model.Node
	Warnings []string
}

// Reject describes one unusable subscription entry. The reason never contains
// credentials or raw URIs.
type Reject struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

// Format describes one import format/protocol for documentation and callers.
type Format struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Schemes []string `json:"schemes,omitempty"`
	JSON    bool     `json:"json,omitempty"`
}

// Formats returns the implemented import formats in display order.
func Formats() []Format {
	return []Format{
		{ID: "vless", Label: "VLESS", Schemes: []string{"vless://"}},
		{ID: "vmess", Label: "VMess", Schemes: []string{"vmess://"}},
		{ID: "trojan", Label: "Trojan", Schemes: []string{"trojan://"}},
		{ID: "shadowsocks", Label: "Shadowsocks", Schemes: []string{"ss://"}},
		{ID: "hysteria2", Label: "Hysteria2", Schemes: []string{"hysteria2://", "hy2://"}},
		{ID: "tuic", Label: "TUIC", Schemes: []string{"tuic://"}},
		{ID: "socks", Label: "SOCKS", Schemes: []string{"socks://", "socks5://", "socks5h://", "socks4://", "socks4a://"}},
		{ID: "http", Label: "HTTP/HTTPS proxy", Schemes: []string{"http://", "https://"}},
		{ID: "json", Label: "sing-box / Xray JSON", JSON: true},
	}
}

// Schemes returns every supported URI scheme, without "://".
func Schemes() []string {
	return []string{
		"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic",
		"socks", "socks5", "socks5h", "socks4", "socks4a", "http", "https",
	}
}
