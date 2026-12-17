package model

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// shadowsocksMethods is the cipher set LG VPN accepts. Weak stream ciphers
// that sing-box can technically speak are deliberately left out.
var shadowsocksMethods = map[string]bool{
	"2022-blake3-aes-128-gcm":       true,
	"2022-blake3-aes-256-gcm":       true,
	"2022-blake3-chacha20-poly1305": true,
	"none":                          true,
	"aes-128-gcm":                   true,
	"aes-192-gcm":                   true,
	"aes-256-gcm":                   true,
	"chacha20-ietf-poly1305":        true,
	"xchacha20-ietf-poly1305":       true,
}

var vmessSecurities = map[string]bool{
	"auto":              true,
	"none":              true,
	"zero":              true,
	"aes-128-cfb":       true,
	"aes-128-gcm":       true,
	"chacha20-poly1305": true,
}

var tuicCongestionControls = map[string]bool{
	"cubic":    true,
	"new_reno": true,
	"bbr":      true,
}

// uTLS fingerprints accepted by the sing-box engine build.
var utlsFingerprints = map[string]bool{
	"chrome":                     true,
	"chrome_psk":                 true,
	"chrome_psk_shuffle":         true,
	"chrome_padding_psk_shuffle": true,
	"chrome_pq":                  true,
	"chrome_pq_psk":              true,
	"firefox":                    true,
	"edge":                       true,
	"safari":                     true,
	"360":                        true,
	"qq":                         true,
	"ios":                        true,
	"android":                    true,
	"random":                     true,
	"randomized":                 true,
}

// ValidFingerprint reports whether the uTLS fingerprint is supported.
func ValidFingerprint(v string) bool {
	return utlsFingerprints[strings.ToLower(strings.TrimSpace(v))]
}

var tuicUDPRelayModes = map[string]bool{
	"native": true,
	"quic":   true,
}

// ShadowsocksMethodSupported reports whether the cipher is on our allowlist.
func ShadowsocksMethodSupported(method string) bool {
	return shadowsocksMethods[strings.ToLower(strings.TrimSpace(method))]
}

// VMessSecuritySupported reports whether the VMess cipher is supported.
func VMessSecuritySupported(v string) bool {
	return vmessSecurities[strings.ToLower(strings.TrimSpace(v))]
}

// TUICCongestionSupported reports whether the TUIC congestion controller is
// supported.
func TUICCongestionSupported(v string) bool {
	return tuicCongestionControls[strings.ToLower(strings.TrimSpace(v))]
}

// TICUDPRelayModeSupported reports whether the TUIC UDP relay mode is
// supported.
func TICUDPRelayModeSupported(v string) bool {
	return tuicUDPRelayModes[strings.ToLower(strings.TrimSpace(v))]
}

// ValidSocksVersion reports whether v is a supported SOCKS version.
func ValidSocksVersion(v string) bool {
	switch v {
	case "4", "4a", "5":
		return true
	}
	return false
}

// Validate performs offline semantic checks on a parsed node and fills safe
// defaults (protocol, TLS server name, cipher defaults). It never mutates
// credential values.
func (n *Node) Validate() error {
	if n.Host == "" {
		return errors.New("пустой адрес сервера")
	}
	if strings.ContainsAny(n.Host, " \t\r\n/\\") {
		return errors.New("некорректный адрес сервера")
	}
	if n.Port < 1 || n.Port > 65535 {
		return errors.New("порт вне диапазона")
	}
	n.Protocol = n.ProtocolID()
	if n.Name == "" {
		n.Name = n.Endpoint()
	}
	if fp := strings.ToLower(strings.TrimSpace(n.Fingerprint)); fp != "" {
		if !ValidFingerprint(fp) {
			return fmt.Errorf("неподдерживаемый fingerprint %q", fp)
		}
		n.Fingerprint = fp
	}

	switch n.Protocol {
	case "vless":
		return n.validateVLESS()
	case "vmess":
		return n.validateVMess()
	case "trojan":
		return n.validateTrojan()
	case "shadowsocks":
		return n.validateShadowsocks()
	case "hysteria2":
		return n.validateHysteria2()
	case "tuic":
		return n.validateTUIC()
	case "socks":
		return n.validateSOCKS()
	case "http":
		return n.validateHTTP()
	default:
		return fmt.Errorf("неподдерживаемый протокол %q", n.Protocol)
	}
}

func (n *Node) validateVLESS() error {
	if !reUUID.MatchString(strings.ToLower(n.UUID)) {
		return errors.New("некорректный UUID")
	}
	if err := n.validateV2RayTransport(); err != nil {
		return err
	}
	switch n.Security {
	case "reality":
		if n.PublicKey == "" {
			return errors.New("reality без public key (pbk)")
		}
		if n.SNI == "" {
			n.SNI = n.Host
		}
	case "tls":
		if n.SNI == "" {
			n.SNI = n.Host
		}
	case "none", "":
		n.Security = "none"
	default:
		return fmt.Errorf("неподдерживаемый тип безопасности %q", n.Security)
	}
	if n.Encryption != "" && n.Encryption != "none" {
		return fmt.Errorf("неподдерживаемое шифрование %q", n.Encryption)
	}
	return nil
}

func (n *Node) validateVMess() error {
	if !reUUID.MatchString(strings.ToLower(n.UUID)) {
		return errors.New("некорректный UUID")
	}
	if n.VMessSecurity == "" {
		n.VMessSecurity = "auto"
	}
	if !VMessSecuritySupported(n.VMessSecurity) {
		return fmt.Errorf("неподдерживаемое шифрование VMess %q", n.VMessSecurity)
	}
	if n.AlterID < 0 || n.AlterID > 65535 {
		return errors.New("некорректный alterId")
	}
	if err := n.validateV2RayTransport(); err != nil {
		return err
	}
	switch n.Security {
	case "tls":
		if n.SNI == "" {
			n.SNI = n.Host
		}
	case "none", "":
		n.Security = "none"
	default:
		return fmt.Errorf("неподдерживаемый тип безопасности %q", n.Security)
	}
	if n.Encryption != "" && n.Encryption != "none" {
		return fmt.Errorf("неподдерживаемое шифрование %q", n.Encryption)
	}
	return nil
}

func (n *Node) validateTrojan() error {
	if n.Password == "" {
		return errors.New("Trojan: пустой пароль")
	}
	if err := n.validateV2RayTransport(); err != nil {
		return err
	}
	switch n.Security {
	case "tls", "":
		n.Security = "tls"
		if n.SNI == "" {
			n.SNI = n.Host
		}
	default:
		return fmt.Errorf("Trojan поддерживается только с TLS (получено %q)", n.Security)
	}
	return nil
}

func (n *Node) validateV2RayTransport() error {
	switch n.Network {
	case "":
		n.Network = "tcp"
	case "tcp", "ws", "grpc":
	default:
		return fmt.Errorf("неподдерживаемый транспорт %q", n.Network)
	}
	return nil
}

func (n *Node) validateShadowsocks() error {
	n.Method = strings.ToLower(strings.TrimSpace(n.Method))
	if !ShadowsocksMethodSupported(n.Method) {
		return fmt.Errorf("неподдерживаемый шифр Shadowsocks %q", n.Method)
	}
	if n.Password == "" {
		return errors.New("Shadowsocks: пустой пароль")
	}
	if n.Security != "" && n.Security != "none" {
		return fmt.Errorf("Shadowsocks не использует TLS (получено %q)", n.Security)
	}
	n.Security = "none"
	n.Network = ""
	return nil
}

func (n *Node) validateHysteria2() error {
	if n.Password == "" {
		return errors.New("Hysteria2: пустой пароль")
	}
	if n.Security != "" && n.Security != "tls" {
		return fmt.Errorf("Hysteria2 поддерживается только с TLS (получено %q)", n.Security)
	}
	n.Security = "tls"
	if n.SNI == "" {
		n.SNI = n.Host
	}
	n.ObfsType = strings.ToLower(strings.TrimSpace(n.ObfsType))
	if n.ObfsType != "" {
		if n.ObfsType != "salamander" {
			return fmt.Errorf("неподдерживаемый obfs Hysteria2 %q", n.ObfsType)
		}
		if n.ObfsPassword == "" {
			return errors.New("Hysteria2: obfs без пароля")
		}
	} else if n.ObfsPassword != "" {
		return errors.New("Hysteria2: задан пароль obfs без типа obfs")
	}
	if n.UpMbps < 0 || n.DownMbps < 0 || n.UpMbps > 100000 || n.DownMbps > 100000 {
		return errors.New("Hysteria2: некорректная полоса пропускания")
	}
	n.Network = ""
	return nil
}

func (n *Node) validateTUIC() error {
	if !reUUID.MatchString(strings.ToLower(n.UUID)) {
		return errors.New("некорректный UUID")
	}
	if n.Password == "" {
		return errors.New("TUIC: пустой пароль")
	}
	if n.Security != "" && n.Security != "tls" {
		return fmt.Errorf("TUIC поддерживается только с TLS (получено %q)", n.Security)
	}
	n.Security = "tls"
	if n.SNI == "" {
		n.SNI = n.Host
	}
	n.CongestionControl = strings.ToLower(strings.TrimSpace(n.CongestionControl))
	if n.CongestionControl != "" && !TUICCongestionSupported(n.CongestionControl) {
		return fmt.Errorf("неподдерживаемый congestion control TUIC %q", n.CongestionControl)
	}
	n.UDPRelayMode = strings.ToLower(strings.TrimSpace(n.UDPRelayMode))
	if n.UDPRelayMode != "" && !TICUDPRelayModeSupported(n.UDPRelayMode) {
		return fmt.Errorf("неподдерживаемый UDP relay mode TUIC %q", n.UDPRelayMode)
	}
	n.Network = ""
	return nil
}

func (n *Node) validateSOCKS() error {
	if n.SocksVersion == "" {
		n.SocksVersion = "5"
	}
	if !ValidSocksVersion(n.SocksVersion) {
		return fmt.Errorf("неподдерживаемая версия SOCKS %q", n.SocksVersion)
	}
	if n.Security != "" && n.Security != "none" {
		return fmt.Errorf("SOCKS не использует TLS (получено %q)", n.Security)
	}
	n.Security = "none"
	n.Network = ""
	return nil
}

func (n *Node) validateHTTP() error {
	switch n.Security {
	case "tls":
		if n.SNI == "" {
			n.SNI = n.Host
		}
	case "none", "":
		n.Security = "none"
	default:
		return fmt.Errorf("неподдерживаемый тип безопасности %q", n.Security)
	}
	n.Network = ""
	return nil
}
