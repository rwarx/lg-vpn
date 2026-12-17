package sb

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"lgvpn/internal/fsutil"
	"lgvpn/internal/model"
)

// Config is a sing-box configuration document (schema v1.14).
type Config struct {
	Log       Log        `json:"log"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Route     Route      `json:"route"`
}

type Log struct {
	Level     string `json:"level"`
	Output    string `json:"output,omitempty"`
	Timestamp bool   `json:"timestamp"`
}

type Inbound struct {
	Type          string   `json:"type"`
	Tag           string   `json:"tag"`
	InterfaceName string   `json:"interface_name,omitempty"`
	Address       []string `json:"address,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	AutoRoute     bool     `json:"auto_route"`
	StrictRoute   bool     `json:"strict_route"`
	Stack         string   `json:"stack,omitempty"`
	UDPTimeout    string   `json:"udp_timeout,omitempty"`
}

// Outbound is a sing-box outbound. Only the fields relevant to Type are
// emitted; the JSON keys mirror sing-box option schemas v1.14.
type Outbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server,omitempty"`
	ServerPort int    `json:"server_port,omitempty"`

	// VLESS / VMess / TUIC
	UUID string `json:"uuid,omitempty"`
	Flow string `json:"flow,omitempty"`

	// VMess
	Security string `json:"security,omitempty"`
	AlterID  int    `json:"alter_id,omitempty"`

	// Trojan / Shadowsocks / Hysteria2 / TUIC / SOCKS / HTTP
	Password string `json:"password,omitempty"`
	Username string `json:"username,omitempty"`

	// Shadowsocks
	Method string `json:"method,omitempty"`

	// Hysteria2
	UpMbps   int            `json:"up_mbps,omitempty"`
	DownMbps int            `json:"down_mbps,omitempty"`
	Obfs     *Hysteria2Obfs `json:"obfs,omitempty"`

	// TUIC
	CongestionControl string `json:"congestion_control,omitempty"`
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`

	// SOCKS 4 / 4a / 5
	Version string `json:"version,omitempty"`

	TLS       *TLS       `json:"tls,omitempty"`
	Transport *Transport `json:"transport,omitempty"`
	Multiplex *Multiplex `json:"multiplex,omitempty"`
}

type Hysteria2Obfs struct {
	Type     string `json:"type"`
	Password string `json:"password"`
}

type TLS struct {
	Enabled    bool     `json:"enabled"`
	ServerName string   `json:"server_name,omitempty"`
	Insecure   bool     `json:"insecure,omitempty"`
	ALPN       []string `json:"alpn,omitempty"`
	UTLS       *UTLS    `json:"utls,omitempty"`
	Reality    *Reality `json:"reality,omitempty"`
}

type UTLS struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type Reality struct {
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key"`
	ShortID   string `json:"short_id,omitempty"`
}

type Transport struct {
	Type        string            `json:"type"`
	Path        string            `json:"path,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ServiceName string            `json:"service_name,omitempty"`
}

type Multiplex struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol,omitempty"`
}

type Route struct {
	Rules []RouteRule `json:"rules,omitempty"`
	Final string      `json:"final,omitempty"`
}

type RouteRule struct {
	Protocol string `json:"protocol,omitempty"`
	Outbound string `json:"outbound,omitempty"`
	Action   string `json:"action,omitempty"`
}

// BuildOptions describes one generated profile.
type BuildOptions struct {
	Node     model.Node
	Settings model.Settings
	ServerIP string // resolved address; empty means use node host
	TunName  string
	TunAddr  string // e.g. 172.19.0.1/30
	LogPath  string
}

// DefaultTunAddress is the gateway of the tunnel network.
const DefaultTunAddress = "172.19.0.1/30"

// DefaultTunName is the interface the engine creates.
const DefaultTunName = "tun0"

// Build translates a node into a sing-box configuration.
func Build(o BuildOptions) (*Config, error) {
	n := o.Node
	if err := n.Validate(); err != nil {
		return nil, err
	}
	tun := o.TunName
	if tun == "" {
		tun = DefaultTunName
	}
	addr := o.TunAddr
	if addr == "" {
		addr = DefaultTunAddress
	}
	mtu := o.Settings.MTU
	if mtu == 0 {
		mtu = 1400
	}
	stack := o.Settings.TunStack
	if stack == "" {
		stack = "system"
	}
	server := o.ServerIP
	if server == "" {
		server = n.Host
	}

	proxy, err := buildProxy(n, server)
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		Log: Log{
			Level:     logLevel(o.Settings.LogLevel),
			Output:    o.LogPath,
			Timestamp: true,
		},
		Inbounds: []Inbound{{
			Type:          "tun",
			Tag:           "tun-in",
			InterfaceName: tun,
			Address:       []string{addr},
			MTU:           mtu,
			// Routing is owned by lgvpnd (policy routing with rollback),
			// so the engine must not touch the system routing table.
			AutoRoute:   false,
			StrictRoute: false,
			Stack:       stack,
			UDPTimeout:  "5m",
		}},
		Outbounds: []Outbound{
			proxy,
			{Type: "direct", Tag: "direct"},
			{Type: "block", Tag: "block"},
		},
		Route: Route{
			Final: "proxy",
		},
	}
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func buildProxy(n model.Node, server string) (Outbound, error) {
	proxy := Outbound{
		Type:       n.ProtocolID(),
		Tag:        "proxy",
		Server:     server,
		ServerPort: n.Port,
	}
	switch n.ProtocolID() {
	case "vless":
		proxy.UUID = n.UUID
		proxy.Flow = n.Flow
		if n.Security != "none" {
			proxy.TLS = buildTLS(n, nil)
		}
		proxy.Transport = buildTransport(n)
	case "vmess":
		proxy.UUID = n.UUID
		proxy.Security = n.VMessSecurity
		proxy.AlterID = n.AlterID
		if n.Security != "none" {
			proxy.TLS = buildTLS(n, nil)
		}
		proxy.Transport = buildTransport(n)
	case "trojan":
		proxy.Password = n.Password
		proxy.TLS = buildTLS(n, nil)
		proxy.Transport = buildTransport(n)
	case "shadowsocks":
		proxy.Method = n.Method
		proxy.Password = n.Password
	case "hysteria2":
		proxy.Password = n.Password
		proxy.UpMbps = n.UpMbps
		proxy.DownMbps = n.DownMbps
		if n.ObfsType != "" {
			proxy.Obfs = &Hysteria2Obfs{Type: n.ObfsType, Password: n.ObfsPassword}
		}
		// Hysteria2 runs over QUIC with HTTP/3 ALPN by protocol definition.
		proxy.TLS = buildTLS(n, []string{"h3"})
	case "tuic":
		proxy.UUID = n.UUID
		proxy.Password = n.Password
		proxy.CongestionControl = n.CongestionControl
		proxy.UDPRelayMode = n.UDPRelayMode
		// TUIC requires HTTP/3 ALPN.
		proxy.TLS = buildTLS(n, []string{"h3"})
	case "socks":
		proxy.Version = n.SocksVersion
		proxy.Username = n.Username
		proxy.Password = n.Password
	case "http":
		proxy.Username = n.Username
		proxy.Password = n.Password
		if n.Security == "tls" {
			proxy.TLS = buildTLS(n, nil)
		}
	default:
		return proxy, fmt.Errorf("неподдерживаемый протокол %q", n.ProtocolID())
	}
	return proxy, nil
}

func splitALPN(v string) []string {
	var out []string
	for _, a := range strings.Split(v, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func buildTLS(n model.Node, defaultALPN []string) *TLS {
	tls := &TLS{Enabled: true, ServerName: n.SNI}
	if tls.ServerName == "" {
		tls.ServerName = n.Host
	}
	tls.ALPN = splitALPN(n.ALPN)
	if len(tls.ALPN) == 0 && len(defaultALPN) > 0 {
		tls.ALPN = defaultALPN
	}
	switch n.ProtocolID() {
	case "vless", "vmess", "trojan":
		fp := n.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		tls.UTLS = &UTLS{Enabled: true, Fingerprint: fp}
	default:
		if n.Fingerprint != "" {
			tls.UTLS = &UTLS{Enabled: true, Fingerprint: n.Fingerprint}
		}
	}
	if n.Security == "reality" {
		tls.Reality = &Reality{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID}
	}
	return tls
}

func buildTransport(n model.Node) *Transport {
	switch n.Network {
	case "ws":
		p := n.Path
		if p == "" {
			p = "/"
		}
		tr := &Transport{Type: "ws", Path: p}
		if n.HostHeader != "" {
			tr.Headers = map[string]string{"Host": n.HostHeader}
		}
		return tr
	case "grpc":
		return &Transport{Type: "grpc", ServiceName: n.ServiceName}
	}
	return nil
}

func logLevel(l string) string {
	switch l {
	case "trace", "debug", "info", "warn", "error", "fatal":
		return l
	default:
		return "warn"
	}
}

// Validate performs structural checks before the engine sees the file.
func Validate(c *Config) error {
	if len(c.Inbounds) == 0 {
		return errors.New("конфигурация без входящих интерфейсов")
	}
	if len(c.Outbounds) == 0 {
		return errors.New("конфигурация без исходящих")
	}
	var proxy *Outbound
	for i := range c.Outbounds {
		if c.Outbounds[i].Tag == "proxy" {
			proxy = &c.Outbounds[i]
		}
	}
	if proxy == nil {
		return errors.New("в конфигурации нет исходящего proxy")
	}
	if proxy.Server == "" {
		return errors.New("не задан адрес сервера")
	}
	if proxy.ServerPort < 1 || proxy.ServerPort > 65535 {
		return errors.New("некорректный порт сервера")
	}
	if proxy.Multiplex != nil {
		return errors.New("multiplex не поддерживается")
	}
	if err := validateProxy(proxy); err != nil {
		return err
	}
	for _, in := range c.Inbounds {
		if in.Type == "tun" {
			if in.InterfaceName == "" {
				return errors.New("tun без имени интерфейса")
			}
			if len(in.Address) == 0 {
				return errors.New("tun без адреса")
			}
			if in.AutoRoute {
				return errors.New("auto_route должен быть выключен: маршрутизацией управляет lgvpnd")
			}
			switch in.Stack {
			case "", "system", "gvisor", "mixed":
			default:
				return fmt.Errorf("неизвестный стек tun %q", in.Stack)
			}
		}
	}
	return nil
}

func validateProxy(p *Outbound) error {
	switch p.Type {
	case "vless":
		if p.UUID == "" {
			return errors.New("не задан UUID")
		}
		if p.Password != "" || p.Security != "" || p.Method != "" || p.Username != "" || p.Obfs != nil ||
			p.CongestionControl != "" || p.UDPRelayMode != "" || p.Version != "" ||
			p.UpMbps != 0 || p.DownMbps != 0 {
			return errors.New("VLESS: заданы поля другого протокола")
		}
		if err := validateTLSOptional(p, false); err != nil {
			return err
		}
		return validateTransport(p)
	case "vmess":
		if p.UUID == "" {
			return errors.New("не задан UUID")
		}
		sec := strings.ToLower(strings.TrimSpace(p.Security))
		if sec == "" {
			sec = "auto"
		}
		if !model.VMessSecuritySupported(sec) {
			return fmt.Errorf("неподдерживаемое шифрование VMess %q", p.Security)
		}
		p.Security = sec
		if p.AlterID < 0 || p.AlterID > 65535 {
			return errors.New("некорректный alter_id")
		}
		if p.Password != "" || p.Flow != "" || p.Method != "" || p.Username != "" || p.Obfs != nil ||
			p.CongestionControl != "" || p.UDPRelayMode != "" || p.Version != "" ||
			p.UpMbps != 0 || p.DownMbps != 0 {
			return errors.New("VMess: заданы поля другого протокола")
		}
		if err := validateTLSOptional(p, false); err != nil {
			return err
		}
		return validateTransport(p)
	case "trojan":
		if p.Password == "" {
			return errors.New("Trojan: не задан пароль")
		}
		if p.UUID != "" || p.Flow != "" || p.Security != "" || p.Method != "" || p.Username != "" || p.Obfs != nil ||
			p.CongestionControl != "" || p.UDPRelayMode != "" || p.Version != "" ||
			p.UpMbps != 0 || p.DownMbps != 0 {
			return errors.New("Trojan: заданы поля другого протокола")
		}
		if p.TLS == nil || !p.TLS.Enabled {
			return errors.New("Trojan требует TLS")
		}
		if err := validateTLS(p.TLS, p.Type); err != nil {
			return err
		}
		return validateTransport(p)
	case "shadowsocks":
		if !model.ShadowsocksMethodSupported(p.Method) {
			return fmt.Errorf("неподдерживаемый шифр Shadowsocks %q", p.Method)
		}
		if p.Password == "" {
			return errors.New("Shadowsocks: не задан пароль")
		}
		if p.UUID != "" || p.Flow != "" || p.Security != "" || p.Username != "" || p.TLS != nil || p.Transport != nil ||
			p.Obfs != nil || p.CongestionControl != "" || p.UDPRelayMode != "" || p.Version != "" ||
			p.UpMbps != 0 || p.DownMbps != 0 {
			return errors.New("Shadowsocks: заданы неподдерживаемые поля")
		}
	case "hysteria2":
		if p.Password == "" {
			return errors.New("Hysteria2: не задан пароль")
		}
		if p.UUID != "" || p.Flow != "" || p.Security != "" || p.Method != "" || p.Username != "" || p.Transport != nil ||
			p.CongestionControl != "" || p.UDPRelayMode != "" || p.Version != "" {
			return errors.New("Hysteria2: заданы поля другого протокола")
		}
		if p.UpMbps < 0 || p.DownMbps < 0 || p.UpMbps > 100000 || p.DownMbps > 100000 {
			return errors.New("Hysteria2: некорректная полоса пропускания")
		}
		if p.Obfs != nil {
			if strings.ToLower(p.Obfs.Type) != "salamander" || p.Obfs.Password == "" {
				return errors.New("Hysteria2: неподдерживаемый obfs")
			}
		}
		if p.TLS == nil || !p.TLS.Enabled {
			return errors.New("Hysteria2 требует TLS")
		}
		return validateTLS(p.TLS, p.Type)
	case "tuic":
		if p.UUID == "" {
			return errors.New("TUIC: не задан UUID")
		}
		if p.Password == "" {
			return errors.New("TUIC: не задан пароль")
		}
		if p.Flow != "" || p.Security != "" || p.Method != "" || p.Username != "" || p.Transport != nil || p.Obfs != nil || p.Version != "" ||
			p.UpMbps != 0 || p.DownMbps != 0 {
			return errors.New("TUIC: заданы поля другого протокола")
		}
		if p.CongestionControl != "" && !model.TUICCongestionSupported(p.CongestionControl) {
			return fmt.Errorf("неподдерживаемый congestion control TUIC %q", p.CongestionControl)
		}
		if p.UDPRelayMode != "" && !model.TICUDPRelayModeSupported(p.UDPRelayMode) {
			return fmt.Errorf("неподдерживаемый UDP relay mode TUIC %q", p.UDPRelayMode)
		}
		if p.TLS == nil || !p.TLS.Enabled {
			return errors.New("TUIC требует TLS")
		}
		return validateTLS(p.TLS, p.Type)
	case "socks":
		if p.Version == "" {
			p.Version = "5"
		}
		if !model.ValidSocksVersion(p.Version) {
			return fmt.Errorf("неподдерживаемая версия SOCKS %q", p.Version)
		}
		if p.UUID != "" || p.Flow != "" || p.Security != "" || p.Method != "" || p.TLS != nil || p.Transport != nil ||
			p.Obfs != nil || p.CongestionControl != "" || p.UDPRelayMode != "" ||
			p.UpMbps != 0 || p.DownMbps != 0 {
			return errors.New("SOCKS: заданы неподдерживаемые поля")
		}
	case "http":
		if p.UUID != "" || p.Flow != "" || p.Security != "" || p.Method != "" || p.Transport != nil ||
			p.Obfs != nil || p.CongestionControl != "" || p.UDPRelayMode != "" || p.Version != "" ||
			p.UpMbps != 0 || p.DownMbps != 0 {
			return errors.New("HTTP-прокси: заданы неподдерживаемые поля")
		}
		return validateTLSOptional(p, false)
	default:
		return fmt.Errorf("неподдерживаемый тип прокси %q", p.Type)
	}
	return nil
}

func validateTLSOptional(p *Outbound, require bool) error {
	if p.TLS == nil {
		if require {
			return fmt.Errorf("%s требует TLS", strings.ToUpper(p.Type))
		}
		return nil
	}
	if !p.TLS.Enabled {
		if require {
			return fmt.Errorf("%s требует TLS", strings.ToUpper(p.Type))
		}
		if p.TLS.Reality != nil || p.TLS.UTLS != nil || p.TLS.ServerName != "" || len(p.TLS.ALPN) > 0 {
			return errors.New("выключенный TLS содержит параметры")
		}
		return nil
	}
	return validateTLS(p.TLS, p.Type)
}

func validateTLS(t *TLS, typ string) error {
	if t.Insecure {
		return errors.New("небезопасный TLS (insecure) запрещён")
	}
	if t.ServerName == "" {
		return errors.New("TLS без server_name")
	}
	if t.Reality != nil {
		if !t.Reality.Enabled {
			return errors.New("выключенный Reality в TLS")
		}
		if typ != "vless" {
			return errors.New("Reality поддерживается только для VLESS")
		}
		if t.Reality.PublicKey == "" {
			return errors.New("Reality без public key")
		}
	}
	if t.UTLS != nil {
		if !t.UTLS.Enabled {
			return errors.New("выключенный utls в TLS")
		}
		if !model.ValidFingerprint(t.UTLS.Fingerprint) {
			return fmt.Errorf("неподдерживаемый fingerprint %q", t.UTLS.Fingerprint)
		}
	}
	for _, a := range t.ALPN {
		if strings.TrimSpace(a) == "" {
			return errors.New("пустой элемент ALPN")
		}
	}
	return nil
}

func validateTransport(p *Outbound) error {
	if p.Transport == nil {
		return nil
	}
	switch p.Transport.Type {
	case "ws":
		if p.Transport.ServiceName != "" {
			return errors.New("WS с service_name")
		}
		for k := range p.Transport.Headers {
			if !strings.EqualFold(k, "host") {
				return errors.New("WS с неподдерживаемым заголовком")
			}
		}
	case "grpc":
		if p.Transport.Path != "" || len(p.Transport.Headers) > 0 {
			return errors.New("gRPC с параметрами WS")
		}
	default:
		return fmt.Errorf("неподдерживаемый транспорт %q", p.Transport.Type)
	}
	return nil
}

// Marshal renders the configuration with stable indentation.
func (c *Config) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteAtomic serialises the config and replaces the target atomically.
func WriteAtomic(path string, c *Config) error {
	b, err := c.Marshal()
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, b, 0o600)
}

// WriteFileAtomic writes data to path via a temp file + rename + fsync.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	return fsutil.WriteFileAtomic(path, data, mode)
}
