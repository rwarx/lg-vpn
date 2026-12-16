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

type Outbound struct {
	Type       string      `json:"type"`
	Tag        string      `json:"tag"`
	Server     string      `json:"server,omitempty"`
	ServerPort int         `json:"server_port,omitempty"`
	UUID       string      `json:"uuid,omitempty"`
	Flow       string      `json:"flow,omitempty"`
	TLS        *TLS        `json:"tls,omitempty"`
	Transport  *Transport  `json:"transport,omitempty"`
	Multiplex  *Multiplex  `json:"multiplex,omitempty"`
}

type TLS struct {
	Enabled     bool      `json:"enabled"`
	ServerName  string    `json:"server_name,omitempty"`
	Insecure    bool      `json:"insecure,omitempty"`
	ALPN        []string  `json:"alpn,omitempty"`
	UTLS        *UTLS     `json:"utls,omitempty"`
	Reality     *Reality  `json:"reality,omitempty"`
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
	Enabled bool   `json:"enabled"`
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
	Node      model.Node
	Settings  model.Settings
	ServerIP  string // resolved address; empty means use node host
	TunName   string
	TunAddr   string // e.g. 172.19.0.1/30
	LogPath   string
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

	proxy := Outbound{
		Type:       "vless",
		Tag:        "proxy",
		Server:     server,
		ServerPort: n.Port,
		UUID:       n.UUID,
		Flow:       n.Flow,
	}
	if n.Security != "none" {
		tls := &TLS{Enabled: true, ServerName: n.SNI}
		if tls.ServerName == "" {
			tls.ServerName = n.Host
		}
		if n.ALPN != "" {
			for _, a := range strings.Split(n.ALPN, ",") {
				if a = strings.TrimSpace(a); a != "" {
					tls.ALPN = append(tls.ALPN, a)
				}
			}
		}
		fp := n.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		tls.UTLS = &UTLS{Enabled: true, Fingerprint: fp}
		if n.Security == "reality" {
			tls.Reality = &Reality{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID}
		}
		proxy.TLS = tls
	}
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
		proxy.Transport = tr
	case "grpc":
		proxy.Transport = &Transport{Type: "grpc", ServiceName: n.ServiceName}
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
	if proxy.Type != "vless" {
		return fmt.Errorf("неподдерживаемый тип прокси %q", proxy.Type)
	}
	if proxy.Server == "" {
		return errors.New("не задан адрес сервера")
	}
	if proxy.ServerPort < 1 || proxy.ServerPort > 65535 {
		return errors.New("некорректный порт сервера")
	}
	if proxy.UUID == "" {
		return errors.New("не задан UUID")
	}
	if proxy.TLS != nil {
		if proxy.TLS.Enabled && proxy.TLS.ServerName == "" {
			return errors.New("TLS без server_name")
		}
		if proxy.TLS.Reality != nil && proxy.TLS.Reality.Enabled && proxy.TLS.Reality.PublicKey == "" {
			return errors.New("Reality без public key")
		}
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
