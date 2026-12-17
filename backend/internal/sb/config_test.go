package sb

import (
	"encoding/json"
	"strings"
	"testing"

	"lgvpn/internal/model"
)

func testNode() model.Node {
	return model.Node{
		ID: "abc", Name: "NL 1", Host: "nl1.example.com", Port: 443,
		UUID:    "11111111-2222-3333-4444-555555555555",
		Network: "tcp", Security: "reality", SNI: "www.microsoft.com",
		Fingerprint: "chrome", PublicKey: "Xr4t3Q0k9m2s7v1c5b8n0aZ2lP6yH4jK8wQ1eR3tY6u",
		ShortID: "ab12", Flow: "xtls-rprx-vision", Encryption: "none",
		CountryCode: "NL", CountryName: "Нидерланды", Valid: true,
	}
}

func TestBuildRealityConfig(t *testing.T) {
	cfg, err := Build(BuildOptions{
		Node: testNode(), Settings: model.DefaultSettings(), ServerIP: "203.0.113.10",
		LogPath: "/var/lib/lgvpn/logs/engine.log",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	in := doc["inbounds"].([]any)[0].(map[string]any)
	if in["type"] != "tun" || in["interface_name"] != "tun0" {
		t.Fatalf("tun inbound: %v", in)
	}
	if in["auto_route"] != false {
		t.Fatal("auto_route must stay false: routing is owned by lgvpnd")
	}
	out := doc["outbounds"].([]any)[0].(map[string]any)
	if out["server"] != "203.0.113.10" || out["server_port"] != float64(443) {
		t.Fatalf("outbound server: %v", out)
	}
	tls := out["tls"].(map[string]any)
	if tls["server_name"] != "www.microsoft.com" {
		t.Fatalf("sni: %v", tls)
	}
	reality := tls["reality"].(map[string]any)
	if reality["public_key"] != testNode().PublicKey || reality["short_id"] != "ab12" {
		t.Fatalf("reality: %v", reality)
	}
	if tls["utls"].(map[string]any)["fingerprint"] != "chrome" {
		t.Fatalf("utls: %v", tls)
	}
	if doc["route"].(map[string]any)["final"] != "proxy" {
		t.Fatalf("route: %v", doc["route"])
	}
	if strings.Contains(string(b), "auto_route\": true") {
		t.Fatal("auto_route leaked")
	}
}

func TestBuildRejectsInvalid(t *testing.T) {
	n := testNode()
	n.Port = 0
	if _, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()}); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestValidateRejectsAutoRoute(t *testing.T) {
	cfg, err := Build(BuildOptions{Node: testNode(), Settings: model.DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Inbounds[0].AutoRoute = true
	if err := Validate(cfg); err == nil {
		t.Fatal("auto_route must be rejected")
	}
}

func TestBuildWSTransport(t *testing.T) {
	n := testNode()
	n.Security = "tls"
	n.Network = "ws"
	n.Path = "/ws"
	n.HostHeader = "cdn.example.com"
	cfg, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Outbounds[0].Transport == nil || cfg.Outbounds[0].Transport.Type != "ws" {
		t.Fatalf("ws transport missing: %+v", cfg.Outbounds[0])
	}
	if cfg.Outbounds[0].TLS.Reality != nil {
		t.Fatal("reality must not be set for tls")
	}
}

func TestMTUAndStackFromSettings(t *testing.T) {
	s := model.DefaultSettings()
	s.MTU = 1280
	s.TunStack = "gvisor"
	cfg, err := Build(BuildOptions{Node: testNode(), Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Inbounds[0].MTU != 1280 || cfg.Inbounds[0].Stack != "gvisor" {
		t.Fatalf("settings not applied: %+v", cfg.Inbounds[0])
	}
}

func TestRejectsUnsupportedTransports(t *testing.T) {
	for _, netw := range []string{"http", "h2", "kcp", "quic"} {
		n := testNode()
		n.Network = netw
		if _, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()}); err == nil {
			t.Errorf("transport %q silently accepted", netw)
		}
	}
	for _, netw := range []string{"tcp", "ws", "grpc"} {
		n := testNode()
		n.Network = netw
		n.Security = "tls"
		if _, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()}); err != nil {
			t.Errorf("supported transport %q rejected: %v", netw, err)
		}
	}
	bad := &Config{}
	if err := Validate(bad); err == nil {
		t.Fatal("empty config must fail")
	}
}

func TestValidateRejectsUnknownTransportInConfig(t *testing.T) {
	cfg, err := Build(BuildOptions{Node: testNode(), Settings: model.DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Outbounds[0].Transport = &Transport{Type: "http"}
	if err := Validate(cfg); err == nil {
		t.Fatal("unsupported transport in config must be rejected")
	}
}
