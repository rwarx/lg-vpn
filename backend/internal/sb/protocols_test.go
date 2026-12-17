package sb

import (
	"encoding/json"
	"testing"

	"lgvpn/internal/model"
)

func buildNode(t *testing.T, n model.Node) Outbound {
	t.Helper()
	cfg, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()})
	if err != nil {
		t.Fatalf("Build(%s): %v", n.ProtocolID(), err)
	}
	return cfg.Outbounds[0]
}

func TestBuildVMess(t *testing.T) {
	n := model.Node{
		Protocol: "vmess", Host: "vm.example.com", Port: 443,
		UUID: testNode().UUID, VMessSecurity: "aes-128-gcm", AlterID: 0,
		Network: "ws", Security: "tls", SNI: "cdn.example.com",
		Fingerprint: "firefox", Path: "/ws", HostHeader: "cdn.example.com",
	}
	o := buildNode(t, n)
	if o.Type != "vmess" || o.UUID != n.UUID || o.Security != "aes-128-gcm" || o.AlterID != 0 {
		t.Fatalf("vmess core: %+v", o)
	}
	if o.TLS == nil || !o.TLS.Enabled || o.TLS.ServerName != "cdn.example.com" {
		t.Fatalf("vmess tls: %+v", o.TLS)
	}
	if o.TLS.UTLS == nil || o.TLS.UTLS.Fingerprint != "firefox" {
		t.Fatalf("vmess utls: %+v", o.TLS.UTLS)
	}
	if o.Transport == nil || o.Transport.Type != "ws" || o.Transport.Path != "/ws" || o.Transport.Headers["Host"] != "cdn.example.com" {
		t.Fatalf("vmess transport: %+v", o.Transport)
	}
	// Plaintext VMess has no TLS block and default uTLS when TLS is added.
	n.Security = "none"
	n.Network = "tcp"
	o = buildNode(t, n)
	if o.TLS != nil || o.Transport != nil {
		t.Fatalf("plain vmess: %+v", o)
	}
	n.Security = "tls"
	n.SNI = ""
	o = buildNode(t, n)
	if o.TLS == nil || o.TLS.ServerName != "vm.example.com" || o.TLS.UTLS == nil || o.TLS.UTLS.Fingerprint != "firefox" {
		t.Fatalf("vmess tls fallback: %+v", o.TLS)
	}
	// alter_id and security survive marshaling.
	n.AlterID = 16
	n.VMessSecurity = "chacha20-poly1305"
	o = buildNode(t, n)
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["alter_id"] != float64(16) || doc["security"] != "chacha20-poly1305" {
		t.Fatalf("vmess json: %v", doc)
	}
}

func TestBuildTrojan(t *testing.T) {
	n := model.Node{
		Protocol: "trojan", Host: "tr.example.com", Port: 443, Password: "p@ss",
		Network: "grpc", ServiceName: "svc", Security: "tls", SNI: "tr.example.com",
	}
	o := buildNode(t, n)
	if o.Type != "trojan" || o.Password != "p@ss" || o.UUID != "" {
		t.Fatalf("trojan core: %+v", o)
	}
	if o.TLS == nil || !o.TLS.Enabled || o.TLS.UTLS == nil || o.TLS.UTLS.Fingerprint != "chrome" {
		t.Fatalf("trojan tls defaults: %+v", o.TLS)
	}
	if o.Transport == nil || o.Transport.Type != "grpc" || o.Transport.ServiceName != "svc" {
		t.Fatalf("trojan grpc: %+v", o.Transport)
	}
	// SNI falls back to host.
	n.SNI = ""
	n.Network = "tcp"
	n.ServiceName = ""
	o = buildNode(t, n)
	if o.TLS == nil || o.TLS.ServerName != "tr.example.com" || o.Transport != nil {
		t.Fatalf("trojan tcp: %+v", o)
	}
	// Missing TLS or Reality is rejected by validation.
	for _, mut := range []func(*model.Node){
		func(n *model.Node) { n.Security = "none" },
		func(n *model.Node) { n.Security = "reality"; n.PublicKey = testNode().PublicKey },
		func(n *model.Node) { n.Password = "" },
	} {
		bad := n
		mut(&bad)
		if _, err := Build(BuildOptions{Node: bad, Settings: model.DefaultSettings()}); err == nil {
			t.Errorf("trojan mutated node accepted: %+v", bad)
		}
	}
}

func TestBuildShadowsocks(t *testing.T) {
	n := model.Node{
		Protocol: "shadowsocks", Host: "ss.example.com", Port: 8388,
		Method: "2022-blake3-aes-256-gcm", Password: "base64key",
	}
	o := buildNode(t, n)
	if o.Type != "shadowsocks" || o.Method != "2022-blake3-aes-256-gcm" || o.Password != "base64key" {
		t.Fatalf("ss core: %+v", o)
	}
	if o.TLS != nil || o.Transport != nil || o.UUID != "" || o.Security != "" {
		t.Fatalf("ss extra fields: %+v", o)
	}
	for _, mut := range []func(*model.Node){
		func(n *model.Node) { n.Method = "rc4-md5" },
		func(n *model.Node) { n.Password = "" },
		func(n *model.Node) { n.Security = "tls" },
	} {
		bad := n
		mut(&bad)
		if _, err := Build(BuildOptions{Node: bad, Settings: model.DefaultSettings()}); err == nil {
			t.Errorf("shadowsocks mutated node accepted: %+v", bad)
		}
	}
}

func TestBuildHysteria2(t *testing.T) {
	n := model.Node{
		Protocol: "hysteria2", Host: "hy.example.com", Port: 443, Password: "pw",
		SNI: "edge.example.com", UpMbps: 20, DownMbps: 100,
		ObfsType: "salamander", ObfsPassword: "ob",
	}
	o := buildNode(t, n)
	if o.Type != "hysteria2" || o.Password != "pw" || o.UpMbps != 20 || o.DownMbps != 100 {
		t.Fatalf("hy2 core: %+v", o)
	}
	if o.Obfs == nil || o.Obfs.Type != "salamander" || o.Obfs.Password != "ob" {
		t.Fatalf("hy2 obfs: %+v", o.Obfs)
	}
	if o.TLS == nil || !o.TLS.Enabled || o.TLS.ServerName != "edge.example.com" {
		t.Fatalf("hy2 tls: %+v", o.TLS)
	}
	if len(o.TLS.ALPN) != 1 || o.TLS.ALPN[0] != "h3" {
		t.Fatalf("hy2 alpn default: %v", o.TLS.ALPN)
	}
	if o.TLS.UTLS != nil || o.Transport != nil || o.UUID != "" {
		t.Fatalf("hy2 extra: %+v", o)
	}
	// Explicit ALPN is preserved; fingerprint enables uTLS.
	n.ALPN = "h3, h3-29"
	n.Fingerprint = "chrome"
	n.ObfsType = ""
	n.ObfsPassword = ""
	n.SNI = ""
	o = buildNode(t, n)
	if len(o.TLS.ALPN) != 2 || o.TLS.ALPN[1] != "h3-29" || o.TLS.UTLS == nil || o.TLS.ServerName != "hy.example.com" {
		t.Fatalf("hy2 options: %+v", o.TLS)
	}
	for _, mut := range []func(*model.Node){
		func(n *model.Node) { n.Password = "" },
		func(n *model.Node) { n.Security = "none" },
		func(n *model.Node) { n.ObfsType = "xor"; n.ObfsPassword = "x" },
		func(n *model.Node) { n.ObfsType = "salamander"; n.ObfsPassword = "" },
		func(n *model.Node) { n.UpMbps = -1 },
		func(n *model.Node) { n.ObfsType = "salamander"; n.ObfsPassword = "x"; n.DownMbps = 100001 },
	} {
		bad := n
		mut(&bad)
		if _, err := Build(BuildOptions{Node: bad, Settings: model.DefaultSettings()}); err == nil {
			t.Errorf("hysteria2 mutated node accepted: %+v", bad)
		}
	}
}

func TestBuildTUIC(t *testing.T) {
	n := model.Node{
		Protocol: "tuic", Host: "tu.example.com", Port: 443,
		UUID: testNode().UUID, Password: "pw",
		CongestionControl: "bbr", UDPRelayMode: "native", SNI: "tu.example.com",
	}
	o := buildNode(t, n)
	if o.Type != "tuic" || o.UUID != n.UUID || o.Password != "pw" ||
		o.CongestionControl != "bbr" || o.UDPRelayMode != "native" {
		t.Fatalf("tuic core: %+v", o)
	}
	if o.TLS == nil || !o.TLS.Enabled || len(o.TLS.ALPN) != 1 || o.TLS.ALPN[0] != "h3" {
		t.Fatalf("tuic tls: %+v", o.TLS)
	}
	if o.TLS.UTLS != nil || o.Transport != nil {
		t.Fatalf("tuic extra: %+v", o)
	}
	// Defaults when congestion/relay are empty.
	n.CongestionControl = ""
	n.UDPRelayMode = ""
	n.SNI = ""
	o = buildNode(t, n)
	if o.CongestionControl != "" || o.UDPRelayMode != "" || o.TLS.ServerName != "tu.example.com" {
		t.Fatalf("tuic defaults: %+v", o)
	}
	for _, mut := range []func(*model.Node){
		func(n *model.Node) { n.UUID = "bad" },
		func(n *model.Node) { n.Password = "" },
		func(n *model.Node) { n.Security = "none" },
		func(n *model.Node) { n.CongestionControl = "reno" },
		func(n *model.Node) { n.UDPRelayMode = "stream" },
	} {
		bad := n
		mut(&bad)
		if _, err := Build(BuildOptions{Node: bad, Settings: model.DefaultSettings()}); err == nil {
			t.Errorf("tuic mutated node accepted: %+v", bad)
		}
	}
}

func TestBuildSOCKS(t *testing.T) {
	cases := []struct {
		version string
		want    string
	}{
		{"", "5"},
		{"5", "5"},
		{"4", "4"},
		{"4a", "4a"},
	}
	for _, tc := range cases {
		n := model.Node{
			Protocol: "socks", Host: "so.example.com", Port: 1080,
			SocksVersion: tc.version, Username: "u", Password: "p",
		}
		o := buildNode(t, n)
		if o.Type != "socks" || o.Version != tc.want || o.Username != "u" || o.Password != "p" {
			t.Fatalf("socks %q: %+v", tc.version, o)
		}
		if o.TLS != nil || o.Transport != nil || o.UUID != "" || o.Method != "" {
			t.Fatalf("socks extra: %+v", o)
		}
	}
	n := model.Node{Protocol: "socks", Host: "so.example.com", Port: 1080, SocksVersion: "3"}
	if _, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()}); err == nil {
		t.Fatal("SOCKS version 3 accepted")
	}
	n = model.Node{Protocol: "socks", Host: "so.example.com", Port: 1080, Security: "tls"}
	if _, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()}); err == nil {
		t.Fatal("SOCKS with TLS accepted")
	}
}

func TestBuildHTTPProxy(t *testing.T) {
	n := model.Node{
		Protocol: "http", Host: "hp.example.com", Port: 8080,
		Username: "u", Password: "p",
	}
	o := buildNode(t, n)
	if o.Type != "http" || o.Username != "u" || o.Password != "p" {
		t.Fatalf("http core: %+v", o)
	}
	if o.TLS != nil || o.Transport != nil || o.UUID != "" || o.Method != "" || o.Version != "" {
		t.Fatalf("http extra: %+v", o)
	}
	// HTTPS proxy uses TLS with no default uTLS.
	n.Security = "tls"
	n.SNI = "proxy.example.com"
	n.ALPN = "http/1.1"
	o = buildNode(t, n)
	if o.TLS == nil || !o.TLS.Enabled || o.TLS.ServerName != "proxy.example.com" {
		t.Fatalf("https proxy tls: %+v", o.TLS)
	}
	if len(o.TLS.ALPN) != 1 || o.TLS.ALPN[0] != "http/1.1" || o.TLS.UTLS != nil {
		t.Fatalf("https proxy alpn/utls: %+v", o.TLS)
	}
	n.Security = "reality"
	n.PublicKey = testNode().PublicKey
	if _, err := Build(BuildOptions{Node: n, Settings: model.DefaultSettings()}); err == nil {
		t.Fatal("HTTP proxy with Reality accepted")
	}
}

func TestValidateCrossProtocolFields(t *testing.T) {
	base := testNode()
	cases := []struct {
		name string
		mut  func(*Outbound)
	}{
		{"vless with password", func(o *Outbound) { o.Password = "x" }},
		{"vless with username", func(o *Outbound) { o.Username = "x" }},
		{"vmess bad security", func(o *Outbound) { o.Type = "vmess"; o.Security = "rc4" }},
		{"vless insecure", func(o *Outbound) { o.TLS.Insecure = true }},
		{"vless bad fingerprint", func(o *Outbound) { o.TLS.UTLS.Fingerprint = "netscape" }},
		{"vless reality disabled", func(o *Outbound) { o.TLS.Reality.Enabled = false }},
		{"vless unknown transport", func(o *Outbound) { o.Transport = &Transport{Type: "http"} }},
		{"vless ws non-host header", func(o *Outbound) {
			o.Transport = &Transport{Type: "ws", Path: "/", Headers: map[string]string{"X-Extra": "1"}}
		}},
		{"grpc with path", func(o *Outbound) { o.Transport = &Transport{Type: "grpc", Path: "/x"} }},
		{"multiplex set", func(o *Outbound) { o.Multiplex = &Multiplex{Enabled: true} }},
	}
	for _, tc := range cases {
		cfg, err := Build(BuildOptions{Node: base, Settings: model.DefaultSettings()})
		if err != nil {
			t.Fatal(err)
		}
		tc.mut(&cfg.Outbounds[0])
		if err := Validate(cfg); err == nil {
			t.Errorf("%s: Validate accepted config", tc.name)
		}
	}
}

func TestOutboundJSONKeys(t *testing.T) {
	n := model.Node{
		Protocol: "hysteria2", Host: "hy.example.com", Port: 443, Password: "pw",
		UpMbps: 10, DownMbps: 20, ObfsType: "salamander", ObfsPassword: "ob",
	}
	o := buildNode(t, n)
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["type"] != "hysteria2" || doc["server"] != "hy.example.com" || doc["server_port"] != float64(443) {
		t.Fatalf("hy2 json core: %v", doc)
	}
	if doc["up_mbps"] != float64(10) || doc["down_mbps"] != float64(20) {
		t.Fatalf("hy2 json bandwidth: %v", doc)
	}
	obfs := doc["obfs"].(map[string]any)
	if obfs["type"] != "salamander" || obfs["password"] != "ob" {
		t.Fatalf("hy2 json obfs: %v", obfs)
	}
	tls := doc["tls"].(map[string]any)
	if tls["enabled"] != true || tls["server_name"] != "hy.example.com" {
		t.Fatalf("hy2 json tls: %v", tls)
	}
	if _, ok := doc["uuid"]; ok {
		t.Fatalf("hy2 json leaked uuid: %v", doc)
	}
	if _, ok := doc["transport"]; ok {
		t.Fatalf("hy2 json leaked transport: %v", doc)
	}
	if _, ok := doc["insecure"]; ok {
		t.Fatalf("hy2 json insecure: %v", doc)
	}
}
