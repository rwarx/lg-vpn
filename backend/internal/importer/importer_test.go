package importer

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"lgvpn/internal/model"
)

const (
	tUUID = "11111111-2222-3333-4444-555555555555"
	tPBK  = "Xr4t3Q0k9m2s7v1c5b8n0aZ2lP6yH4jK8wQ1eR3tY6u"
)

func mustURI(t *testing.T, raw string) Result {
	t.Helper()
	res, err := ParseURI(raw)
	if err != nil {
		t.Fatalf("ParseURI(%q): %v", raw, err)
	}
	return res
}

func TestVLESSCompatibilityIDs(t *testing.T) {
	raw := "vless://" + tUUID + "@NL1.Example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + tPBK + "&sid=ab12&flow=xtls-rprx-vision&type=tcp#NL%20One"
	res := mustURI(t, raw)
	n := res.Node
	id := sha256.Sum256([]byte("lgvpn-node-v1|" + tUUID + "|nl1.example.com|443"))
	fp := sha256.Sum256([]byte("lgvpn-fp-v1|" + tUUID + "|" + tPBK + "|www.microsoft.com|ab12"))
	if n.ID != hex.EncodeToString(id[:8]) {
		t.Fatalf("VLESS ID changed: %s", n.ID)
	}
	if n.FP != hex.EncodeToString(fp[:8]) {
		t.Fatalf("VLESS fingerprint changed: %s", n.FP)
	}
	if n.Protocol != "vless" || n.ProtocolLabel() != "VLESS" || n.TransportLabel() != "tcp" {
		t.Fatalf("protocol metadata: %+v", n)
	}
	if n.Name != "NL One" || n.CountryCode != "NL" {
		t.Fatalf("name/country: %q %q", n.Name, n.CountryCode)
	}
}

func TestVLESSRejects(t *testing.T) {
	bad := []string{
		"vless://" + tUUID + "@h.example.com:443?security=tls&allowInsecure=1",
		"vless://" + tUUID + "@h.example.com:443?security=tls&type=kcp",
		"vless://" + tUUID + "@h.example.com:443?security=tls&type=tcp&headerType=http",
		"vless://" + tUUID + "@h.example.com:443?security=none&type=grpc&mode=multi",
		"vless://not-a-uuid@h.example.com:443",
		"vless://" + tUUID + "@h.example.com:70000",
	}
	for _, raw := range bad {
		if _, err := ParseURI(raw); err == nil {
			t.Errorf("accepted invalid VLESS: %s", raw)
		}
	}
}

func TestParseVMess(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"v": "2", "ps": "DE Frankfurt", "add": "de.example.com", "port": "8443",
		"id": tUUID, "aid": "0", "scy": "aes-128-gcm", "net": "ws",
		"type": "none", "host": "cdn.example.com", "path": "/ws", "tls": "tls",
		"sni": "cdn.example.com", "alpn": "h2,http/1.1", "fp": "firefox",
	})
	raw := "vmess://" + base64.StdEncoding.EncodeToString(payload)
	n := mustURI(t, raw).Node
	if n.Protocol != "vmess" || n.Host != "de.example.com" || n.Port != 8443 {
		t.Fatalf("endpoint: %+v", n)
	}
	if n.UUID != tUUID || n.VMessSecurity != "aes-128-gcm" || n.AlterID != 0 {
		t.Fatalf("credentials: %+v", n)
	}
	if n.Network != "ws" || n.Path != "/ws" || n.HostHeader != "cdn.example.com" {
		t.Fatalf("ws: %+v", n)
	}
	if n.Security != "tls" || n.SNI != "cdn.example.com" || n.Fingerprint != "firefox" || n.ALPN != "h2,http/1.1" {
		t.Fatalf("tls: %+v", n)
	}
	if n.Name != "DE Frankfurt" || n.CountryCode != "DE" {
		t.Fatalf("name: %q %q", n.Name, n.CountryCode)
	}
	if n.ProtocolLabel() != "VMess" || n.TransportLabel() != "ws" {
		t.Fatalf("labels: %s %s", n.ProtocolLabel(), n.TransportLabel())
	}
}

func TestParseVMessGRPCAndRejects(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"v": "2", "ps": "GRPC", "add": "g.example.com", "port": 443,
		"id": tUUID, "aid": 0, "scy": "auto", "net": "grpc", "type": "gun",
		"path": "svc", "tls": "tls",
	})
	n := mustURI(t, "vmess://"+base64.RawURLEncoding.EncodeToString(payload)).Node
	if n.Network != "grpc" || n.ServiceName != "svc" || n.Path != "" || n.HostHeader != "" {
		t.Fatalf("grpc: %+v", n)
	}

	for _, extra := range []map[string]any{
		{"add": "h.example.com", "port": 443, "id": tUUID, "aid": 0, "tls": "tls", "allowInsecure": true},
		{"add": "h.example.com", "port": 443, "id": tUUID, "aid": 0, "net": "tcp", "type": "http"},
		{"add": "h.example.com", "port": 443, "id": tUUID, "aid": 0, "net": "kcp"},
		{"add": "h.example.com", "port": 443, "id": tUUID, "aid": 0, "scy": "rc4"},
	} {
		b, _ := json.Marshal(extra)
		if _, err := ParseURI("vmess://" + base64.StdEncoding.EncodeToString(b)); err == nil {
			t.Errorf("accepted invalid VMess: %s", b)
		}
	}
}

func TestParseTrojan(t *testing.T) {
	raw := "trojan://p%40ss@tr.example.com:443?security=tls&sni=tr.example.com&type=ws&path=%2Fws&host=cdn.example.com&fp=chrome#TR%20One"
	n := mustURI(t, raw).Node
	if n.Protocol != "trojan" || n.Password != "p@ss" || n.Host != "tr.example.com" || n.Port != 443 {
		t.Fatalf("trojan: %+v", n)
	}
	if n.Security != "tls" || n.Network != "ws" || n.Path != "/ws" || n.HostHeader != "cdn.example.com" {
		t.Fatalf("trojan transport: %+v", n)
	}
	for _, bad := range []string{
		"trojan://pass@tr.example.com:443?security=none",
		"trojan://pass@tr.example.com:443?security=reality",
		"trojan://pass@tr.example.com:443?allowInsecure=1",
		"trojan://pass@tr.example.com:443?type=kcp",
		"trojan://@tr.example.com:443",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("accepted invalid Trojan: %s", bad)
		}
	}
}

func TestParseShadowsocksVariants(t *testing.T) {
	// SIP002 with base64 userinfo.
	user := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret"))
	n := mustURI(t, "ss://"+user+"@ss.example.com:8388#SS%20One").Node
	if n.Protocol != "shadowsocks" || n.Method != "aes-256-gcm" || n.Password != "secret" || n.Port != 8388 {
		t.Fatalf("sip002: %+v", n)
	}
	// SIP002 plain userinfo (percent-encoded password with colon).
	n = mustURI(t, "ss://chacha20-ietf-poly1305:p%3Ass@ss.example.com:8388#Plain").Node
	if n.Password != "p:ss" || n.Method != "chacha20-ietf-poly1305" {
		t.Fatalf("plain userinfo: %+v", n)
	}
	// Legacy whole-body base64.
	legacy := base64.StdEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:key@legacy.example.com:9000"))
	n = mustURI(t, "ss://"+legacy+"#Legacy").Node
	if n.Method != "2022-blake3-aes-128-gcm" || n.Password != "key" || n.Host != "legacy.example.com" || n.Port != 9000 {
		t.Fatalf("legacy: %+v", n)
	}
	if n.Name != "Legacy" || n.Security != "none" || n.TransportLabel() != "TCP" {
		t.Fatalf("legacy metadata: %+v", n)
	}

	for _, bad := range []string{
		"ss://" + user + "@ss.example.com:8388?plugin=obfs-local",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("rc4-md5:secret")) + "@ss.example.com:8388",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm")) + "@ss.example.com:8388",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("accepted invalid SS: %s", bad)
		}
	}
}

func TestParseHysteria2(t *testing.T) {
	for _, scheme := range []string{"hysteria2", "hy2"} {
		raw := scheme + "://pass@hy.example.com:443/?sni=edge.example.com&obfs=salamander&obfs-password=ob&upmbps=20&downmbps=100&alpn=h3#HY"
		n := mustURI(t, raw).Node
		if n.Protocol != "hysteria2" || n.Password != "pass" || n.Port != 443 {
			t.Fatalf("%s: %+v", scheme, n)
		}
		if n.Security != "tls" || n.SNI != "edge.example.com" || n.ObfsType != "salamander" || n.ObfsPassword != "ob" {
			t.Fatalf("%s tls/obfs: %+v", scheme, n)
		}
		if n.UpMbps != 20 || n.DownMbps != 100 || n.TransportLabel() != "QUIC" {
			t.Fatalf("%s bandwidth: %+v", scheme, n)
		}
	}
	// Password via auth query parameter.
	n := mustURI(t, "hysteria2://hy.example.com:8443?auth=qp&sni=hy.example.com").Node
	if n.Password != "qp" || n.Port != 8443 {
		t.Fatalf("auth param: %+v", n)
	}
	for _, bad := range []string{
		"hysteria2://pass@hy.example.com:443?insecure=1",
		"hysteria2://pass@hy.example.com:443?mport=443-500",
		"hysteria2://pass@hy.example.com:443?pinSHA256=abc",
		"hysteria2://pass@hy.example.com:443?obfs=wrong&obfs-password=x",
		"hysteria2://hy.example.com:443",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("accepted invalid Hysteria2: %s", bad)
		}
	}
}

func TestParseTUIC(t *testing.T) {
	raw := "tuic://" + tUUID + ":pw@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com#TUIC"
	n := mustURI(t, raw).Node
	if n.Protocol != "tuic" || n.UUID != tUUID || n.Password != "pw" {
		t.Fatalf("tuic: %+v", n)
	}
	if n.CongestionControl != "bbr" || n.UDPRelayMode != "native" || n.SNI != "tuic.example.com" || n.Security != "tls" {
		t.Fatalf("tuic opts: %+v", n)
	}
	for _, bad := range []string{
		"tuic://" + tUUID + ":pw@tuic.example.com:443?insecure=1",
		"tuic://" + tUUID + ":pw@tuic.example.com:443?udp_over_stream=1",
		"tuic://" + tUUID + ":pw@tuic.example.com:443?zero_rtt_handshake=true",
		"tuic://" + tUUID + ":pw@tuic.example.com:443?congestion_control=reno",
		"tuic://" + tUUID + "@tuic.example.com:443",
		"tuic://bad:pw@tuic.example.com:443",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("accepted invalid TUIC: %s", bad)
		}
	}
}

func TestParseSOCKS(t *testing.T) {
	cases := []struct {
		raw     string
		version string
		user    string
		pass    string
		port    int
	}{
		{"socks5://u:p@s5.example.com:1080#S5", "5", "u", "p", 1080},
		{"socks5h://u:p@s5.example.com#S5H", "5", "u", "p", 1080},
		{"socks://" + base64.RawStdEncoding.EncodeToString([]byte("bu:bp")) + "@s.example.com:1081", "5", "bu", "bp", 1081},
		{"socks4://onlyu@s4.example.com:1080#S4", "4", "onlyu", "", 1080},
		{"socks4a://s4a.example.com:1082#S4A", "4a", "", "", 1082},
	}
	for _, tc := range cases {
		n := mustURI(t, tc.raw).Node
		if n.Protocol != "socks" || n.SocksVersion != tc.version || n.Username != tc.user || n.Password != tc.pass || n.Port != tc.port {
			t.Errorf("%s: %+v", tc.raw, n)
		}
		if n.ProtocolLabel() != "SOCKS" || n.TransportLabel() != "TCP" {
			t.Errorf("%s labels: %s %s", tc.raw, n.ProtocolLabel(), n.TransportLabel())
		}
	}
	for _, bad := range []string{
		"socks5://u:p@s.example.com:1080?tls=1",
		"socks5://u:p@s.example.com:1080?security=tls",
		"socks5://u:p@s.example.com:1080?type=ws",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("accepted invalid SOCKS: %s", bad)
		}
	}
}

func TestParseHTTPProxy(t *testing.T) {
	n := mustURI(t, "http://u:p@proxy.example.com:8080#Proxy").Node
	if n.Protocol != "http" || n.Username != "u" || n.Password != "p" || n.Security != "none" || n.Port != 8080 {
		t.Fatalf("http: %+v", n)
	}
	n = mustURI(t, "https://u:p@proxy.example.com:443?sni=proxy.example.com&alpn=http/1.1#TLSProxy").Node
	if n.Security != "tls" || n.SNI != "proxy.example.com" || n.ALPN != "http/1.1" || n.Port != 443 {
		t.Fatalf("https: %+v", n)
	}
	if n.ProtocolLabel() != "HTTP" || n.TransportLabel() != "TCP" {
		t.Fatalf("labels: %s %s", n.ProtocolLabel(), n.TransportLabel())
	}
	for _, bad := range []string{
		"http://u:p@proxy.example.com:8080/some/path",
		"https://proxy.example.com:443?allowInsecure=1",
		"http://proxy.example.com:8080?type=ws",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("accepted invalid HTTP proxy: %s", bad)
		}
	}
}

func TestExtractMixedConcatenated(t *testing.T) {
	ssUser := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret"))
	vmPayload, _ := json.Marshal(map[string]any{
		"v": "2", "ps": "VM", "add": "vm.example.com", "port": 443, "id": tUUID, "aid": 0, "scy": "auto", "net": "tcp",
	})
	parts := []string{
		"vless://" + tUUID + "@v.example.com:443?security=tls&sni=v.example.com#V",
		"trojan://pass@tr.example.com:443?security=tls&sni=tr.example.com#TR",
		"ss://" + ssUser + "@ss.example.com:8388#SS",
		"hysteria2://pass@hy.example.com:443?sni=hy.example.com#HY",
		"hy2://pass2@hy2.example.com:443?sni=hy2.example.com#HY2",
		"tuic://" + tUUID + ":pw@tu.example.com:443?sni=tu.example.com#TU",
		"socks5://u:p@so.example.com:1080#SO",
		"http://u:p@hp.example.com:8080#HP",
		"vmess://" + base64.StdEncoding.EncodeToString(vmPayload),
		"wireguard://key@wg.example.com:51820#WG",
	}
	text := strings.Join(parts, "")
	nodes, rejects := Extract(text)
	if len(nodes) != 9 {
		t.Fatalf("expected 9 nodes, got %d (rejects %v)", len(nodes), rejects)
	}
	if len(rejects) != 1 || !strings.Contains(rejects[0].Reason, "схема") {
		t.Fatalf("expected one scheme reject, got %v", rejects)
	}
	seenProto := map[string]int{}
	for _, n := range nodes {
		seenProto[n.ProtocolID()]++
		if n.ID == "" || n.FP == "" || !n.Valid {
			t.Errorf("incomplete node: %+v", n)
		}
	}
	for _, p := range []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "socks", "http"} {
		if seenProto[p] == 0 {
			t.Errorf("protocol %s missing from mixed extract", p)
		}
	}
	if seenProto["hysteria2"] != 2 {
		t.Errorf("hy2 alias not parsed: %d", seenProto["hysteria2"])
	}
	// Sorted by country name then name; nodes without country fall back to empty.
	for i := 1; i < len(nodes); i++ {
		a, b := nodes[i-1], nodes[i]
		if a.CountryName > b.CountryName || (a.CountryName == b.CountryName && strings.ToLower(a.Name) > strings.ToLower(b.Name)) {
			t.Errorf("nodes not sorted: %q > %q", a.Name, b.Name)
		}
	}
}

func TestExtractDedupeAndGarbage(t *testing.T) {
	u := "trojan://pass@tr.example.com:443?security=tls#Same"
	nodes, rejects := Extract("\ufeff# comment\n" + u + "\n" + u + "\nnot a uri\n")
	if len(nodes) != 1 || len(rejects) != 0 {
		t.Fatalf("dedupe: %d nodes %v", len(nodes), rejects)
	}
	if nodes, rejects := Extract("hello world"); len(nodes) != 0 || len(rejects) != 0 {
		t.Fatalf("garbage: %v %v", nodes, rejects)
	}
}

func TestLooksLikePayload(t *testing.T) {
	if !LooksLikePayload("socks5://h:1") || !LooksLikePayload("{\"outbounds\":[]}") || !LooksLikePayload("[1]") {
		t.Fatal("valid payloads not detected")
	}
	if LooksLikePayload("") || LooksLikePayload("plain text") {
		t.Fatal("garbage detected as payload")
	}
}

func TestParseSingBoxJSON(t *testing.T) {
	doc := `{
	  "outbounds": [
	    {"type":"direct","tag":"direct"},
	    {"type":"vless","tag":"VLESS-Reality","server":"v.example.com","server_port":443,"uuid":"` + tUUID + `","flow":"xtls-rprx-vision",
	     "tls":{"enabled":true,"server_name":"www.microsoft.com","utls":{"enabled":true,"fingerprint":"chrome"},
	            "reality":{"enabled":true,"public_key":"` + tPBK + `","short_id":"ab12"}}},
	    {"type":"vmess","tag":"VMess","server":"vm.example.com","server_port":443,"uuid":"` + tUUID + `","security":"auto",
	     "tls":{"enabled":true,"server_name":"vm.example.com"},"transport":{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.com"}}},
	    {"type":"trojan","tag":"Trojan","server":"tr.example.com","server_port":443,"password":"pw",
	     "tls":{"enabled":true,"server_name":"tr.example.com"},"transport":{"type":"grpc","service_name":"svc"}},
	    {"type":"shadowsocks","tag":"SS","server":"ss.example.com","server_port":8388,"method":"2022-blake3-aes-256-gcm","password":"key"},
	    {"type":"hysteria2","tag":"HY2","server":"hy.example.com","server_port":443,"password":"pw","up_mbps":10,"down_mbps":50,
	     "obfs":{"type":"salamander","password":"ob"},"tls":{"enabled":true,"server_name":"hy.example.com"}},
	    {"type":"tuic","tag":"TUIC","server":"tu.example.com","server_port":443,"uuid":"` + tUUID + `","password":"pw",
	     "congestion_control":"bbr","udp_relay_mode":"native","tls":{"enabled":true,"server_name":"tu.example.com","alpn":["h3"]}},
	    {"type":"socks","tag":"SOCKS","server":"so.example.com","server_port":1080,"version":"5","username":"u","password":"p"},
	    {"type":"http","tag":"HTTP","server":"hp.example.com","server_port":8443,"username":"u","password":"p",
	     "tls":{"enabled":true,"server_name":"hp.example.com"}}
	  ]
	}`
	nodes, rejects, err := ParseJSONDocument([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejects: %v", rejects)
	}
	if len(nodes) != 8 {
		t.Fatalf("expected 8 nodes, got %d", len(nodes))
	}
	byName := map[string]int{}
	for i, n := range nodes {
		byName[n.Name] = i
	}
	get := func(name string) model.Node {
		i, ok := byName[name]
		if !ok {
			t.Fatalf("node %q missing", name)
		}
		return nodes[i]
	}
	if n := get("VLESS-Reality"); n.Protocol != "vless" || n.Security != "reality" || n.PublicKey != tPBK || n.Fingerprint != "chrome" {
		t.Fatalf("vless: %+v", n)
	}
	if n := get("VMess"); n.Protocol != "vmess" || n.Network != "ws" || n.Path != "/ws" || n.HostHeader != "cdn.example.com" || n.Security != "tls" {
		t.Fatalf("vmess: %+v", n)
	}
	if n := get("Trojan"); n.Protocol != "trojan" || n.Network != "grpc" || n.ServiceName != "svc" || n.Password != "pw" {
		t.Fatalf("trojan: %+v", n)
	}
	if n := get("SS"); n.Method != "2022-blake3-aes-256-gcm" || n.Password != "key" {
		t.Fatalf("ss: %+v", n)
	}
	if n := get("HY2"); n.ObfsType != "salamander" || n.ObfsPassword != "ob" || n.UpMbps != 10 || n.DownMbps != 50 || n.Security != "tls" {
		t.Fatalf("hy2: %+v", n)
	}
	if n := get("TUIC"); n.CongestionControl != "bbr" || n.ALPN != "h3" || n.Security != "tls" {
		t.Fatalf("tuic: %+v", n)
	}
	if n := get("SOCKS"); n.SocksVersion != "5" || n.Username != "u" || n.Password != "p" {
		t.Fatalf("socks: %+v", n)
	}
	if n := get("HTTP"); n.Security != "tls" || n.Username != "u" || n.Password != "p" {
		t.Fatalf("http: %+v", n)
	}
}

func TestSingBoxJSONRejects(t *testing.T) {
	bad := []string{
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","tls":{"enabled":true,"insecure":true}}`,
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","detour":"other"}`,
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","multiplex":{"enabled":true}}`,
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","network":["udp"]}`,
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","transport":{"type":"quic"}}`,
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","transport":{"type":"ws","max_early_data":2048}}`,
		`{"type":"trojan","server":"h","server_port":443,"password":"p","tls":{"enabled":true,"reality":{"enabled":true,"public_key":"x"}}}`,
		`{"type":"trojan","server":"h","server_port":443,"password":"p"}`,
		`{"type":"shadowsocks","server":"h","server_port":8388,"method":"aes-256-gcm","password":"p","plugin":"v2ray-plugin"}`,
		`{"type":"shadowsocks","server":"h","server_port":8388,"method":"rc4-md5","password":"p"}`,
		`{"type":"hysteria2","server":"h","server_port":443,"password":"p","server_ports":["443:500"]}`,
		`{"type":"hysteria2","server":"h","server_port":443,"password":"p","hop_interval":"30s"}`,
		`{"type":"hysteria2","server":"h","server_port":443,"password":"p","up_mbps":"fast"}`,
		`{"type":"tuic","server":"h","server_port":443,"uuid":"` + tUUID + `","password":"p","heartbeat":"10s"}`,
		`{"type":"socks","server":"h","server_port":1080,"version":"3"}`,
		`{"type":"http","server":"h","server_port":8080,"path":"/x"}`,
		`{"type":"wireguard","server":"h","server_port":51820}`,
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","tls":{"enabled":true,"certificate_path":"/x"}}`,
		`{"type":"vless","server":"h","server_port":443,"uuid":"` + tUUID + `","tls":{"enabled":true,"reality":{"enabled":false}}}`,
	}
	for _, entry := range bad {
		nodes, rejects, err := ParseJSONDocument([]byte(`{"outbounds":[` + entry + `]}`))
		if err == nil && len(nodes) > 0 {
			t.Errorf("accepted bad sing-box outbound: %s", entry)
		}
		if err == nil && len(rejects) == 0 {
			t.Errorf("bad outbound produced neither node nor reject: %s", entry)
		}
	}
}

func TestParseXrayJSON(t *testing.T) {
	doc := `{
	  "outbounds": [
	    {"protocol":"freedom","tag":"direct"},
	    {"protocol":"vless","tag":"VLESS","settings":{"vnext":[{"address":"v.example.com","port":443,
	      "users":[{"id":"` + tUUID + `","encryption":"none","flow":"xtls-rprx-vision"}]}]},
	     "streamSettings":{"network":"tcp","security":"reality",
	       "realitySettings":{"serverName":"www.microsoft.com","publicKey":"` + tPBK + `","shortId":"ab12","fingerprint":"chrome"}}},
	    {"protocol":"vmess","tag":"VMess","settings":{"vnext":[{"address":"vm.example.com","port":443,
	      "users":[{"id":"` + tUUID + `","alterId":0,"security":"auto"}]}]},
	     "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"vm.example.com","alpn":["h2"]},
	       "wsSettings":{"path":"/ws","headers":{"Host":"cdn.example.com"}}}},
	    {"protocol":"trojan","tag":"Trojan","settings":{"servers":[{"address":"tr.example.com","port":443,"password":"pw"}]},
	     "streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"tr.example.com"},"grpcSettings":{"serviceName":"svc"}}},
	    {"protocol":"shadowsocks","tag":"SS","settings":{"servers":[{"address":"ss.example.com","port":8388,"method":"aes-256-gcm","password":"key"}]}},
	    {"protocol":"socks","tag":"SOCKS","settings":{"servers":[{"address":"so.example.com","port":1080,"users":[{"user":"u","pass":"p"}]}]}},
	    {"protocol":"http","tag":"HTTP","settings":{"servers":[{"address":"hp.example.com","port":443,"users":[{"user":"u","pass":"p"}]}]},
	     "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"hp.example.com"}}}
	  ]
	}`
	nodes, rejects, err := ParseJSONDocument([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejects: %v", rejects)
	}
	if len(nodes) != 6 {
		t.Fatalf("expected 6 nodes, got %d", len(nodes))
	}
	byName := map[string]model.Node{}
	for _, n := range nodes {
		byName[n.Name] = n
	}
	if n := byName["VLESS"]; n.Security != "reality" || n.SNI != "www.microsoft.com" || n.PublicKey != tPBK || n.Flow != "xtls-rprx-vision" {
		t.Fatalf("xray vless: %+v", n)
	}
	if n := byName["VMess"]; n.Network != "ws" || n.HostHeader != "cdn.example.com" || n.Path != "/ws" || n.ALPN != "h2" || n.Security != "tls" {
		t.Fatalf("xray vmess: %+v", n)
	}
	if n := byName["Trojan"]; n.Network != "grpc" || n.ServiceName != "svc" || n.Security != "tls" {
		t.Fatalf("xray trojan: %+v", n)
	}
	if n := byName["SS"]; n.Method != "aes-256-gcm" || n.Password != "key" {
		t.Fatalf("xray ss: %+v", n)
	}
	if n := byName["SOCKS"]; n.Username != "u" || n.Password != "p" || n.SocksVersion != "5" {
		t.Fatalf("xray socks: %+v", n)
	}
	if n := byName["HTTP"]; n.Security != "tls" || n.Username != "u" || n.Password != "p" {
		t.Fatalf("xray http: %+v", n)
	}
}

func TestXrayJSONRejects(t *testing.T) {
	bad := []string{
		`{"protocol":"vless","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"` + tUUID + `"}]}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"` + tUUID + `"}]}]},"mux":{"enabled":true}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"` + tUUID + `"}]}]},"streamSettings":{"network":"tcp","sockopt":{"dialerProxy":"other"}}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"` + tUUID + `"}]},{"address":"h2","port":443,"users":[{"id":"` + tUUID + `"}]}]}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"` + tUUID + `"}]}]},"streamSettings":{"network":"kcp"}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"` + tUUID + `"}]}]},"streamSettings":{"network":"ws","wsSettings":{"maxEarlyData":2048}}}`,
		`{"protocol":"trojan","settings":{"servers":[{"address":"h","port":443,"password":"p"}]},"streamSettings":{"security":"none"}}`,
		`{"protocol":"trojan","settings":{"servers":[{"address":"h","port":443,"password":"p"}]},"streamSettings":{"security":"reality","realitySettings":{"publicKey":"x"}}}`,
		`{"protocol":"shadowsocks","settings":{"servers":[{"address":"h","port":8388,"method":"aes-256-gcm","password":"p","plugin":"obfs"}]}}`,
		`{"protocol":"wireguard","settings":{"servers":[{"address":"h","port":51820}]}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"` + tUUID + `"}]}]},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"usage":"verify"}]}}}`,
	}
	for _, entry := range bad {
		nodes, rejects, err := ParseJSONDocument([]byte(`{"outbounds":[` + entry + `]}`))
		if err == nil && len(nodes) > 0 {
			t.Errorf("accepted bad xray outbound: %s", entry)
		}
		if err == nil && len(rejects) == 0 {
			t.Errorf("bad xray outbound produced neither node nor reject: %s", entry)
		}
	}
}

func TestJSONDocumentErrors(t *testing.T) {
	for _, body := range []string{`not json`, `{}`, `{"outbounds":[]}`, `{"outbounds":"x"}`} {
		if nodes, rejects, err := ParseJSONDocument([]byte(body)); err != nil || len(nodes) > 0 || len(rejects) > 0 {
			if nodes, _, err := ParseJSONDocument([]byte(body)); err == nil && len(nodes) > 0 {
				t.Errorf("body %q produced nodes", body)
			}
		}
	}
	// Extract surfaces JSON parse errors as a reject.
	if nodes, rejects := Extract(`{"outbounds":[]}`); len(nodes) != 0 || len(rejects) == 0 {
		t.Fatalf("empty JSON outbounds must produce a reject: %v", rejects)
	}
}

func TestFormatsAndSchemes(t *testing.T) {
	formats := Formats()
	if len(formats) < 9 {
		t.Fatalf("formats: %v", formats)
	}
	schemes := map[string]bool{}
	for _, s := range Schemes() {
		schemes[s] = true
	}
	for _, s := range []string{"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "socks", "socks5", "socks5h", "socks4", "socks4a", "http", "https"} {
		if !schemes[s] {
			t.Errorf("scheme %q missing", s)
		}
	}
	for _, f := range formats {
		if f.ID == "" || f.Label == "" {
			t.Errorf("incomplete format: %+v", f)
		}
	}
}
