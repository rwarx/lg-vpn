package sub

import (
	"strings"
	"testing"
)

const (
	testUUID = "11111111-2222-3333-4444-555555555555"
	testPBK  = "Xr4t3Q0k9m2s7v1c5b8n0aZ2lP6yH4jK8wQ1eR3tY6u"
)

func mustParse(t *testing.T, raw string) ParseResult {
	t.Helper()
	res, err := ParseVLESS(raw)
	if err != nil {
		t.Fatalf("ParseVLESS(%q): %v", raw, err)
	}
	return res
}

func TestParseRealityFull(t *testing.T) {
	raw := "vless://" + testUUID + "@nl1.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + testPBK + "&sid=ab12&flow=xtls-rprx-vision&type=tcp#" + "🇳🇱%20Amsterdam%20%231"
	res := mustParse(t, raw)
	n := res.Node
	if n.Host != "nl1.example.com" || n.Port != 443 {
		t.Fatalf("host/port: %s:%d", n.Host, n.Port)
	}
	if n.UUID != testUUID {
		t.Fatalf("uuid: %s", n.UUID)
	}
	if n.Security != "reality" || n.SNI != "www.microsoft.com" || n.PublicKey != testPBK || n.ShortID != "ab12" {
		t.Fatalf("reality params: %+v", n)
	}
	if n.Flow != "xtls-rprx-vision" || n.Network != "tcp" {
		t.Fatalf("transport: %+v", n)
	}
	if n.Name != "🇳🇱 Amsterdam #1" {
		t.Fatalf("name: %q", n.Name)
	}
	if n.CountryCode != "NL" || n.CountryName != "Нидерланды" {
		t.Fatalf("country: %q %q", n.CountryCode, n.CountryName)
	}
	if n.ID == "" || len(n.ID) != 16 || n.FP == "" {
		t.Fatalf("ids: %q %q", n.ID, n.FP)
	}
}

func TestParseIPv6(t *testing.T) {
	raw := "vless://" + testUUID + "@[2a01:4f8:1::1]:8443?security=reality&sni=example.org&pbk=" + testPBK + "&sid=00#IPv6"
	n := mustParse(t, raw).Node
	if n.Host != "2a01:4f8:1::1" || n.Port != 8443 {
		t.Fatalf("v6 host: %s %d", n.Host, n.Port)
	}
	if got := n.Endpoint(); got != "[2a01:4f8:1::1]:8443" {
		t.Fatalf("endpoint: %s", got)
	}
}

func TestParseUUIDWithoutDashes(t *testing.T) {
	raw := "vless://11111111222233334444555555555555@s1.example.com:443?security=reality&sni=a.com&pbk=" + testPBK
	n := mustParse(t, raw).Node
	if n.UUID != testUUID {
		t.Fatalf("normalised uuid: %s", n.UUID)
	}
}

func TestParseTLSAndPlain(t *testing.T) {
	raw := "vless://" + testUUID + "@s2.example.com:443?security=tls&sni=s2.example.com&type=ws&path=%2Fws&host=cdn.example.com#WS"
	n := mustParse(t, raw).Node
	if n.Security != "tls" || n.Network != "ws" || n.Path != "/ws" || n.HostHeader != "cdn.example.com" {
		t.Fatalf("ws node: %+v", n)
	}
	raw2 := "vless://" + testUUID + "@s3.example.com:80?encryption=none&security=none#Plain"
	n2 := mustParse(t, raw2).Node
	if n2.Security != "none" || n2.Port != 80 {
		t.Fatalf("plain: %+v", n2)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"empty", ""},
		{"not vless", "ss://abc"},
		{"bad uuid", "vless://not-a-uuid@host:443?security=none"},
		{"no host", "vless://" + testUUID + "@:443?security=none"},
		{"bad port", "vless://" + testUUID + "@host:70000?security=none"},
		{"reality no pbk", "vless://" + testUUID + "@host:443?security=reality&sni=a.com"},
		{"bad security", "vless://" + testUUID + "@host:443?security=gost"},
		{"bad transport", "vless://" + testUUID + "@host:443?security=none&type=kcp"},
		{"bad encryption", "vless://" + testUUID + "@host:443?security=none&encryption=aes-128-gcm"},
	}
	for _, c := range cases {
		if _, err := ParseVLESS(c.raw); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func TestRealityKeyWarning(t *testing.T) {
	raw := "vless://" + testUUID + "@h.example.com:443?security=reality&sni=a.com&pbk=short"
	res, err := ParseVLESS(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("expected a warning for a suspicious key")
	}
	if strings.Contains(strings.Join(res.Warnings, " "), testUUID) {
		t.Fatalf("warning leaks a secret")
	}
}

func TestDetectCountryConservative(t *testing.T) {
	if code, _ := detectCountry("Server 01"); code != "" {
		t.Fatalf("invented country for %q: %s", "Server 01", code)
	}
	if code, name := detectCountry("🇩🇪 Frankfurt 1"); code != "DE" || name != "Германия" {
		t.Fatalf("flag detection: %s %s", code, name)
	}
	if code, _ := detectCountry("NL-2 premium"); code != "NL" {
		t.Fatalf("iso prefix: %s", code)
	}
	if code, _ := detectCountry("Finland Helsinki"); code != "FI" {
		t.Fatalf("name detection: %s", code)
	}
}
