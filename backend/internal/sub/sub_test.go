package sub

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"lgvpn/internal/model"
)

func nodeURI(name string, port int) string {
	return "vless://" + testUUID + "@h" + name + ".example.com:" + itoa(port) +
		"?encryption=none&security=reality&sni=cdn.example.org&fp=chrome&pbk=" + testPBK +
		"&sid=0a1b&flow=xtls-rprx-vision&type=tcp#" + name
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func threeServers() string {
	return strings.Join([]string{
		"# provider comment",
		nodeURI("NL-Amsterdam", 443),
		"",
		nodeURI("DE-Frankfurt", 8443),
		nodeURI("US-NewYork", 2053),
	}, "\r\n")
}

func TestDecodePlainText(t *testing.T) {
	text, wasB64, err := DecodeBody([]byte(threeServers()))
	if err != nil {
		t.Fatal(err)
	}
	if wasB64 {
		t.Fatal("plain text must not be reported as base64")
	}
	if !strings.Contains(text, "vless://") {
		t.Fatal("vless URIs lost")
	}
}

func TestDecodeBase64Variants(t *testing.T) {
	plain := threeServers()
	for name, enc := range map[string]*base64.Encoding{
		"std":    base64.StdEncoding,
		"rawstd": base64.RawStdEncoding,
		"url":    base64.URLEncoding,
		"rawurl": base64.RawURLEncoding,
	} {
		body := []byte(enc.EncodeToString([]byte(plain)))
		text, wasB64, err := DecodeBody(body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !wasB64 {
			t.Fatalf("%s: not detected as base64", name)
		}
		if strings.Count(text, "vless://") != 3 {
			t.Fatalf("%s: %d uris", name, strings.Count(text, "vless://"))
		}
	}
}

func TestDecodeBase64WithWhitespace(t *testing.T) {
	plain := threeServers()
	enc := base64.StdEncoding.EncodeToString([]byte(plain))
	var wrapped []string
	for i := 0; i < len(enc); i += 40 {
		end := i + 40
		if end > len(enc) {
			end = len(enc)
		}
		wrapped = append(wrapped, enc[i:end])
	}
	body := []byte(strings.Join(wrapped, "\r\n"))
	if _, _, err := DecodeBody(body); err != nil {
		t.Fatalf("wrapped base64: %v", err)
	}
}

func TestDecodeHTMLError(t *testing.T) {
	_, _, err := DecodeBody([]byte("<!DOCTYPE html><html><body>login</body></html>"))
	if err == nil {
		t.Fatal("expected html error")
	}
	if sErr, ok := err.(*Error); !ok || sErr.Kind != KindHTML {
		t.Fatalf("wrong error kind: %v", err)
	}
}

func TestExtractSkipsGarbage(t *testing.T) {
	text := threeServers() + "\nvless://broken\nvless://" + testUUID + "@ok.example.com:443?security=reality&sni=x.com&pbk=" + testPBK + "#OK"
	nodes, rejects := Extract(text)
	if len(nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d (rejects %v)", len(nodes), rejects)
	}
	if len(rejects) != 1 {
		t.Fatalf("expected 1 reject, got %v", rejects)
	}
	for _, r := range rejects {
		if strings.Contains(r.Reason, testUUID) {
			t.Fatalf("reject leaks secret: %s", r.Reason)
		}
	}
}

func TestExtractConcatenatedURIs(t *testing.T) {
	text := nodeURI("A", 443) + nodeURI("B", 443) + nodeURI("C", 443)
	nodes, rejects := Extract(text)
	if len(nodes) != 3 || len(rejects) != 0 {
		t.Fatalf("concatenated: %d nodes, %v", len(nodes), rejects)
	}
}

func TestExtractDeduplicates(t *testing.T) {
	u := nodeURI("Same", 443)
	nodes, _ := Extract(u + "\n" + u)
	if len(nodes) != 1 {
		t.Fatalf("duplicate not removed: %d", len(nodes))
	}
}

func TestParseBodyNoServers(t *testing.T) {
	if _, _, _, err := ParseBody([]byte("hello world")); err == nil {
		t.Fatal("expected error")
	}
}

func TestMergeKeepsMeasurements(t *testing.T) {
	oldNodes, _ := Extract(threeServers())
	oldNodes[0].LatencyMs = 42
	oldNodes[0].Alive = true
	oldNodes[0].Checked = true
	fresh, _ := Extract(threeServers())
	merged := Merge(oldNodes, fresh)
	var found bool
	for _, n := range merged {
		if n.ID == oldNodes[0].ID {
			found = true
			if n.LatencyMs != 42 || !n.Alive {
				t.Fatalf("measurements lost: %+v", n)
			}
		}
	}
	if !found {
		t.Fatal("node disappeared during merge")
	}
}

func TestMaskURL(t *testing.T) {
	in := "https://sub.buyvpn.example/api/v1/client/subscribe?token=deadbeefcafe1234"
	out := MaskURL(in)
	if strings.Contains(out, "deadbeefcafe1234") {
		t.Fatalf("token leaked: %s", out)
	}
	if !strings.Contains(out, "sub.buyvpn.example") {
		t.Fatalf("host lost: %s", out)
	}
	if MaskURL("not a url") != "" {
		t.Fatal("garbage must mask to empty")
	}
}

func TestValidateURL(t *testing.T) {
	good := "https://example.com/sub/abc"
	if err := ValidateURL(good); err != nil {
		t.Fatalf("good url rejected: %v", err)
	}
	for _, bad := range []string{"", "http://example.com/x", "ftp://x", "https://", "javascript:alert(1)"} {
		if err := ValidateURL(bad); err == nil {
			t.Fatalf("bad url accepted: %q", bad)
		}
	}
}

func TestRedirectMustStayHTTPS(t *testing.T) {
	f := NewFetcher()
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://example.com/next", true},
		{"http://example.com/next", false},
		{"ftp://example.com/next", false},
	} {
		req, _ := http.NewRequest(http.MethodGet, tc.url, nil)
		err := f.Client.CheckRedirect(req, []*http.Request{{}})
		if (err == nil) != tc.want {
			t.Errorf("redirect to %s: err=%v, want allowed=%v", tc.url, err, tc.want)
		}
	}
}

func TestStableIDChangesWithHost(t *testing.T) {
	a := mustParse(t, nodeURI("A", 443)).Node
	b := mustParse(t, nodeURI("A", 8443)).Node
	if a.ID == b.ID {
		t.Fatal("id must depend on port")
	}
	if a.FP != b.FP {
		// The fingerprint ignores the port so a server that moved to another
		// port is still recognised after a subscription edit.
		t.Fatalf("fingerprint should be port independent")
	}
}

func TestSortNodesStable(t *testing.T) {
	a := model.Node{Name: "b", CountryName: "Z"}
	b := model.Node{Name: "a", CountryName: "A"}
	list := []model.Node{a, b}
	SortNodes(list)
	if list[0].CountryName != "A" {
		t.Fatalf("not sorted: %+v", list)
	}
}
