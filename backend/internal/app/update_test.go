package app

import "testing"

func TestSemverGreater(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"0.2.0", "0.1.0", true},
		{"v0.2.0", "0.1.9", true},
		{"0.10.0", "0.9.9", true},
		{"1.0.0", "1.0.0", false},
		{"0.1.0", "0.2.0", false},
		{"0.2.0-rc1", "0.2.0", false},
		{"", "0.1.0", false},
		{"0.1.0", "", true},
	}
	for _, c := range cases {
		if got := semverGreater(c.a, c.b); got != c.want {
			t.Errorf("semverGreater(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSums(t *testing.T) {
	sum := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  LG-VPN.ipk\n" +
		"ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789 *lgvpnd\n" +
		"bad line\n" +
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  dir/sub/lgvpncfg\n"
	got := parseSums([]byte(sum))
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %#v", len(got), got)
	}
	if got["LG-VPN.ipk"] != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("ipk hash: %q", got["LG-VPN.ipk"])
	}
	if got["lgvpnd"] != "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" {
		t.Errorf("daemon hash: %q", got["lgvpnd"])
	}
	if got["lgvpncfg"] == "" {
		t.Errorf("cfg hash missing")
	}
}

func TestNormalizeVersion(t *testing.T) {
	if got := normalizeVersion(" v0.2.0 "); got != "0.2.0" {
		t.Errorf("normalizeVersion = %q", got)
	}
}
