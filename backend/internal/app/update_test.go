package app

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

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

func TestRefreshRetryDelay(t *testing.T) {
	if got := refreshRetryDelay(60); got != time.Minute {
		t.Errorf("refreshRetryDelay(60) = %v, want 1m", got)
	}
	if got := refreshRetryDelay(0); got != time.Minute {
		t.Errorf("refreshRetryDelay(0) = %v, want 1m", got)
	}
}

func TestInstallBootHookReplacesWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "init.d-lgvpn")
	if err := os.WriteFile(src, []byte("#!/bin/sh\necho new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	initd := filepath.Join(dir, "init.d")
	if err := os.MkdirAll(initd, 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(initd, "lgvpn")
	if err := os.WriteFile(dst, []byte("#!/bin/sh\necho old\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installBootHook(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "#!/bin/sh\necho new\n" {
		t.Errorf("content = %q", got)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(dst); err != nil || info.Mode().Perm()&0o111 == 0 {
			t.Errorf("hook is not executable: %v %v", info, err)
		}
	}
	entries, err := os.ReadDir(initd)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "lgvpn" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("unexpected files in init.d (run-parts would run them): %v", names)
	}
}
