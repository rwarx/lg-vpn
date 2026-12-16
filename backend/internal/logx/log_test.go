package logx

import (
	"os"
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	in := `node vless://11111111-2222-3333-4444-555555555555@host:443?security=reality&pbk=AbCdEf123&sid=ab12&sni=x.com#NL
sub https://sub.example.com/api/sub?token=secret123456
json {"uuid":"11111111-2222-3333-4444-555555555555","public_key":"KEYKEY"}`
	out := Redact(in)
	for _, secret := range []string{
		"11111111-2222-3333-4444-555555555555", "AbCdEf123", "secret123456", "KEYKEY",
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked in %q", secret, out)
		}
	}
	if !strings.Contains(out, "vless://") {
		t.Fatalf("redaction removed the context: %q", out)
	}
}

func TestRedactKeepsSafeText(t *testing.T) {
	in := "подключено к серверу Нидерланды, задержка 42 мс"
	if got := Redact(in); got != in {
		t.Fatalf("safe text changed: %q", got)
	}
}

func TestTail(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/test.log"
	l, err := New(path, "debug", 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		l.Infof("line %d", i)
	}
	l.Close()
	lines, err := Tail(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	if !strings.Contains(lines[2], "line 9") {
		t.Fatalf("wrong tail: %v", lines)
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/rot.log"
	l, err := New(path, "info", 512)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		l.Infof("padding line %d aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", i)
	}
	l.Close()
	if _, err := os.ReadFile(path + ".1"); err != nil {
		t.Fatal("rotated file missing")
	}
}
