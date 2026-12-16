package netctl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fail  string
	out   map[string]string
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if f.fail != "" && strings.Contains(line, f.fail) {
		return "RTNETLINK answers: Operation not permitted", &execError{}
	}
	for k, v := range f.out {
		if strings.Contains(line, k) {
			return v, nil
		}
	}
	return "", nil
}

type execError struct{}

func (*execError) Error() string { return "exit status 1" }

func (f *fakeRunner) contains(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func (f *fakeRunner) indexOf(sub string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}

func testEnv(policy bool) *Env {
	return &Env{
		Iface:    "eth0",
		Gateway:  "192.168.1.1",
		LANCIDRs: []string{"192.168.1.0/24", "224.0.0.0/4", "255.255.255.255/32"},
		PolicyOK: policy,
		Tools: Tools{
			IP: "/sbin/ip", IPTables: "/usr/sbin/iptables", IP6Tables: "/usr/sbin/ip6tables", Route: "/sbin/route",
		},
	}
}

func newTestManager(t *testing.T) (*Manager, *fakeRunner, string) {
	t.Helper()
	dir := t.TempDir()
	m := New(dir, nil)
	f := &fakeRunner{out: map[string]string{}}
	m.Run = f
	m.Resolv = filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(m.Resolv, []byte("nameserver 192.168.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return m, f, dir
}

func TestParseDefaultRoute(t *testing.T) {
	gw, dev, ok := ParseDefaultRoute("default via 192.168.1.1 dev eth0 metric 100\ndefault via 10.8.0.1 dev wlan0 metric 600\n")
	if !ok || gw != "192.168.1.1" || dev != "eth0" {
		t.Fatalf("got %q %q %v", gw, dev, ok)
	}
	if _, _, ok := ParseDefaultRoute(""); ok {
		t.Fatal("empty output must fail")
	}
}

func TestParseLinkRoutes(t *testing.T) {
	out := "192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.5\n10.0.0.0/8 dev wlan0 scope link\n"
	got := ParseLinkRoutes(out, "eth0")
	if len(got) < 1 || got[0] != "192.168.1.0/24" {
		t.Fatalf("routes: %v", got)
	}
	for _, c := range got {
		if c == "10.0.0.0/8" {
			t.Fatal("route of another interface leaked")
		}
	}
	if !contains(got, "224.0.0.0/4") {
		t.Fatalf("multicast bypass missing: %v", got)
	}
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func TestApplyPolicyMode(t *testing.T) {
	m, f, dir := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, testEnv(true), ApplyRequest{
		ServerIPs: []string{"203.0.113.10"}, TunName: "tun0", DNSMode: "tunnel",
	}); err != nil {
		t.Fatal(err)
	}

	// Journal must exist before anything else is applied.
	if _, err := os.Stat(filepath.Join(dir, "netstate.json")); err != nil {
		t.Fatal("snapshot missing")
	}

	iUnreach := f.indexOf("route replace unreachable default table 100")
	iTun := f.indexOf("route replace default dev tun0 table 100")
	iRule := f.indexOf("rule add fwmark")
	if iUnreach < 0 || iTun < 0 || iRule < 0 {
		t.Fatalf("missing commands: %v", f.calls)
	}
	if iUnreach > iTun || iTun > iRule {
		t.Fatalf("wrong order (fail-closed route must exist before rules): %v", f.calls)
	}
	for _, want := range []string{
		"rule add fwmark 0x4c47 lookup main pref 8000",
		"rule add to 203.0.113.10/32 lookup main pref 9000",
		"rule add to 192.168.1.0/24 lookup main pref 9100",
		"rule add lookup 100 pref 9200",
	} {
		if f.indexOf(want) < 0 {
			t.Fatalf("missing rule %q in %v", want, f.calls)
		}
	}

	dns, err := os.ReadFile(m.Resolv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dns), "# managed by lgvpn") || !strings.Contains(string(dns), "1.1.1.1") {
		t.Fatalf("dns not redirected: %s", dns)
	}
	if !m.DNSHealthy() {
		t.Fatal("DNSHealthy false after apply")
	}
	backup, err := os.ReadFile(filepath.Join(dir, "resolv.conf.lgvpn-backup"))
	if err != nil || !strings.Contains(string(backup), "192.168.1.1") {
		t.Fatalf("resolv backup: %v %q", err, backup)
	}
}

func TestApplyRequiresServerIP(t *testing.T) {
	m, _, _ := newTestManager(t)
	if err := m.Apply(context.Background(), testEnv(true), ApplyRequest{TunName: "tun0"}); err == nil {
		t.Fatal("expected error without server ip")
	}
}

func TestRestorePolicyMode(t *testing.T) {
	m, f, _ := newTestManager(t)
	ctx := context.Background()
	if err := m.Apply(ctx, testEnv(true), ApplyRequest{
		ServerIPs: []string{"203.0.113.10"}, TunName: "tun0", DNSMode: "tunnel",
	}); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"rule del pref 8000", "rule del pref 9000", "rule del pref 9200", "route flush table 100"} {
		if f.indexOf(want) < 0 {
			t.Fatalf("restore missing %q: %v", want, f.calls)
		}
	}
	dns, _ := os.ReadFile(m.Resolv)
	if !strings.Contains(string(dns), "nameserver 192.168.1.1") {
		t.Fatalf("resolv not restored: %s", dns)
	}
	if m.DNSHealthy() {
		t.Fatal("DNSHealthy must be false after restore")
	}
}

func TestRestoreWithoutSnapshot(t *testing.T) {
	m, f, _ := newTestManager(t)
	if err := m.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("no commands expected: %v", f.calls)
	}
}

func TestFallbackMode(t *testing.T) {
	m, f, _ := newTestManager(t)
	ctx := context.Background()
	f.out["route show default"] = "default via 192.168.1.1 dev eth0 metric 100\n"
	if err := m.Apply(ctx, testEnv(false), ApplyRequest{
		ServerIPs: []string{"203.0.113.10"}, TunName: "tun0", DNSMode: "system",
	}); err != nil {
		t.Fatal(err)
	}
	if f.indexOf("route replace 203.0.113.10/32 via 192.168.1.1 dev eth0") < 0 {
		t.Fatalf("server pin missing: %v", f.calls)
	}
	if f.indexOf("route replace default dev tun0") < 0 {
		t.Fatalf("default route not replaced: %v", f.calls)
	}
	if f.indexOf("rule add") >= 0 {
		t.Fatalf("policy rules used in fallback mode: %v", f.calls)
	}
	dns, _ := os.ReadFile(m.Resolv)
	if strings.Contains(string(dns), "lgvpn") {
		t.Fatal("dns must not be touched in system mode")
	}

	f.calls = nil
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if f.indexOf("route replace default via 192.168.1.1 dev eth0 metric 100") < 0 {
		t.Fatalf("original default route not restored: %v", f.calls)
	}
}

func TestApplyRollsBackJournalOnFailure(t *testing.T) {
	m, f, dir := newTestManager(t)
	f.fail = "rule add lookup 100"
	err := m.Apply(context.Background(), testEnv(true), ApplyRequest{
		ServerIPs: []string{"203.0.113.10"}, TunName: "tun0", DNSMode: "tunnel",
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	// The journal must survive so the caller can restore.
	if _, statErr := os.Stat(filepath.Join(dir, "netstate.json")); statErr != nil {
		t.Fatal("journal removed on failure")
	}
}
