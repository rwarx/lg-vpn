// Package netctl owns all system routing changes made by LG VPN.
//
// Design rules:
//   - never modify kernel, firmware or rootfs;
//   - every change is journaled to netstate.json before it is applied;
//   - policy routing (separate table + ip rules) is preferred so the system
//     default route is never rewritten;
//   - a fallback "default route" mode exists for old iproute2 builds;
//   - the tunnel path is fail-closed: our table keeps an unreachable default
//     route, so a dead tun0 blackholes traffic instead of leaking it.
package netctl

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"lgvpn/internal/logx"
	"lgvpn/internal/sb"
)

// ControlMark is the fwmark used by lgvpnd control-plane sockets so that
// subscription refresh and probes keep working independently of the tunnel.
const ControlMark = 0x4c47 // "LG"

// Rule priorities owned by LG VPN.
const (
	prefMark    = 8000
	prefServer  = 9000
	prefLAN     = 9100
	prefDefault = 9200
)

// Runner abstracts command execution (fakeable in tests).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Run executes a command and returns its combined output.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	out, err := c.CombinedOutput()
	return string(out), err
}

// Env describes the physical network LG VPN is attached to.
type Env struct {
	Iface     string   `json:"iface"`
	Gateway   string   `json:"gateway"`
	LANCIDRs  []string `json:"lan_cidrs"`
	HasIPv6   bool     `json:"has_ipv6"`
	Tools     Tools    `json:"tools"`
	PolicyOK  bool     `json:"policy_ok"`
}

// Tools reports which system utilities were found.
type Tools struct {
	IP        string `json:"ip"`
	IPTables  string `json:"iptables"`
	IP6Tables string `json:"ip6tables"`
	Route     string `json:"route"`
}

// Snapshot is the rollback journal. It is written before any change.
type Snapshot struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Mode      string    `json:"mode"` // policy | default
	Table     int       `json:"table"`
	Iface     string    `json:"iface"`
	Gateway   string    `json:"gateway"`
	TunName   string    `json:"tun_name"`
	ServerIPs []string  `json:"server_ips"`
	LANCIDRs  []string  `json:"lan_cidrs"`
	Rules     []Rule    `json:"rules"`
	Saved     []string  `json:"saved_routes"` // raw default route lines (default mode)

	ResolvPath   string `json:"resolv_path"`
	ResolvHad    bool   `json:"resolv_had"`
	ResolvOld    string `json:"resolv_old"`
	DNSManaged   bool   `json:"dns_managed"`

	KillSwitch bool `json:"kill_switch"`
	IPv6Block  bool `json:"ipv6_block"`
	IP6Blocked bool `json:"ip6_blocked"`
}

// Rule is one ip rule owned by LG VPN.
type Rule struct {
	Pref int    `json:"pref"`
	Spec string `json:"spec"` // human readable, used for verification only
}

// ApplyRequest is the desired tunnel network state.
type ApplyRequest struct {
	ServerIPs []string
	TunName   string
	DNSMode   string
	KillSwitch bool
	BlockIPv6 bool
	MTU       int
}

// Manager applies and reverts network configuration.
type Manager struct {
	Run    Runner
	Dir    string // state directory
	Log    *logx.Logger
	Table  int
	Mode   string // empty = auto
	Resolv string
}

// New creates a manager writing its journal into dir.
func New(dir string, log *logx.Logger) *Manager {
	return &Manager{Run: ExecRunner{}, Dir: dir, Log: log, Table: 100, Resolv: "/etc/resolv.conf"}
}

func (m *Manager) logf(format string, args ...any) {
	if m.Log != nil {
		m.Log.Infof("net: "+format, args...)
	}
}

// Path helpers ---------------------------------------------------------------

func (m *Manager) snapshotPath() string { return filepath.Join(m.Dir, "netstate.json") }
func (m *Manager) resolvBackupPath() string {
	return filepath.Join(m.Dir, "resolv.conf.lgvpn-backup")
}

// Tools / discovery ---------------------------------------------------------

func firstExisting(candidates []string) string {
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return candidates[len(candidates)-1]
}

// DiscoverTools resolves absolute paths of the required utilities.
func (m *Manager) DiscoverTools() Tools {
	return Tools{
		IP:        firstExisting([]string{"/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip", "ip"}),
		IPTables:  firstExisting([]string{"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables", "iptables"}),
		IP6Tables: firstExisting([]string{"/usr/sbin/ip6tables", "/sbin/ip6tables", "/usr/bin/ip6tables", "ip6tables"}),
		Route:     firstExisting([]string{"/sbin/route", "/usr/sbin/route", "/bin/route", "route"}),
	}
}

// Discover inspects the live network.
func (m *Manager) Discover(ctx context.Context) (*Env, error) {
	t := m.DiscoverTools()
	env := &Env{Tools: t}
	if _, err := os.Stat(t.IP); err != nil && !strings.Contains(t.IP, "/") {
		// fall through: exec will report a clearer error later
	}
	out, err := m.Run.Run(ctx, t.IP, "-4", "route", "show", "default")
	if err != nil {
		return nil, fmt.Errorf("ip route: %w (%s)", err, strings.TrimSpace(out))
	}
	gw, dev, ok := ParseDefaultRoute(out)
	if !ok {
		return nil, fmt.Errorf("не найден маршрут по умолчанию")
	}
	env.Iface, env.Gateway = dev, gw

	link, err := m.Run.Run(ctx, t.IP, "-4", "route", "show", "dev", dev, "scope", "link")
	if err == nil {
		env.LANCIDRs = ParseLinkRoutes(link, dev)
	}

	if _, err := m.Run.Run(ctx, t.IP, "-6", "addr", "show", "dev", dev); err == nil {
		v6, _ := m.Run.Run(ctx, t.IP, "-6", "route", "show", "default")
		env.HasIPv6 = strings.TrimSpace(v6) != ""
	}

	// Policy routing support check (iproute2 vs busybox).
	if out, err := m.Run.Run(ctx, t.IP, "rule", "show"); err == nil && strings.Contains(out, "lookup") {
		env.PolicyOK = true
	}
	env.Tools = t
	return env, nil
}

// ParseDefaultRoute extracts gateway and device from `ip route show default`.
func ParseDefaultRoute(out string) (gw, dev string, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		var g, d string
		for i := 0; i < len(f)-1; i++ {
			switch f[i] {
			case "via":
				g = f[i+1]
			case "dev":
				d = f[i+1]
			}
		}
		if d == "" {
			continue
		}
		// Prefer a route that has a gateway (real uplink).
		if gw == "" || g != "" {
			gw, dev, ok = g, d, true
		}
		if g != "" {
			return g, d, true
		}
	}
	return gw, dev, ok
}

// ParseLinkRoutes returns connected subnets of dev in CIDR form.
func ParseLinkRoutes(out, dev string) []string {
	var cidrs []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		dst := f[0]
		if !strings.Contains(dst, "/") {
			continue
		}
		hasDev := false
		foreignDev := false
		for i := 0; i < len(f)-1; i++ {
			if f[i] == "dev" {
				if f[i+1] == dev {
					hasDev = true
				} else {
					foreignDev = true
				}
			}
		}
		if foreignDev {
			continue
		}
		// `ip route show dev X` may omit the dev token; lines that carry one
		// must match the requested interface.
		_ = hasDev
		if _, _, err := net.ParseCIDR(dst); err != nil {
			continue
		}
		if !seen[dst] {
			seen[dst] = true
			cidrs = append(cidrs, dst)
		}
	}
	sort.Strings(cidrs)
	// Multicast and limited broadcast must stay on the physical link: DLNA,
	// SSDP and DHCP renew depend on it.
	if !seen["224.0.0.0/4"] {
		cidrs = append(cidrs, "224.0.0.0/4", "255.255.255.255/32")
	}
	return cidrs
}

// Apply installs tunnel routing. The caller must already have the tun device.
func (m *Manager) Apply(ctx context.Context, env *Env, req ApplyRequest) error {
	if env == nil {
		return fmt.Errorf("нет данных о сети")
	}
	mode := m.Mode
	if mode == "" {
		if env.PolicyOK {
			mode = "policy"
		} else {
			mode = "default"
		}
	}
	if len(req.ServerIPs) == 0 {
		return fmt.Errorf("не известен IP VPN-сервера")
	}

	// 1. Journal first. Without a snapshot we refuse to touch routing.
	snap := m.buildSnapshot(ctx, env, req, mode)
	if err := m.writeSnapshot(snap); err != nil {
		return fmt.Errorf("не удалось сохранить точку отката: %w", err)
	}

	// 2. Apply. Any error triggers an immediate rollback by the caller.
	if err := m.applyRoutes(ctx, env, snap); err != nil {
		return err
	}
	if snap.DNSManaged {
		if err := m.ApplyDNS(); err != nil {
			// DNS management is an improvement, not a precondition: with the
			// default route inside the tunnel the system resolver already
			// forwards through it. Never roll the tunnel back for this.
			m.logf("DNS не переключён: %v", err)
			snap.DNSManaged = false
			m.writeSnapshot(snap)
		}
	}
	if snap.KillSwitch {
		if err := m.applyKillSwitch(ctx, env, snap); err != nil {
			m.logf("kill switch недоступен: %v", err)
			snap.KillSwitch = false
			m.writeSnapshot(snap)
		}
	}
	if snap.IPv6Block {
		if err := m.applyIPv6Block(ctx, env, snap); err != nil {
			m.logf("блокировка IPv6 недоступна: %v", err)
			snap.IP6Blocked = false
			m.writeSnapshot(snap)
		} else {
			snap.IP6Blocked = true
			m.writeSnapshot(snap)
		}
	}
	return nil
}

func (m *Manager) buildSnapshot(ctx context.Context, env *Env, req ApplyRequest, mode string) *Snapshot {
	s := &Snapshot{
		Version:    1,
		CreatedAt:  time.Now().UTC(),
		Mode:       mode,
		Table:      m.Table,
		Iface:      env.Iface,
		Gateway:    env.Gateway,
		TunName:    req.TunName,
		ServerIPs:  req.ServerIPs,
		LANCIDRs:   env.LANCIDRs,
		ResolvPath: m.Resolv,
		KillSwitch: req.KillSwitch,
		IPv6Block:  req.BlockIPv6,
		DNSManaged: req.DNSMode == "tunnel",
	}
	if mode == "policy" {
		s.Rules = append(s.Rules, Rule{Pref: prefMark, Spec: "fwmark 0x4c47 lookup main"})
		for i, ip := range req.ServerIPs {
			if i >= 100 {
				break
			}
			s.Rules = append(s.Rules, Rule{Pref: prefServer + i, Spec: "to " + ip + "/32 lookup main"})
		}
		for i, c := range env.LANCIDRs {
			if i >= 100 {
				break
			}
			s.Rules = append(s.Rules, Rule{Pref: prefLAN + i, Spec: "to " + c + " lookup main"})
		}
		s.Rules = append(s.Rules, Rule{Pref: prefDefault, Spec: "lookup " + strconv.Itoa(m.Table)})
	} else {
		out, err := m.Run.Run(ctx, env.Tools.IP, "-4", "route", "show", "default")
		if err == nil {
			for _, line := range strings.Split(out, "\n") {
				if strings.TrimSpace(line) != "" {
					s.Saved = append(s.Saved, strings.TrimSpace(line))
				}
			}
		}
	}
	return s
}

func (m *Manager) applyRoutes(ctx context.Context, env *Env, s *Snapshot) error {
	ip := env.Tools.IP
	if s.Mode == "policy" {
		// Fail-closed default first: if tun0 disappears the table still has a
		// blackhole instead of falling through to the physical uplink.
		if out, err := m.Run.Run(ctx, ip, "-4", "route", "replace", "unreachable", "default", "table", strconv.Itoa(s.Table), "metric", "1000"); err != nil {
			return fmt.Errorf("маршрут-заглушка: %w (%s)", err, strings.TrimSpace(out))
		}
		if out, err := m.Run.Run(ctx, ip, "-4", "route", "replace", "default", "dev", s.TunName, "table", strconv.Itoa(s.Table), "metric", "10"); err != nil {
			return fmt.Errorf("маршрут через tun: %w (%s)", err, strings.TrimSpace(out))
		}
		for _, r := range s.Rules {
			args := []string{"rule", "add"}
			switch {
			case r.Pref == prefMark:
				args = append(args, "fwmark", "0x4c47", "lookup", "main")
			case strings.HasPrefix(r.Spec, "to "):
				dst := strings.TrimSuffix(strings.TrimPrefix(r.Spec, "to "), " lookup main")
				args = append(args, "to", dst, "lookup", "main")
			default:
				args = append(args, "lookup", strconv.Itoa(s.Table))
			}
			args = append(args, "pref", strconv.Itoa(r.Pref))
			if out, err := m.Run.Run(ctx, ip, args...); err != nil {
				return fmt.Errorf("правило %d: %w (%s)", r.Pref, err, strings.TrimSpace(out))
			}
		}
		return nil
	}

	// Fallback mode: pin server IPs, then take over the default route.
	for _, sip := range s.ServerIPs {
		args := []string{"-4", "route", "replace", sip + "/32"}
		if s.Gateway != "" {
			args = append(args, "via", s.Gateway)
		}
		args = append(args, "dev", s.Iface)
		if out, err := m.Run.Run(ctx, ip, args...); err != nil {
			return fmt.Errorf("маршрут к серверу: %w (%s)", err, strings.TrimSpace(out))
		}
	}
	if out, err := m.Run.Run(ctx, ip, "-4", "route", "replace", "default", "dev", s.TunName); err != nil {
		return fmt.Errorf("маршрут по умолчанию: %w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

// Restore reverts every change described by the journal. It is idempotent and
// safe to call when no journal exists.
func (m *Manager) Restore(ctx context.Context) error {
	s, err := m.LoadSnapshot()
	if err != nil {
		return nil
	}
	if s == nil {
		return nil
	}
	env := &Env{Tools: m.DiscoverTools(), Iface: s.Iface}
	var errs []string
	ip := env.Tools.IP

	// 1. Firewall chains first: they must never outlive the tunnel.
	if out, err := m.Run.Run(ctx, env.Tools.IPTables, "-D", "OUTPUT", "-j", "LGVPN"); err != nil {
		_ = out
	}
	m.Run.Run(ctx, env.Tools.IPTables, "-F", "LGVPN")
	m.Run.Run(ctx, env.Tools.IPTables, "-X", "LGVPN")
	if env.Tools.IP6Tables != "" {
		m.Run.Run(ctx, env.Tools.IP6Tables, "-D", "OUTPUT", "-j", "LGVPN6")
		m.Run.Run(ctx, env.Tools.IP6Tables, "-F", "LGVPN6")
		m.Run.Run(ctx, env.Tools.IP6Tables, "-X", "LGVPN6")
	}

	// 2. ip rules of our own priorities only.
	for _, r := range s.Rules {
		if out, err := m.Run.Run(ctx, ip, "rule", "del", "pref", strconv.Itoa(r.Pref)); err != nil {
			if !isMissing(err, out) {
				errs = append(errs, fmt.Sprintf("rule del %d: %v", r.Pref, err))
			}
		}
	}
	// 3. Tables / fallback routes.
	if s.Mode == "policy" {
		m.Run.Run(ctx, ip, "-4", "route", "flush", "table", strconv.Itoa(s.Table))
	} else {
		m.Run.Run(ctx, ip, "-4", "route", "del", "default", "dev", s.TunName)
		if len(s.Saved) > 0 {
			for _, line := range s.Saved {
				args := append([]string{"-4", "route", "replace"}, strings.Fields(line)...)
				if out, err := m.Run.Run(ctx, ip, args...); err != nil {
					errs = append(errs, fmt.Sprintf("restore route: %v (%s)", err, strings.TrimSpace(out)))
				}
			}
		} else if s.Gateway != "" {
			args := []string{"-4", "route", "replace", "default", "via", s.Gateway, "dev", s.Iface}
			m.Run.Run(ctx, ip, args...)
		}
		for _, sip := range s.ServerIPs {
			m.Run.Run(ctx, ip, "-4", "route", "del", sip+"/32")
		}
	}

	// 4. DNS last.
	if s.DNSManaged {
		m.restoreDNS()
	}

	if len(errs) > 0 {
		return fmt.Errorf("откат выполнен с замечаниями: %s", strings.Join(errs, "; "))
	}
	return nil
}

func isMissing(err error, out string) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(out + err.Error())
	return strings.Contains(low, "no such") || strings.Contains(low, "not found") ||
		strings.Contains(low, "does not exist") || strings.Contains(low, "invalid argument")
}

// ApplyDNS points the system resolver inside the tunnel.
func (m *Manager) ApplyDNS() error {
	const marker = "# managed by lgvpn"
	if old, err := os.ReadFile(m.Resolv); err == nil {
		if strings.Contains(string(old), marker) {
			return nil // already ours
		}
		if err := sb.WriteFileAtomic(m.resolvBackupPath(), old, 0o600); err != nil {
			return err
		}
	}
	// Save backup even when the file is absent, so restore knows.
	content := marker + "\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n"
	return sb.WriteFileAtomic(m.resolvTarget(), []byte(content), 0o644)
}

// resolvTarget resolves the resolv.conf symlink before writing.
//
// webOS keeps /etc on a read-only filesystem and points /etc/resolv.conf at
// /var/lib/misc/resolv.conf. An atomic write must create its temporary file in
// the directory of the real file, not in /etc.
func (m *Manager) resolvTarget() string {
	if resolved, err := filepath.EvalSymlinks(m.Resolv); err == nil && resolved != "" {
		return resolved
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(m.Resolv)); err == nil {
		return filepath.Join(dir, filepath.Base(m.Resolv))
	}
	return m.Resolv
}

func (m *Manager) restoreDNS() {
	const marker = "# managed by lgvpn"
	cur, err := os.ReadFile(m.Resolv)
	if err == nil && !strings.Contains(string(cur), marker) {
		return // somebody else rewrote it; do not clobber
	}
	backup, err := os.ReadFile(m.resolvBackupPath())
	if err == nil && len(backup) > 0 {
		_ = sb.WriteFileAtomic(m.resolvTarget(), backup, 0o644)
	} else {
		_ = sb.WriteFileAtomic(m.resolvTarget(), []byte("# lgvpn: original resolv.conf was absent\n"), 0o644)
	}
	_ = os.Remove(m.resolvBackupPath())
}

// DNSHealthy reports whether the resolver currently points inside the tunnel.
func (m *Manager) DNSHealthy() bool {
	cur, err := os.ReadFile(m.Resolv)
	return err == nil && strings.Contains(string(cur), "# managed by lgvpn")
}

func (m *Manager) applyKillSwitch(ctx context.Context, env *Env, s *Snapshot) error {
	ipt := env.Tools.IPTables
	if _, err := os.Stat(ipt); err != nil && !strings.Contains(ipt, "/") {
		return err
	}
	if _, err := m.Run.Run(ctx, ipt, "-N", "LGVPN"); err != nil {
		m.Run.Run(ctx, ipt, "-F", "LGVPN")
	}
	// Control-plane traffic always allowed (subscription refresh).
	m.Run.Run(ctx, ipt, "-A", "LGVPN", "-m", "mark", "--mark", "0x4c47", "-j", "RETURN")
	for _, sip := range s.ServerIPs {
		m.Run.Run(ctx, ipt, "-A", "LGVPN", "-o", s.Iface, "-d", sip, "-j", "RETURN")
	}
	for _, c := range s.LANCIDRs {
		m.Run.Run(ctx, ipt, "-A", "LGVPN", "-o", s.Iface, "-d", c, "-j", "RETURN")
	}
	if out, err := m.Run.Run(ctx, ipt, "-A", "LGVPN", "-o", s.Iface, "-j", "REJECT"); err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(out))
	}
	if out, err := m.Run.Run(ctx, ipt, "-I", "OUTPUT", "1", "-j", "LGVPN"); err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func (m *Manager) applyIPv6Block(ctx context.Context, env *Env, s *Snapshot) error {
	ipt := env.Tools.IP6Tables
	if ipt == "" {
		return fmt.Errorf("ip6tables не найден")
	}
	if _, err := os.Stat(ipt); err != nil && !strings.Contains(ipt, "/") {
		return err
	}
	if _, err := m.Run.Run(ctx, ipt, "-N", "LGVPN6"); err != nil {
		m.Run.Run(ctx, ipt, "-F", "LGVPN6")
	}
	m.Run.Run(ctx, ipt, "-A", "LGVPN6", "-m", "mark", "--mark", "0x4c47", "-j", "RETURN")
	m.Run.Run(ctx, ipt, "-A", "LGVPN6", "-o", s.Iface, "-d", "fe80::/10", "-j", "RETURN")
	m.Run.Run(ctx, ipt, "-A", "LGVPN6", "-o", s.Iface, "-d", "ff00::/8", "-j", "RETURN")
	if out, err := m.Run.Run(ctx, ipt, "-A", "LGVPN6", "-o", s.Iface, "-j", "REJECT"); err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(out))
	}
	if _, err := m.Run.Run(ctx, ipt, "-I", "OUTPUT", "1", "-j", "LGVPN6"); err != nil {
		return err
	}
	return nil
}

// Snapshot persistence -------------------------------------------------------

func (m *Manager) writeSnapshot(s *Snapshot) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return sb.WriteFileAtomic(m.snapshotPath(), b, 0o600)
}

// LoadSnapshot reads the rollback journal.
func (m *Manager) LoadSnapshot() (*Snapshot, error) {
	b, err := os.ReadFile(m.snapshotPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// ClearSnapshot removes the journal after a successful restore.
func (m *Manager) ClearSnapshot() error { return os.Remove(m.snapshotPath()) }

// HasSnapshot reports whether a rollback journal exists.
func (m *Manager) HasSnapshot() bool {
	_, err := os.Stat(m.snapshotPath())
	return err == nil
}
