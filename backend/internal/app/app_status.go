package app

import (
	"os"
	"time"

	"lgvpn/internal/model"
	"lgvpn/internal/netctl"
	"lgvpn/internal/sub"
	"lgvpn/internal/version"
)

// NodeView is the UI representation of a node. Secrets are never exposed.
type NodeView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	LatencyMs   int    `json:"latency_ms"`
	Alive       bool   `json:"alive"`
	Checked     bool   `json:"checked"`
	Valid       bool   `json:"valid"`
	Active      bool   `json:"active"`
	Protocol    string `json:"protocol"`
	Security    string `json:"security"`
	Transport   string `json:"transport"`
	LastError   string `json:"last_error,omitempty"`
}

// ServiceView describes the daemon and the engine.
type ServiceView struct {
	Running       bool   `json:"running"`
	PID           int    `json:"pid"`
	UptimeSec     int    `json:"uptime_sec"`
	Version       string `json:"version"`
	EngineVersion string `json:"engine_version"`
	EnginePID     int    `json:"engine_pid"`
	EngineRunning bool   `json:"engine_running"`
	EngineUptime  int    `json:"engine_uptime_sec"`
}

// VPNView is the connection status.
type VPNView struct {
	State      string `json:"state"`
	Since      string `json:"since"`
	NodeID     string `json:"node_id"`
	NodeName   string `json:"node_name"`
	Mode       string `json:"mode"` // auto | manual
	Error      string `json:"error,omitempty"`
	Reconnects int    `json:"reconnects"`
	ExternalIP string `json:"external_ip,omitempty"`
	KillSwitch bool   `json:"kill_switch"`
	BlockIPv6  bool   `json:"block_ipv6"`
	Failures   int    `json:"tunnel_failures"`
}

// SubView is the subscription status.
type SubView struct {
	Configured   bool   `json:"configured"`
	MaskedURL    string `json:"masked_url"`
	Status       string `json:"status"`
	Error        string `json:"error,omitempty"`
	LastSuccess  string `json:"last_success"`
	LastAttempt  string `json:"last_attempt"`
	NextRefresh  string `json:"next_refresh"`
	NodeCount    int    `json:"node_count"`
	Rejected     int    `json:"rejected"`
	Encoded      bool   `json:"base64"`
	Expire       string `json:"expire,omitempty"`
	Expired      bool   `json:"expired"`
	TrafficUsed  int64  `json:"traffic_used"`
	TrafficTotal int64  `json:"traffic_total"`
	Refreshing   bool   `json:"refreshing"`
}

// SettingsView is settings without the secret subscription URL.
type SettingsView struct {
	AutoConnect        bool   `json:"auto_connect"`
	AutoSelect         bool   `json:"auto_select"`
	RefreshIntervalMin int    `json:"refresh_interval_min"`
	DNSMode            string `json:"dns_mode"`
	KillSwitch         bool   `json:"kill_switch"`
	BlockIPv6          bool   `json:"block_ipv6"`
	MTU                int    `json:"mtu"`
	TunStack           string `json:"tun_stack"`
	LogLevel           string `json:"log_level"`
	Diagnostics        bool   `json:"diagnostics"`
	SelectedNodeID     string `json:"selected_node_id"`
}

// NetworkView exposes the live network facts for diagnostics.
type NetworkView struct {
	Iface       string   `json:"iface"`
	Gateway     string   `json:"gateway"`
	LANCIDRs    []string `json:"lan_cidrs"`
	HasIPv6     bool     `json:"has_ipv6"`
	PolicyOK    bool     `json:"policy_ok"`
	TunPresent  bool     `json:"tun_present"`
	DNSManaged  bool     `json:"dns_managed"`
	HasRollback bool     `json:"has_rollback"`
	IPPath      string   `json:"ip_path"`
	IPTables    string   `json:"iptables_path"`
	IP6Tables   string   `json:"ip6tables_path"`
}

// Status is the single document the UI polls.
type Status struct {
	OK           bool         `json:"ok"`
	APIVersion   int          `json:"api_version"`
	Version      string       `json:"version"`
	Time         string       `json:"time"`
	Busy         bool         `json:"busy"`
	Service      ServiceView  `json:"service"`
	VPN          VPNView      `json:"vpn"`
	Subscription SubView      `json:"subscription"`
	Nodes        []NodeView   `json:"nodes"`
	Settings     SettingsView `json:"settings"`
	Network      NetworkView  `json:"network"`
	Update       UpdateView   `json:"update"`
	Notice       string       `json:"notice,omitempty"`
}

// Status builds the current status document.
func (a *App) Status() Status {
	a.mu.Lock()
	st := a.state
	settings := a.settings
	nodes := append([]model.Node(nil), a.nodes...)
	meta := a.meta
	busy := a.busy
	refreshing := a.refreshing
	next := a.nextRefresh
	notice := a.notice
	env := a.env
	engVersion := a.engineVersion
	a.mu.Unlock()

	views := make([]NodeView, 0, len(nodes))
	for _, n := range nodes {
		views = append(views, NodeView{
			ID:          n.ID,
			Name:        n.Name,
			CountryCode: n.CountryCode,
			CountryName: n.CountryName,
			Host:        n.Host,
			Port:        n.Port,
			LatencyMs:   n.LatencyMs,
			Alive:       n.Alive,
			Checked:     n.Checked,
			Valid:       n.Valid,
			Active:      n.ID == st.NodeID,
			Protocol:    n.ProtocolLabel(),
			Security:    securityLabel(n.Security),
			Transport:   n.TransportLabel(),
			LastError:   n.LastError,
		})
	}

	activeName := ""
	for _, n := range nodes {
		if n.ID == st.NodeID {
			activeName = n.Name
			break
		}
	}

	mode := "manual"
	if settings.AutoSelect {
		mode = "auto"
	}

	count := 0
	for _, n := range nodes {
		if n.Valid {
			count++
		}
	}

	return Status{
		OK:         true,
		APIVersion: version.APIVersion,
		Version:    a.currentVersion(),
		Time:       time.Now().UTC().Format(time.RFC3339),
		Busy:       busy,
		Service: ServiceView{
			Running:       true,
			PID:           os.Getpid(),
			UptimeSec:     int(time.Since(a.startedAt).Seconds()),
			Version:       a.currentVersion(),
			EngineVersion: engVersion,
			EnginePID:     a.Eng.PID(),
			EngineRunning: a.Eng.Running(),
			EngineUptime:  int(a.Eng.Uptime().Seconds()),
		},
		VPN: VPNView{
			State:      string(st.VPN),
			Since:      fmtTime(st.Since),
			NodeID:     st.NodeID,
			NodeName:   activeName,
			Mode:       mode,
			Error:      st.Error,
			Reconnects: st.Reconnects,
			ExternalIP: st.ExternalIP,
			KillSwitch: settings.KillSwitch,
			BlockIPv6:  settings.BlockIPv6,
			Failures:   a.tunnelFails,
		},
		Subscription: SubView{
			Configured:   settings.SubscriptionURL != "",
			MaskedURL:    sub.MaskURL(settings.SubscriptionURL),
			Status:       st.SubscriptionStatus,
			Error:        st.SubscriptionError,
			LastSuccess:  fmtTime(st.LastRefresh),
			LastAttempt:  fmtTime(st.LastRefreshAttempt),
			NextRefresh:  fmtTime(next),
			NodeCount:    count,
			Rejected:     meta.Rejected,
			Encoded:      meta.Encoded,
			Expire:       fmtTime(meta.Expire),
			Expired:      !meta.Expire.IsZero() && meta.Expire.Before(time.Now()),
			TrafficUsed:  meta.Upload + meta.Download,
			TrafficTotal: meta.Total,
			Refreshing:   refreshing,
		},
		Nodes:    views,
		Settings: settingsView(settings),
		Network:  networkView(env, a),
		Update:   a.UpdateStatus(),
		Notice:   notice,
	}
}

func settingsView(s model.Settings) SettingsView {
	return SettingsView{
		AutoConnect:        s.AutoConnect,
		AutoSelect:         s.AutoSelect,
		RefreshIntervalMin: s.RefreshIntervalMin,
		DNSMode:            s.DNSMode,
		KillSwitch:         s.KillSwitch,
		BlockIPv6:          s.BlockIPv6,
		MTU:                s.MTU,
		TunStack:           s.TunStack,
		LogLevel:           s.LogLevel,
		Diagnostics:        s.Diagnostics,
		SelectedNodeID:     s.SelectedNodeID,
	}
}

func networkView(env *netctl.Env, a *App) NetworkView {
	tools := a.Net.DiscoverTools()
	nv := NetworkView{
		TunPresent:  fileExists("/sys/class/net/tun0"),
		DNSManaged:  a.Net.DNSHealthy(),
		HasRollback: a.Net.HasSnapshot(),
		IPPath:      tools.IP,
		IPTables:    tools.IPTables,
		IP6Tables:   tools.IP6Tables,
	}
	if env != nil {
		nv.Iface = env.Iface
		nv.Gateway = env.Gateway
		nv.LANCIDRs = env.LANCIDRs
		nv.HasIPv6 = env.HasIPv6
		nv.PolicyOK = env.PolicyOK
	}
	return nv
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func securityLabel(s string) string {
	switch s {
	case "reality":
		return "Reality"
	case "tls":
		return "TLS"
	case "", "none":
		return "—"
	default:
		return s
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
