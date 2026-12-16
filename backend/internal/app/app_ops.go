package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"lgvpn/internal/logx"
	"lgvpn/internal/model"
	"lgvpn/internal/netctl"
	"lgvpn/internal/probe"
	"lgvpn/internal/sb"
	"lgvpn/internal/store"
	"lgvpn/internal/sub"
)

// SetSubscriptionURL validates, stores and immediately refreshes a new URL.
func (a *App) SetSubscriptionURL(ctx context.Context, raw string) error {
	raw = strings.TrimSpace(raw)
	if err := sub.ValidateURL(raw); err != nil {
		return err
	}
	a.mu.Lock()
	old := a.settings.SubscriptionURL
	a.settings.SubscriptionURL = raw
	if err := a.St.SaveSettings(a.settings); err != nil {
		a.settings.SubscriptionURL = old
		a.mu.Unlock()
		return err
	}
	a.mu.Unlock()
	a.Log.Infof("подписка: сохранена новая ссылка (%s)", sub.MaskURL(raw))
	return a.Refresh(ctx, true)
}

// ClearSubscription forgets the subscription and the node list.
func (a *App) ClearSubscription(ctx context.Context) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.disconnectLocked(ctx)
	a.mu.Lock()
	a.settings.SubscriptionURL = ""
	a.nodes = nil
	a.meta = store.SubMeta{}
	a.state.SubscriptionStatus = "never"
	a.state.LastRefresh = time.Time{}
	a.state.LastRefreshError = ""
	_ = a.St.SaveSettings(a.settings)
	_ = a.St.SaveNodes(nil)
	_ = a.St.SaveMeta(a.meta)
	st := a.state
	a.mu.Unlock()
	_ = a.St.SaveState(st)
	a.setVPN(model.StateDisconnected, "")
	return nil
}

// Refresh downloads the subscription, validates nodes and applies the update.
// A running tunnel is never interrupted: the active node is kept if it still
// exists in the fresh list.
func (a *App) Refresh(ctx context.Context, manual bool) error {
	a.mu.Lock()
	if a.refreshing {
		a.mu.Unlock()
		return nil
	}
	a.refreshing = true
	url := a.settings.SubscriptionURL
	interval := a.settings.RefreshIntervalMin
	prevNodes := append([]model.Node(nil), a.nodes...)
	a.state.LastRefreshAttempt = time.Now().UTC()
	attemptState := a.state
	a.mu.Unlock()

	ok := false
	defer func() {
		a.mu.Lock()
		a.refreshing = false
		if interval < 15 {
			interval = 60
		}
		wait := time.Duration(interval) * time.Minute
		if !ok {
			wait = refreshRetryDelay(interval)
		}
		a.nextRefresh = time.Now().Add(wait)
		a.mu.Unlock()
	}()
	_ = a.St.SaveState(attemptState)

	if url == "" {
		return fmt.Errorf("подписка не настроена")
	}

	res, err := a.Fetcher.FetchWithMeta(ctx, url, a.hwid())
	if err != nil {
		a.recordRefreshError(err)
		return err
	}
	nodes, rejects, encoded, err := sub.ParseBody(res.Body)
	if err != nil {
		a.recordRefreshError(err)
		return err
	}
	nodes = sub.Merge(prevNodes, nodes)
	nodes = a.validateNodes(ctx, nodes)

	valid := 0
	for _, n := range nodes {
		if n.Valid {
			valid++
		}
	}
	if valid == 0 {
		err := fmt.Errorf("после проверки не осталось рабочих конфигураций")
		a.recordRefreshError(err)
		return err
	}

	a.mu.Lock()
	prevActive := a.state.NodeID
	a.nodes = nodes
	a.meta = store.SubMeta{
		URLMasked:   sub.MaskURL(url),
		LastSuccess: time.Now().UTC(),
		NodeCount:   valid,
		Encoded:     encoded,
		Rejected:    len(rejects),
		Expire:      res.Expire,
		Upload:      res.Upload,
		Download:    res.Download,
		Total:       res.Total,
	}
	a.state.LastRefresh = a.meta.LastSuccess
	a.state.LastRefreshError = ""
	a.state.SubscriptionStatus = "ok"
	a.state.SubscriptionError = ""
	// Keep the active node if it survived the refresh.
	stillThere := false
	for _, n := range a.nodes {
		if n.ID == prevActive && n.Valid {
			stillThere = true
			break
		}
	}
	wasConnected := a.state.VPN == model.StateConnected || a.state.VPN == model.StateReconnecting
	if prevActive != "" && !stillThere {
		a.state.NodeID = ""
	}
	st := a.state
	intervalMinutes := a.settings.RefreshIntervalMin
	a.mu.Unlock()

	_ = a.St.SaveNodes(nodes)
	_ = a.St.SaveMeta(a.meta)
	_ = a.St.SaveState(st)
	a.Log.Infof("подписка: %d серверов, отклонено %d, base64=%v, следующее обновление через %d мин",
		valid, len(rejects), encoded, intervalMinutes)

	if wasConnected && prevActive != "" && !stillThere {
		a.setNotice("Активный сервер исчез из подписки — выполняется переключение")
		go func() {
			c, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if err := a.Reconnect(c); err != nil {
				a.Log.Errorf("переключение после обновления: %v", err)
			}
		}()
	}
	if !wasConnected && a.Settings().AutoConnect && !a.isUserOffline() {
		// First successful refresh with autoconnect enabled.
		go func() {
			c, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if err := a.Connect(c, ""); err != nil {
				a.Log.Warnf("автоподключение после обновления: %v", err)
			}
		}()
	}
	ok = true
	return nil
}

// Reconnect restarts the tunnel with the current (or newly selected) node.
func (a *App) Reconnect(ctx context.Context) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.setBusy(true)
	defer a.setBusy(false)
	a.setVPN(model.StateReconnecting, "")
	cfg, err := a.prepareConfig(ctx, "")
	if err != nil {
		a.disconnectLocked(ctx)
		a.setVPN(model.StateError, err.Error())
		return err
	}
	if err := a.connectLocked(ctx, cfg); err != nil {
		a.disconnectLocked(ctx)
		a.setVPN(model.StateError, err.Error())
		return err
	}
	a.setVPN(model.StateConnected, "")
	return nil
}

func (a *App) isUserOffline() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.userOffline
}

// refreshRetryDelay is how soon a failed subscription refresh is retried.
// A transient outage at boot or after standby must not leave the TV without
// fresh servers for a whole refresh interval.
func refreshRetryDelay(intervalMin int) time.Duration {
	if intervalMin < 15 {
		intervalMin = 60
	}
	d := time.Minute
	if max := time.Duration(intervalMin) * time.Minute; d > max {
		d = max
	}
	return d
}

func (a *App) recordRefreshError(err error) {
	a.mu.Lock()
	a.state.LastRefreshError = logx.Redact(err.Error())
	if a.state.SubscriptionStatus == "" {
		a.state.SubscriptionStatus = "error"
	}
	// A previously successful subscription stays usable: only the error is
	// reported, the node list is untouched.
	a.state.SubscriptionError = a.state.LastRefreshError
	if len(a.nodes) == 0 {
		a.state.SubscriptionStatus = "error"
	}
	st := a.state
	a.mu.Unlock()
	_ = a.St.SaveState(st)

	// Keep the last working list if the fresh one could not be produced.
	if len(a.nodes) == 0 {
		if prev, e := a.St.RestoreNodesFromBackup(); e == nil && len(prev) > 0 {
			a.mu.Lock()
			a.nodes = prev
			a.mu.Unlock()
			a.Log.Warnf("подписка: восстановлен предыдущий список серверов")
		}
	}
	a.Log.Warnf("подписка: обновление не удалось: %s", logx.Redact(err.Error()))
}

// validateNodes asks the engine to verify generated configs.
func (a *App) validateNodes(ctx context.Context, nodes []model.Node) []model.Node {
	settings := a.Settings()
	dir := filepath.Join(a.St.RuntimeDir(), "check")
	_ = os.MkdirAll(dir, 0o700)

	const limit = 12
	if len(nodes) > limit {
		// Validate the most promising subset; the rest is validated on demand
		// right before a connection is attempted.
		for i := limit; i < len(nodes); i++ {
			nodes[i].Valid = true
		}
	}
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	budget := 60 * time.Second
	vctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	for i := 0; i < len(nodes) && i < limit; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			n := nodes[idx]
			cfg, err := sb.Build(sb.BuildOptions{Node: n, Settings: settings, LogPath: a.St.EngineLog()})
			if err != nil {
				nodes[idx].Valid = false
				nodes[idx].LastError = err.Error()
				return
			}
			p := filepath.Join(dir, fmt.Sprintf("%s.json", n.ID))
			if err := sb.WriteAtomic(p, cfg); err != nil {
				nodes[idx].Valid = false
				nodes[idx].LastError = "не удалось записать конфигурацию"
				return
			}
			defer os.Remove(p)
			cc, cancel := context.WithTimeout(vctx, 20*time.Second)
			defer cancel()
			if err := a.Eng.Check(cc, p); err != nil {
				nodes[idx].Valid = false
				nodes[idx].LastError = err.Error()
				return
			}
			nodes[idx].Valid = true
			nodes[idx].LastError = ""
		}(i)
	}
	wg.Wait()
	sub.SortNodes(nodes)
	return nodes
}

// ProbeAll refreshes latency measurements for the UI.
func (a *App) ProbeAll(ctx context.Context) {
	a.mu.Lock()
	nodes := append([]model.Node(nil), a.nodes...)
	timeout := time.Duration(a.settings.ProbeTimeoutMS) * time.Millisecond
	a.mu.Unlock()
	if len(nodes) == 0 {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res := probe.All(pctx, nodes, netctl.ControlMark, timeout, 3)
	a.mu.Lock()
	now := time.Now()
	for i := range a.nodes {
		r, ok := res[a.nodes[i].ID]
		if !ok {
			continue
		}
		a.nodes[i].Checked = true
		a.nodes[i].LastProbe = now
		a.nodes[i].Alive = r.OK
		if r.OK {
			a.nodes[i].LatencyMs = int(r.Latency.Milliseconds())
			a.nodes[i].LastError = ""
		} else {
			a.nodes[i].LatencyMs = 0
			a.nodes[i].LastError = r.Err
		}
	}
	nodes = append([]model.Node(nil), a.nodes...)
	a.mu.Unlock()
	_ = a.St.SaveNodes(nodes)
}

// SelectNode switches between AUTO and MANUAL mode.
func (a *App) SelectNode(ctx context.Context, mode, nodeID string) error {
	a.mu.Lock()
	switch mode {
	case "auto":
		a.settings.AutoSelect = true
	case "manual":
		found := false
		for _, n := range a.nodes {
			if n.ID == nodeID {
				found = true
				break
			}
		}
		if !found {
			a.mu.Unlock()
			return errors.New("сервер не найден")
		}
		a.settings.AutoSelect = false
		a.settings.SelectedNodeID = nodeID
	default:
		a.mu.Unlock()
		return errors.New("неизвестный режим выбора")
	}
	err := a.St.SaveSettings(a.settings)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	// A manual pick applies immediately; AUTO applies on the next reconnect.
	if mode == "manual" && a.Eng.Running() {
		go func() {
			c, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if err := a.Reconnect(c); err != nil {
				a.Log.Errorf("переключение сервера: %v", err)
			}
		}()
	}
	return nil
}

// UpdateSettings applies a partial settings patch.
func (a *App) UpdateSettings(ctx context.Context, patch map[string]json.RawMessage) (model.Settings, error) {
	a.mu.Lock()
	cur := a.settings
	a.mu.Unlock()

	if err := applyPatch(&cur, patch); err != nil {
		return cur, err
	}
	cur.Normalize()
	a.mu.Lock()
	a.settings = cur
	err := a.St.SaveSettings(cur)
	a.mu.Unlock()
	if err != nil {
		return cur, err
	}
	a.Log.SetLevel(cur.LogLevel)
	a.mu.Lock()
	a.nextRefresh = time.Now().Add(time.Duration(cur.RefreshIntervalMin) * time.Minute)
	a.mu.Unlock()
	return cur, nil
}

func applyPatch(s *model.Settings, patch map[string]json.RawMessage) error {
	allow := map[string]bool{
		"auto_connect": true, "auto_select": true, "refresh_interval_min": true,
		"dns_mode": true, "kill_switch": true, "block_ipv6": true, "mtu": true,
		"tun_stack": true, "log_level": true, "diagnostics": true,
		"selected_node_id": true, "probe_timeout_ms": true, "health_check_sec": true,
		"keep_alive": true,
	}
	for k, v := range patch {
		if !allow[k] {
			continue
		}
		switch k {
		case "auto_connect":
			_ = json.Unmarshal(v, &s.AutoConnect)
		case "auto_select":
			_ = json.Unmarshal(v, &s.AutoSelect)
		case "refresh_interval_min":
			_ = json.Unmarshal(v, &s.RefreshIntervalMin)
		case "dns_mode":
			_ = json.Unmarshal(v, &s.DNSMode)
		case "kill_switch":
			_ = json.Unmarshal(v, &s.KillSwitch)
		case "block_ipv6":
			_ = json.Unmarshal(v, &s.BlockIPv6)
		case "mtu":
			_ = json.Unmarshal(v, &s.MTU)
		case "tun_stack":
			_ = json.Unmarshal(v, &s.TunStack)
		case "log_level":
			_ = json.Unmarshal(v, &s.LogLevel)
		case "diagnostics":
			_ = json.Unmarshal(v, &s.Diagnostics)
		case "selected_node_id":
			_ = json.Unmarshal(v, &s.SelectedNodeID)
		case "probe_timeout_ms":
			_ = json.Unmarshal(v, &s.ProbeTimeoutMS)
		case "health_check_sec":
			_ = json.Unmarshal(v, &s.HealthCheckSec)
		case "keep_alive":
			_ = json.Unmarshal(v, &s.KeepAlive)
		}
	}
	return nil
}

// RestoreNetwork performs an emergency rollback (also used by rollback.sh).
func (a *App) RestoreNetwork(ctx context.Context) error {
	if err := a.Net.Restore(ctx); err != nil {
		return err
	}
	return a.Net.ClearSnapshot()
}

// Logs returns redacted log tails for the diagnostics screen.
func (a *App) Logs(which string, lines int) []string {
	switch which {
	case "engine":
		return a.Eng.LogTail(lines)
	default:
		out, err := logx.Tail(a.St.ServiceLog(), lines)
		if err != nil {
			return nil
		}
		return out
	}
}

// Notices returns and clears the pending notification.
func (a *App) takeNotice() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.notice
	a.notice = ""
	return n
}

var _ = sort.Strings
