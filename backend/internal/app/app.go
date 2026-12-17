// Package app is the LG VPN control plane: it owns the state machine, the
// subscription scheduler and the engine watchdog. The UI only talks to it
// through the local HTTP API.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lgvpn/internal/engine"
	"lgvpn/internal/logx"
	"lgvpn/internal/model"
	"lgvpn/internal/netctl"
	"lgvpn/internal/probe"
	"lgvpn/internal/sb"
	"lgvpn/internal/store"
	"lgvpn/internal/sub"
	"lgvpn/internal/version"
)

const (
	healthURL      = "https://www.gstatic.com/generate_204"
	healthDNSName  = "www.youtube.com"
	maxRestarts    = 5
	restartWindow  = 3 * time.Minute
	tickInterval   = 4 * time.Second
	dnsReassertSec = 60
)

// App is the daemon core.
type App struct {
	BaseDir string
	St      *store.Store
	Log     *logx.Logger
	Eng     *engine.Manager
	Net     *netctl.Manager
	Fetcher *sub.Fetcher

	mu        sync.Mutex
	opMu      sync.Mutex
	updOpMu   sync.Mutex
	refreshMu sync.Mutex
	// checkCfg allows tests to verify the transactional import pipeline
	// without a platform-specific sing-box binary. Production code always
	// calls the real engine.
	checkCfg func(context.Context, string) error
	updMu    sync.Mutex
	settings model.Settings
	nodes    []model.Node
	state    model.State
	meta     store.SubMeta
	upd      store.UpdateMeta
	env      *netctl.Env

	busy           bool
	refreshing     bool
	userOffline    bool
	initialized    bool
	startedAt      time.Time
	nextRefresh    time.Time
	lastAttemptAt  time.Time
	restartTimes   []time.Time
	tunnelFails    int
	lastHealth     time.Time
	lastDNSCheck   time.Time
	lastIPCheck    time.Time
	autoConnectTry time.Time
	engineVersion  string
	notice         string
	activeIPs      []string
	stopCh         chan struct{}
	stopOnce       sync.Once
}

// New builds the daemon.
func New(baseDir string) (*App, error) {
	st := store.New(baseDir)
	if err := st.Layout(); err != nil {
		return nil, err
	}
	log, err := logx.New(st.ServiceLog(), "info", 512<<10)
	if err != nil {
		return nil, err
	}
	settings, err := st.LoadSettings()
	if err != nil {
		return nil, err
	}
	// HWID is the identity some panels want before they hand out real nodes.
	// It is generated once and survives updates; it contains no user data.
	if settings.HWID == "" {
		settings.HWID = newHWID()
		_ = st.SaveSettings(settings)
	}
	nodes, _ := st.LoadNodes()
	state, _ := st.LoadState()
	if state.VPN == "" {
		state.VPN = model.StateDisconnected
	}
	// A previous process is gone: never leave the UI showing "connected".
	if state.VPN == model.StateConnected || state.VPN == model.StateConnecting || state.VPN == model.StateReconnecting {
		state.VPN = model.StateDisconnected
	}

	a := &App{
		BaseDir:  baseDir,
		St:       st,
		Log:      log,
		Eng:      engine.New(filepath.Join(baseDir, "bin", "sing-box"), baseDir, st.EngineLog(), log),
		Net:      netctl.New(baseDir, log),
		Fetcher:  sub.NewFetcher(),
		settings: settings,
		nodes:    nodes,
		state:    state,
		meta:     st.LoadMeta(),
		upd:      sanitizeUpdate(st.LoadUpdate()),
		stopCh:   make(chan struct{}),
	}
	a.Log.SetLevel(settings.LogLevel)
	a.startedAt = time.Now()
	a.state.LastBoot = a.startedAt
	if settings.RefreshIntervalMin <= 0 {
		settings.RefreshIntervalMin = 60
	}
	a.nextRefresh = time.Now().Add(time.Duration(settings.RefreshIntervalMin) * time.Minute)
	a.initialized = true
	return a, nil
}

// Settings returns a copy of the current settings.
func (a *App) Settings() model.Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings
}

// hwid returns the per-install client identifier.
func (a *App) hwid() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings.HWID
}

// newHWID returns 32 hex characters derived from the system CSPRNG.
func newHWID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Run starts the background scheduler and blocks until Shutdown.
func (a *App) Run(ctx context.Context) error {
	a.Log.Infof("lgvpnd %s start, state dir %s", version.BackendVersion, a.BaseDir)
	a.engineVersion = a.Eng.Version(ctx)
	if a.engineVersion != "" {
		a.Log.Infof("engine: %s", a.engineVersion)
	}

	// Adopt a still-running engine from the previous daemon instance, or
	// clean up whatever routing was left behind by a crash.
	a.recoverAfterCrash(ctx)

	go a.scheduler(ctx)
	go a.updateLoop(ctx)
	<-ctx.Done()
	a.Shutdown()
	return nil
}

func (a *App) recoverAfterCrash(ctx context.Context) {
	if a.Eng.Adopt() {
		a.Log.Warnf("восстановление: движок ещё работает, маршрутизация сохранена")
		a.setVPN(model.StateConnected, "")
		return
	}
	if a.Net.HasSnapshot() {
		a.Log.Warnf("восстановление: найден журнал маршрутизации без движка — откатываю сеть")
		if err := a.Net.Restore(ctx); err != nil {
			a.Log.Errorf("откат после падения: %v", err)
		} else {
			_ = a.Net.ClearSnapshot()
		}
	}
	a.setVPN(model.StateDisconnected, "")
}

// Shutdown stops the tunnel and restores the network. It must be idempotent.
func (a *App) Shutdown() {
	a.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		a.Log.Infof("остановка службы: возвращаю сетевую конфигурацию")
		if err := a.Net.Restore(ctx); err != nil {
			a.Log.Errorf("откат сети: %v", err)
		} else {
			_ = a.Net.ClearSnapshot()
		}
		if err := a.Eng.Stop(ctx); err != nil {
			a.Log.Errorf("остановка движка: %v", err)
		}
		a.setVPN(model.StateDisconnected, "")
		close(a.stopCh)
	})
}

// ---------------------------------------------------------------------------
// State helpers
// ---------------------------------------------------------------------------

func (a *App) setVPN(s model.VPNState, errMsg string) {
	a.mu.Lock()
	if a.state.VPN != s {
		a.state.Since = time.Now().UTC()
	}
	a.state.VPN = s
	a.state.Error = errMsg
	st := a.state
	a.mu.Unlock()
	if err := a.St.SaveState(st); err != nil {
		a.Log.Warnf("state.json: %v", err)
	}
}

func (a *App) setNotice(msg string) {
	a.mu.Lock()
	a.notice = msg
	a.mu.Unlock()
}

func (a *App) isBusy() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.busy
}

func (a *App) setBusy(v bool) {
	a.mu.Lock()
	a.busy = v
	a.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Scheduler / watchdog
// ---------------------------------------------------------------------------

func (a *App) scheduler(ctx context.Context) {
	t := time.NewTicker(tickInterval)
	defer t.Stop()

	// First-run behaviour: refresh subscription, then auto connect.
	go a.firstRun(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.tick(ctx)
		}
	}
}

func (a *App) firstRun(ctx context.Context) {
	a.mu.Lock()
	url := a.settings.SubscriptionURL
	hasNodes := len(a.nodes) > 0
	last := a.state.LastRefresh
	auto := a.settings.AutoConnect
	a.mu.Unlock()

	if url != "" && (!hasNodes || time.Since(last) > time.Hour) {
		// On a cold boot the daemon can start before DHCP/the uplink is
		// ready. Wait briefly for internet instead of recording a failed
		// refresh that would otherwise wait a full interval.
		if !a.waitInternet(ctx, 45*time.Second) {
			a.Log.Warnf("первичное обновление: интернет пока недоступен")
		}
		if err := a.Refresh(ctx, false); err != nil {
			a.Log.Warnf("первичное обновление подписки: %v", err)
		}
	}
	if auto {
		a.mu.Lock()
		ok := len(a.nodes) > 0
		a.mu.Unlock()
		if ok {
			if err := a.Connect(ctx, ""); err != nil {
				a.Log.Warnf("автоподключение: %v", err)
			}
		}
	}
}

func (a *App) tick(ctx context.Context) {
	a.mu.Lock()
	state := a.state.VPN
	nextRefresh := a.nextRefresh
	url := a.settings.SubscriptionURL
	autoConnect := a.settings.AutoConnect
	offline := a.userOffline
	a.mu.Unlock()

	if !offline && url != "" && time.Now().After(nextRefresh) && !a.isRefreshing() {
		go func() {
			if err := a.Refresh(ctx, false); err != nil {
				a.Log.Warnf("плановое обновление: %v", err)
			}
		}()
	}

	switch state {
	case model.StateConnected, model.StateReconnecting:
		a.watchdog(ctx)
	case model.StateError, model.StateNoInternet, model.StateDisconnected:
		if autoConnect && !offline && time.Since(a.lastAutoTry()) > 15*time.Second {
			a.mu.Lock()
			n := len(a.nodes)
			a.mu.Unlock()
			if n > 0 && !a.isBusy() {
				a.markAutoTry()
				go a.autoConnect(ctx)
			}
		}
	}
}

// autoConnect waits for the physical uplink before trying servers. After
// standby, a router reboot or an Ethernet/Wi-Fi glitch the TV must bring the
// tunnel back by itself, without the user opening any app.
func (a *App) autoConnect(ctx context.Context) {
	if !a.InternetAvailable(ctx) {
		a.mu.Lock()
		a.tunnelFails = 0
		a.env = nil
		state := a.state.VPN
		a.mu.Unlock()
		if state != model.StateNoInternet {
			a.Log.Warnf("нет доступа в интернет: жду восстановления сети")
			a.setVPN(model.StateNoInternet, "нет подключения к интернету")
		}
		return
	}
	if err := a.Connect(ctx, ""); err != nil {
		a.Log.Warnf("автоподключение: %v", err)
	}
}

func (a *App) lastAutoTry() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.autoConnectTry
}

func (a *App) markAutoTry() {
	a.mu.Lock()
	a.autoConnectTry = time.Now()
	a.mu.Unlock()
}

func (a *App) isRefreshing() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.refreshing
}

func (a *App) watchdog(ctx context.Context) {
	if a.isBusy() {
		return
	}
	if !a.Eng.Running() {
		a.Log.Warnf("watchdog: движок не работает")
		a.recoverEngine(ctx)
		return
	}
	a.mu.Lock()
	ic := time.Since(a.lastHealth)
	interval := time.Duration(a.settings.HealthCheckSec) * time.Second
	dnsDue := time.Since(a.lastDNSCheck) > dnsReassertSec*time.Second
	dnsMode := a.settings.DNSMode
	a.mu.Unlock()

	if dnsDue {
		a.mu.Lock()
		a.lastDNSCheck = time.Now()
		a.mu.Unlock()
		if dnsMode == "tunnel" && a.Net.HasSnapshot() && !a.Net.DNSHealthy() {
			a.Log.Warnf("watchdog: DNS снова указывает мимо туннеля — применяю заново")
			if err := a.Net.ApplyDNS(); err != nil {
				a.Log.Errorf("watchdog: dns: %v", err)
			}
		}
	}
	if ic >= interval && !a.Net.DNSHealthy() && dnsMode == "system" {
		// System DNS is an explicit user choice: only the tunnel is verified.
	}
	if ic < interval {
		return
	}
	a.mu.Lock()
	a.lastHealth = time.Now()
	a.mu.Unlock()

	if err := a.healthCheck(ctx); err != nil {
		a.mu.Lock()
		a.tunnelFails++
		fails := a.tunnelFails
		a.mu.Unlock()
		a.Log.Warnf("watchdog: проверка туннеля не прошла (%d): %v", fails, err)
		if fails >= 3 {
			a.setVPN(model.StateReconnecting, "нет ответа через туннель")
			a.mu.Lock()
			a.tunnelFails = 0
			a.mu.Unlock()
			// Tear the broken tunnel down first: the TV runs without policy
			// routing, so while the default route points at tun0 even marked
			// control sockets cannot reach the physical uplink. Only after the
			// rollback can we tell "no internet at all" (standby wake, router
			// reboot) from "tunnel/server is broken".
			a.opMu.Lock()
			a.disconnectLocked(ctx)
			uplinkOK := a.InternetAvailable(ctx)
			a.opMu.Unlock()
			if !uplinkOK {
				a.Log.Warnf("watchdog: интернета нет — жду восстановления сети")
				a.setVPN(model.StateNoInternet, "нет подключения к интернету")
				return
			}
			a.recoverEngine(ctx)
		}
		return
	}
	a.mu.Lock()
	a.tunnelFails = 0
	a.mu.Unlock()
	a.setVPN(model.StateConnected, "")
}

func (a *App) recoverEngine(ctx context.Context) {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.setBusy(true)
	defer a.setBusy(false)

	a.mu.Lock()
	a.restartTimes = append(a.restartTimes, time.Now())
	cut := time.Now().Add(-restartWindow)
	var kept []time.Time
	for _, t := range a.restartTimes {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	a.restartTimes = kept
	tooMany := len(a.restartTimes) > maxRestarts
	a.state.Reconnects++
	a.mu.Unlock()

	if tooMany {
		a.Log.Errorf("watchdog: слишком частые падения, отключаю VPN и восстанавливаю сеть")
		a.disconnectLocked(ctx)
		a.setVPN(model.StateError, "движок нестабилен, VPN отключён")
		return
	}

	cfg := filepath.Join(a.St.RuntimeDir(), "engine.json")
	if _, err := os.Stat(cfg); err != nil {
		a.Log.Errorf("watchdog: нет активной конфигурации: %v", err)
		a.disconnectLocked(ctx)
		a.setVPN(model.StateError, "конфигурация двигателя потеряна")
		return
	}

	a.setVPN(model.StateReconnecting, "")
	if err := a.connectLocked(ctx, cfg); err != nil {
		a.Log.Errorf("watchdog: перезапуск не удался: %v", err)
		a.disconnectLocked(ctx)
		a.setVPN(model.StateError, "не удалось восстановить VPN: "+err.Error())
		return
	}
	a.mu.Lock()
	a.tunnelFails = 0
	a.mu.Unlock()
	a.setVPN(model.StateConnected, "")
}

// ---------------------------------------------------------------------------
// Connect / disconnect
// ---------------------------------------------------------------------------

// Connect brings the tunnel up, optionally selecting a specific node.
func (a *App) Connect(ctx context.Context, nodeID string) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.setBusy(true)
	defer a.setBusy(false)

	// Several triggers (boot, refresh, watchdog) can ask for a connection at
	// the same moment. One attempt per 20 seconds is enough; the rest would
	// only repeat the same failure and hammer the provider.
	a.mu.Lock()
	recent := !a.lastAttemptAt.IsZero() && time.Since(a.lastAttemptAt) < 12*time.Second
	if !recent {
		a.lastAttemptAt = time.Now()
	}
	a.mu.Unlock()
	if nodeID == "" && recent {
		return nil
	}

	a.mu.Lock()
	a.userOffline = false
	a.mu.Unlock()

	if nodeID != "" {
		a.mu.Lock()
		a.settings.SelectedNodeID = nodeID
		a.settings.AutoSelect = false
		_ = a.St.SaveSettings(a.settings)
		a.mu.Unlock()
	}

	a.setVPN(model.StateConnecting, "")
	// In AUTO mode one Connect call walks up to three candidate servers:
	// a node can pass a TCP probe yet fail to carry real traffic, and waiting
	// for the next scheduler tick after each such failure made boot take
	// minutes.
	auto := nodeID == ""
	a.mu.Lock()
	auto = auto && a.settings.AutoSelect
	a.mu.Unlock()
	attempts := 1
	if auto {
		attempts = 3
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		cfg, err := a.prepareConfig(ctx, nodeID)
		if err != nil {
			lastErr = err
			break
		}
		if err := a.connectLocked(ctx, cfg); err != nil {
			a.Log.Errorf("connect: %v", err)
			a.disconnectLocked(ctx)
			lastErr = err
			retryable := auto && strings.Contains(err.Error(), "туннель не пропускает трафик") &&
				ctx.Err() == nil && i+1 < attempts
			if retryable {
				a.Log.Warnf("connect: пробую следующий сервер (%d/%d)", i+2, attempts)
				continue
			}
			break
		}
		a.mu.Lock()
		a.tunnelFails = 0
		a.lastHealth = time.Now()
		a.mu.Unlock()
		a.setVPN(model.StateConnected, "")
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("не удалось подключиться")
	}
	a.setVPN(model.StateError, lastErr.Error())
	return lastErr
}

// connectLocked starts engine + routing + verification. Caller holds opMu.
func (a *App) connectLocked(ctx context.Context, cfgPath string) error {
	// Switching nodes while connected: revert routing first so a failed start
	// cannot leave the TV without a working network path.
	if a.Eng.Running() || a.Net.HasSnapshot() {
		if err := a.Net.Restore(ctx); err != nil {
			a.Log.Warnf("откат перед переподключением: %v", err)
		}
		_ = a.Net.ClearSnapshot()
		if err := a.Eng.Stop(ctx); err != nil {
			a.Log.Warnf("остановка движка перед переподключением: %v", err)
		}
	}

	if err := a.Eng.Start(ctx, cfgPath); err != nil {
		return fmt.Errorf("движок не запустился: %w", err)
	}
	tun := sb.DefaultTunName
	if err := a.Eng.WaitTun(ctx, tun, 12*time.Second); err != nil {
		_ = a.Eng.Stop(ctx)
		return fmt.Errorf("TUN не создан: %w", err)
	}

	a.mu.Lock()
	settings := a.settings
	serverIPs := append([]string(nil), a.activeIPs...)
	a.mu.Unlock()
	// Always rediscover the physical network: after standby or a DHCP lease
	// change the default gateway/interface may be different from the one
	// cached when the tunnel first started.
	env, err := a.Net.Discover(ctx)
	if err != nil {
		_ = a.Eng.Stop(ctx)
		return fmt.Errorf("сеть недоступна: %w", err)
	}
	a.mu.Lock()
	a.env = env
	a.mu.Unlock()
	if len(serverIPs) == 0 {
		_ = a.Eng.Stop(ctx)
		return errors.New("не удалось определить IP сервера")
	}
	req := netctl.ApplyRequest{
		ServerIPs:  serverIPs,
		TunName:    tun,
		DNSMode:    settings.DNSMode,
		KillSwitch: settings.KillSwitch,
		BlockIPv6:  settings.BlockIPv6,
		MTU:        settings.MTU,
	}
	if err := a.Net.Apply(ctx, env, req); err != nil {
		a.Net.Restore(ctx)
		_ = a.Net.ClearSnapshot()
		_ = a.Eng.Stop(ctx)
		return fmt.Errorf("маршрутизация не применена: %w", err)
	}

	// Prove that user traffic actually leaves through the tunnel. sing-box
	// notices the new default route asynchronously and may reset in-flight
	// connections once while switching its idea of the default interface, so
	// let it settle and retry a transient failure before blaming the server.
	if err := waitCtx(ctx, 1500*time.Millisecond); err != nil {
		a.Net.Restore(ctx)
		_ = a.Net.ClearSnapshot()
		_ = a.Eng.Stop(ctx)
		return err
	}
	var herr error
	for attempt := 0; attempt < 3; attempt++ {
		if herr = a.healthCheck(ctx); herr == nil {
			break
		}
		a.Log.Warnf("проверка туннеля: попытка %d/3: %v", attempt+1, herr)
		if attempt < 2 {
			if err := waitCtx(ctx, 1200*time.Millisecond); err != nil {
				herr = err
				break
			}
		}
	}
	if herr != nil {
		a.markNodeCooldown(a.currentNodeID(), 10*time.Minute)
		a.Net.Restore(ctx)
		_ = a.Net.ClearSnapshot()
		_ = a.Eng.Stop(ctx)
		return fmt.Errorf("туннель не пропускает трафик: %w", herr)
	}
	return nil
}

// waitCtx sleeps for d or until ctx is cancelled.
func waitCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// currentNodeID returns the node selected by prepareConfig.
func (a *App) currentNodeID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state.NodeID
}

// markNodeCooldown parks a node that failed the traffic check.
func (a *App) markNodeCooldown(id string, d time.Duration) {
	if id == "" {
		return
	}
	until := time.Now().Add(d)
	a.mu.Lock()
	for i := range a.nodes {
		if a.nodes[i].ID == id {
			a.nodes[i].CooldownUntil = until
			a.nodes[i].Alive = false
			a.nodes[i].LastError = "туннель не пропускает трафик"
		}
	}
	nodes := append([]model.Node(nil), a.nodes...)
	a.mu.Unlock()
	_ = a.St.SaveNodes(nodes)
	a.Log.Warnf("сервер %s отложен на %d мин после неудачной проверки", id, int(d.Minutes()))
}

func (a *App) disconnectLocked(ctx context.Context) {
	if err := a.Net.Restore(ctx); err != nil {
		a.Log.Warnf("откат сети: %v", err)
	}
	_ = a.Net.ClearSnapshot()
	if err := a.Eng.Stop(ctx); err != nil {
		a.Log.Warnf("остановка движка: %v", err)
	}
	// The cached physical network facts belong to the old tunnel session
	// (after standby the interface may have changed), so drop them.
	a.mu.Lock()
	a.env = nil
	a.mu.Unlock()
}

// Disconnect tears the tunnel down and restores the original network.
func (a *App) Disconnect(ctx context.Context) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.setBusy(true)
	defer a.setBusy(false)

	a.mu.Lock()
	a.userOffline = true
	a.mu.Unlock()

	a.disconnectLocked(ctx)
	a.setVPN(model.StateDisconnected, "")
	return nil
}

// prepareConfig selects a node, resolves it and validates the config.
func (a *App) prepareConfig(ctx context.Context, nodeID string) (string, error) {
	a.mu.Lock()
	nodes := append([]model.Node(nil), a.nodes...)
	settings := a.settings
	a.mu.Unlock()
	if len(nodes) == 0 {
		return "", errors.New("нет серверов: добавьте подписку")
	}

	node, err := a.chooseNode(ctx, nodes, nodeID)
	if err != nil {
		return "", err
	}
	ip, err := a.resolveServer(ctx, node.Host)
	if err != nil {
		return "", fmt.Errorf("адрес сервера %s не разрешается: %w", node.Host, err)
	}
	cfg, err := sb.Build(sb.BuildOptions{
		Node:     node,
		Settings: settings,
		ServerIP: ip,
		TunName:  sb.DefaultTunName,
		TunAddr:  sb.DefaultTunAddress,
		LogPath:  a.St.EngineLog(),
	})
	if err != nil {
		return "", err
	}
	path := filepath.Join(a.St.RuntimeDir(), "engine.json")
	if err := sb.WriteAtomic(path, cfg); err != nil {
		return "", err
	}
	vctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if err := a.Eng.Check(vctx, path); err != nil {
		return "", fmt.Errorf("конфигурация отклонена движком: %w", err)
	}

	a.mu.Lock()
	a.state.NodeID = node.ID
	a.activeIPs = []string{ip}
	for i := range a.nodes {
		if a.nodes[i].ID == node.ID {
			a.nodes[i].Alive = true
			a.nodes[i].Checked = true
			a.nodes[i].Valid = true
			a.nodes[i].LastProbe = time.Now()
		}
	}
	saveNodes := append([]model.Node(nil), a.nodes...)
	a.mu.Unlock()
	_ = a.St.SaveNodes(saveNodes)
	a.Log.Infof("выбран сервер %s (%s)", logx.Redact(node.Name), node.CountryCode)
	return path, nil
}

// chooseNode implements AUTO/MANUAL selection with hysteresis.
func (a *App) chooseNode(ctx context.Context, nodes []model.Node, explicit string) (model.Node, error) {
	var target string
	a.mu.Lock()
	settings := a.settings
	target = settings.SelectedNodeID
	auto := settings.AutoSelect
	a.mu.Unlock()
	if explicit != "" {
		target = explicit
		auto = false
	}
	if !auto {
		for _, n := range nodes {
			if n.ID == target {
				return n, nil
			}
		}
		// Selected node disappeared: fall back to auto and tell the user.
		a.setNotice("Выбранный сервер исчез из подписки — выбран новый автоматически")
		a.mu.Lock()
		a.settings.AutoSelect = true
		_ = a.St.SaveSettings(a.settings)
		a.mu.Unlock()
	}

	// AUTO: probe nodes (bypassing the tunnel) and pick the fastest reachable.
	timeout := time.Duration(settings.ProbeTimeoutMS) * time.Millisecond
	pctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	// If every server is cooling down, forget the cooldowns: a stale penalty
	// must never leave the TV without a single candidate.
	now := time.Now()
	usable := 0
	for _, n := range nodes {
		if !n.CooldownUntil.After(now) {
			usable++
		}
	}
	if usable == 0 {
		for i := range nodes {
			nodes[i].CooldownUntil = time.Time{}
		}
		a.Log.Warnf("все серверы были отложены — сброс отметок")
	}
	res := probe.All(pctx, nodes, netctl.ControlMark, timeout, 3)
	best := -1
	var bestNode model.Node
	currentID := target
	currentLatency := -1
	for i, n := range nodes {
		if n.CooldownUntil.After(time.Now()) {
			// Recently failed the traffic check: do not waste a reconnect
			// cycle on it, but keep it in the list for later attempts.
			nodes[i].Alive = false
			nodes[i].Checked = true
			continue
		}
		r, ok := res[n.ID]
		if !ok || !r.OK {
			nodes[i].Alive = false
			nodes[i].Checked = true
			nodes[i].LastProbe = time.Now()
			continue
		}
		nodes[i].Alive = true
		nodes[i].Checked = true
		nodes[i].LatencyMs = int(r.Latency.Milliseconds())
		nodes[i].LastProbe = time.Now()
		if n.ID == currentID {
			currentLatency = nodes[i].LatencyMs
		}
		if best < 0 || nodes[i].LatencyMs < nodes[best].LatencyMs {
			best = i
		}
	}
	a.mu.Lock()
	a.nodes = nodes
	a.mu.Unlock()
	_ = a.St.SaveNodes(nodes)

	if best < 0 {
		return model.Node{}, errors.New("ни один сервер не отвечает")
	}
	bestNode = nodes[best]
	// Hysteresis: do not abandon a healthy current server for a marginally
	// better one (prevents flapping every few minutes).
	if currentLatency > 0 && bestNode.ID != currentID {
		if currentLatency <= bestNode.LatencyMs*3/2+40 {
			for _, n := range nodes {
				if n.ID == currentID && n.Alive {
					return n, nil
				}
			}
		}
	}
	return bestNode, nil
}

func (a *App) resolveServer(ctx context.Context, host string) (string, error) {
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := netctl.MarkedDialer(netctl.ControlMark, 6*time.Second)
			return d.DialContext(ctx, network, address)
		},
	}
	lctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	addrs, err := res.LookupIPAddr(lctx, host)
	if err != nil {
		return "", err
	}
	for _, ad := range addrs {
		if ad.IP.To4() != nil {
			return ad.IP.String(), nil
		}
	}
	if len(addrs) > 0 {
		return addrs[0].IP.String(), nil
	}
	return "", errors.New("нет A-записи")
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

// healthCheck verifies DNS + HTTPS through the tunnel (unmarked sockets).
func (a *App) healthCheck(ctx context.Context) error {
	c := probe.NewClient(false, netctl.ControlMark, 6*time.Second)
	hctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	code, err := probe.HTTPStatus(hctx, c, healthURL)
	if err != nil {
		return err
	}
	if code < 200 || code >= 400 {
		return fmt.Errorf("неожиданный HTTP %d", code)
	}
	// DNS through the system resolver (which points into the tunnel).
	dctx, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	if _, err := net.DefaultResolver.LookupHost(dctx, healthDNSName); err != nil {
		return fmt.Errorf("DNS: %w", err)
	}
	return nil
}

// ExternalIP returns the address as seen from the internet (through tunnel).
func (a *App) ExternalIP(ctx context.Context) (string, error) {
	c := probe.NewClient(false, netctl.ControlMark, 10*time.Second)
	ectx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ip, err := probe.PublicIP(ectx, c)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	a.state.ExternalIP = ip
	st := a.state
	a.mu.Unlock()
	_ = a.St.SaveState(st)
	return ip, nil
}

// waitInternet polls the physical uplink until it is reachable or max passes.
func (a *App) waitInternet(ctx context.Context, max time.Duration) bool {
	if a.InternetAvailable(ctx) {
		return true
	}
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if waitCtx(ctx, 3*time.Second) != nil {
			return false
		}
		if a.InternetAvailable(ctx) {
			return true
		}
	}
	return false
}

// InternetAvailable checks the physical uplink (bypassing the tunnel).
func (a *App) InternetAvailable(ctx context.Context) bool {
	c := probe.NewClient(true, netctl.ControlMark, 6*time.Second)
	hctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	code, err := probe.HTTPStatus(hctx, c, healthURL)
	return err == nil && code >= 200 && code < 400
}
