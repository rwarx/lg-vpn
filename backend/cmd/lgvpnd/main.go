// Command lgvpnd is the LG VPN background service.
//
// It is started by the Homebrew Channel boot hook (/var/lib/webosbrew/init.d)
// through a supervisor shell loop, never by the UI process. The UI only talks
// to it over the loopback HTTP API.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lgvpn/internal/api"
	"lgvpn/internal/app"
	"lgvpn/internal/engine"
	"lgvpn/internal/logx"
	"lgvpn/internal/netctl"
	"lgvpn/internal/pairing"
	"lgvpn/internal/store"
	"lgvpn/internal/version"
)

func main() {
	var (
		dir      = flag.String("dir", envOr("LGVPN_DIR", "/var/lib/lgvpn"), "state directory")
		listen   = flag.String("listen", envOr("LGVPN_LISTEN", "127.0.0.1:8787"), "API listen address")
		runFlag  = flag.Bool("run", false, "run the daemon in the foreground (used by the supervisor)")
		startFlg = flag.Bool("start", false, "start the supervisor in the background")
		stopFlg  = flag.Bool("stop", false, "stop the service and restore networking")
		statFlg  = flag.Bool("status", false, "print the current status as JSON")
		rollFlg  = flag.Bool("rollback", false, "restore the original network configuration")
		versFlg  = flag.Bool("version", false, "print version information")
		noAPI    = flag.Bool("no-api", false, "do not start the local API (debug)")
	)
	flag.Parse()

	switch {
	case *versFlg:
		fmt.Printf("lgvpnd %s (engine %s %s, api %d)\n", version.BackendVersion, version.EngineName, version.EngineVersion, version.APIVersion)
		return
	case *statFlg:
		printStatus(*dir, *listen)
		return
	case *rollFlg:
		os.Exit(doRollback(*dir))
	case *stopFlg:
		os.Exit(doStop(*dir))
	case *startFlg:
		os.Exit(doStart(*dir))
	}
	_ = runFlag
	os.Exit(runDaemon(*dir, *listen, *noAPI))
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func runDaemon(dir, listen string, noAPI bool) int {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "не удалось создать %s: %v\n", dir, err)
		return 1
	}
	unlock, err := acquireLock(filepath.Join(dir, "lgvpnd.lock"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "служба уже запущена: %v\n", err)
		return 0
	}
	defer unlock()

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "предупреждение: служба запущена без root, маршрутизация измениться не сможет")
	}

	a, err := app.New(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "инициализация: %v\n", err)
		return 1
	}
	token, err := a.St.Token()
	if err != nil {
		fmt.Fprintf(os.Stderr, "токен IPC: %v\n", err)
		return 1
	}

	_ = os.WriteFile(filepath.Join(dir, "lgvpnd.pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	defer os.Remove(filepath.Join(dir, "lgvpnd.pid"))

	pm := pairing.New(func(ctx context.Context, raw string) error {
		return a.ImportSubscription(ctx, raw)
	}, a.Log, pairing.Options{})
	defer pm.Close()

	var srv *api.Server
	if !noAPI {
		srv = api.New(a, token, listen, a.Log)
		srv.Pairing = pm
		if err := srv.Start(); err != nil {
			a.Log.Errorf("api: %v", err)
			fmt.Fprintf(os.Stderr, "не удалось открыть %s: %v\n", listen, err)
			return 1
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = a.Run(ctx)
		close(done)
	}()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, signalList()...)
	select {
	case s := <-sig:
		a.Log.Infof("получен сигнал %v, завершаюсь", s)
	case <-done:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(25 * time.Second):
		a.Log.Warnf("таймаут graceful shutdown")
	}
	if srv != nil {
		sctx, c := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(sctx)
		c()
	}
	return 0
}

// doRollback restores networking without needing the daemon (used by rollback.sh).
func doRollback(dir string) int {
	log, err := logx.New(filepath.Join(dir, "logs", "rollback.log"), "info", 256<<10)
	if err != nil {
		fmt.Fprintf(os.Stderr, "лог: %v\n", err)
		return 1
	}
	defer log.Close()
	m := netctl.New(dir, log)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !m.HasSnapshot() {
		fmt.Println("журнал маршрутизации не найден: откат не требуется")
		return 0
	}
	engine.KillAll(dir)
	if err := m.Restore(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "откат: %v\n", err)
		return 1
	}
	if err := m.ClearSnapshot(); err != nil {
		fmt.Fprintf(os.Stderr, "журнал: %v\n", err)
	}
	fmt.Println("сетевая конфигурация восстановлена")
	return 0
}

// doStop stops the supervisor, the daemon and the engine, then restores routing.
func doStop(dir string) int {
	_ = os.WriteFile(filepath.Join(dir, "stop"), []byte("1\n"), 0o600)
	defer os.Remove(filepath.Join(dir, "stop"))

	supervisorPID := readPID(filepath.Join(dir, "supervisor.pid"))
	if pidHasCmdline(supervisorPID, "lgvpn-supervisor") {
		terminatePID(supervisorPID)
		fmt.Printf("супервизор остановлен (pid %d)\n", supervisorPID)
	}
	daemonPID := readPID(filepath.Join(dir, "lgvpnd.pid"))
	if pidHasCmdline(daemonPID, "lgvpnd") {
		terminatePID(daemonPID)
		waitGone(daemonPID, 12*time.Second)
		if alivePID(daemonPID) {
			killPID(daemonPID)
		}
	}
	_ = os.Remove(filepath.Join(dir, "lgvpnd.pid"))
	engine.KillAll(dir)

	log, _ := logx.New(filepath.Join(dir, "logs", "rollback.log"), "info", 256<<10)
	m := netctl.New(dir, log)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if m.HasSnapshot() {
		if err := m.Restore(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "откат маршрутизации: %v\n", err)
			return 1
		}
		_ = m.ClearSnapshot()
		fmt.Println("маршрутизация восстановлена")
	}
	if log != nil {
		log.Close()
	}
	fmt.Println("служба остановлена")
	return 0
}

// doStart launches the supervisor loop detached from the caller.
func doStart(dir string) int {
	if pidHasCmdline(readPID(filepath.Join(dir, "lgvpnd.pid")), "lgvpnd") {
		fmt.Println("служба уже работает")
		return 0
	}
	// A live supervisor may be between daemon restarts. Give it time to
	// bring lgvpnd up instead of spawning a competing supervisor.
	if pidHasCmdline(readPID(filepath.Join(dir, "supervisor.pid")), "lgvpn-supervisor") {
		for i := 0; i < 30; i++ {
			if pidHasCmdline(readPID(filepath.Join(dir, "lgvpnd.pid")), "lgvpnd") {
				fmt.Println("служба уже работает")
				return 0
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	script := filepath.Join(dir, "bin", "lgvpn-supervisor")
	if _, err := os.Stat(script); err != nil {
		fmt.Fprintf(os.Stderr, "не найден супервизор %s\n", script)
		return 1
	}
	_ = os.Remove(filepath.Join(dir, "stop"))
	if err := startDetached("/bin/sh", script); err != nil {
		fmt.Fprintf(os.Stderr, "запуск: %v\n", err)
		return 1
	}
	for i := 0; i < 40; i++ {
		if pidHasCmdline(readPID(filepath.Join(dir, "lgvpnd.pid")), "lgvpnd") {
			fmt.Println("служба запущена")
			return 0
		}
		time.Sleep(150 * time.Millisecond)
	}
	fmt.Println("супервизор запущен, ожидаю появления службы")
	return 0
}

func printStatus(dir, listen string) {
	token := ""
	if b, err := os.ReadFile(filepath.Join(dir, "ipc.token")); err == nil {
		token = strings.TrimSpace(string(b))
	}
	if token != "" {
		url := fmt.Sprintf("http://%s/api/status?token=%s", listen, token)
		cl := &http.Client{Timeout: 5 * time.Second}
		if resp, err := cl.Get(url); err == nil {
			defer resp.Body.Close()
			var raw json.RawMessage
			dec := json.NewDecoder(resp.Body)
			if err := dec.Decode(&raw); err == nil {
				var pretty map[string]any
				if json.Unmarshal(raw, &pretty) == nil {
					b, _ := json.MarshalIndent(pretty, "", "  ")
					fmt.Println(string(b))
					return
				}
			}
		}
	}
	// Fallback: offline status from disk.
	st := store.New(dir)
	state, _ := st.LoadState()
	meta := st.LoadMeta()
	out := map[string]any{
		"ok":           false,
		"service":      "stopped",
		"vpn":          state.VPN,
		"node_count":   meta.NodeCount,
		"last_refresh": meta.LastSuccess,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func readPID(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0]))
	if err != nil {
		return 0
	}
	return pid
}

func waitGone(pid int, d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !alivePID(pid) {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}
