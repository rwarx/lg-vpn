package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"lgvpn/internal/logx"
)

// DefaultBinary is where the installer puts the VPN engine.
const DefaultBinary = "/var/lib/lgvpn/bin/sing-box"

// Manager supervises the sing-box process.
type Manager struct {
	Binary  string
	Dir     string // state dir (pid file + logs)
	LogPath string
	Log     *logx.Logger

	mu      sync.Mutex
	cmd     *exec.Cmd
	pid     int
	started time.Time
	cfgPath string
}

// New creates an engine manager.
func New(binary, dir, logPath string, log *logx.Logger) *Manager {
	if binary == "" {
		binary = DefaultBinary
	}
	return &Manager{Binary: binary, Dir: dir, LogPath: logPath, Log: log}
}

func (m *Manager) pidPath() string { return filepath.Join(m.Dir, "engine.pid") }

// Check validates a generated configuration with the engine itself.
func (m *Manager) Check(ctx context.Context, cfgPath string) error {
	c := exec.CommandContext(ctx, m.Binary, "check", "-c", cfgPath)
	out, err := c.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 600 {
			msg = msg[:600]
		}
		return fmt.Errorf("engine check: %s", logx.Redact(msg))
	}
	return nil
}

// Version returns the engine version string.
func (m *Manager) Version(ctx context.Context) string {
	c := exec.CommandContext(ctx, m.Binary, "version")
	out, err := c.Output()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	if sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		// "sing-box version 1.14.9-lgvpn" → "1.14.9-lgvpn"
		if f := strings.Fields(line); len(f) >= 3 && strings.EqualFold(f[0], "sing-box") && strings.EqualFold(f[1], "version") {
			return f[2]
		}
		return line
	}
	return ""
}

// PID returns the supervised PID (0 when stopped).
func (m *Manager) PID() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pid
}

// Uptime is how long the current engine instance has been running.
func (m *Manager) Uptime() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pid == 0 {
		return 0
	}
	return time.Since(m.started)
}

// Running reports whether the engine process is alive.
func (m *Manager) Running() bool {
	m.mu.Lock()
	pid := m.pid
	m.mu.Unlock()
	if pid == 0 {
		return false
	}
	if processAlive(pid) {
		return true
	}
	m.mu.Lock()
	m.pid = 0
	m.mu.Unlock()
	return false
}

// Start launches the engine with the given configuration.
func (m *Manager) Start(ctx context.Context, cfgPath string) error {
	if m.Running() {
		return fmt.Errorf("engine уже запущен")
	}
	if _, err := os.Stat(m.Binary); err != nil {
		return fmt.Errorf("движок не найден: %s", m.Binary)
	}
	// Keep the engine log bounded: sing-box has no rotation of its own.
	if fi, err := os.Stat(m.LogPath); err == nil && fi.Size() > 1<<20 {
		_ = os.Rename(m.LogPath, m.LogPath+".1")
	}
	logf, err := os.OpenFile(m.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(m.Binary, "run", "-c", cfgPath)
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.Dir = m.Dir
	cmd.SysProcAttr = detachedAttr()
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	m.mu.Lock()
	m.cmd = cmd
	m.pid = cmd.Process.Pid
	m.started = time.Now()
	m.cfgPath = cfgPath
	m.mu.Unlock()

	_ = os.WriteFile(m.pidPath(), []byte(fmt.Sprintf("%d\n%s\n", cmd.Process.Pid, cfgPath)), 0o600)
	if m.Log != nil {
		m.Log.Infof("engine: запущен pid=%d", cmd.Process.Pid)
	}
	// Reap the child when it exits so we never leak a zombie.
	go func() {
		_ = cmd.Wait()
		logf.Close()
		m.mu.Lock()
		if m.pid == cmd.Process.Pid {
			m.pid = 0
		}
		m.cmd = nil
		m.mu.Unlock()
		_ = os.Remove(m.pidPath())
	}()
	return nil
}

// WaitTun waits until the kernel exposes the tun interface.
func (m *Manager) WaitTun(ctx context.Context, name string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/sys/class/net/" + name); err == nil {
			return nil
		}
		if !m.Running() {
			return errors.New("движок завершился до создания tun")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(120 * time.Millisecond):
		}
	}
	return fmt.Errorf("интерфейс %s не появился за %s", name, timeout)
}

// Stop terminates the engine gracefully.
func (m *Manager) Stop(ctx context.Context) error {
	m.mu.Lock()
	pid := m.pid
	m.mu.Unlock()
	if pid == 0 {
		pid = m.readPIDFile()
	}
	if pid == 0 {
		_ = os.Remove(m.pidPath())
		return nil
	}
	terminate(pid)
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			m.clearPID()
			if m.Log != nil {
				m.Log.Infof("engine: остановлен pid=%d", pid)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			kill(pid)
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	kill(pid)
	time.Sleep(150 * time.Millisecond)
	m.clearPID()
	if m.Log != nil {
		m.Log.Warnf("engine: принудительно завершён pid=%d", pid)
	}
	return nil
}

func (m *Manager) clearPID() {
	m.mu.Lock()
	m.pid = 0
	m.mu.Unlock()
	_ = os.Remove(m.pidPath())
}

func (m *Manager) readPIDFile() int {
	b, err := os.ReadFile(m.pidPath())
	if err != nil {
		return 0
	}
	line := strings.SplitN(strings.TrimSpace(string(b)), "\n", 2)[0]
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || pid <= 0 {
		return 0
	}
	if !processAlive(pid) {
		_ = os.Remove(m.pidPath())
		return 0
	}
	return pid
}

// Adopt attaches to an engine started by a previous daemon instance.
func (m *Manager) Adopt() bool {
	pid := m.readPIDFile()
	if pid == 0 {
		return false
	}
	if !processMatches(pid, "sing-box") {
		_ = os.Remove(m.pidPath())
		return false
	}
	m.mu.Lock()
	m.pid = pid
	m.started = time.Now()
	m.mu.Unlock()
	if m.Log != nil {
		m.Log.Infof("engine: подключён к работающему процессу pid=%d", pid)
	}
	return true
}

// KillAll terminates a possibly orphaned engine (used by -stop).
func KillAll(dir string) {
	m := &Manager{Dir: dir}
	if pid := m.readPIDFile(); pid != 0 {
		terminate(pid)
		for i := 0; i < 40; i++ {
			if !processAlive(pid) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		kill(pid)
	}
	_ = os.Remove(filepath.Join(dir, "engine.pid"))
}

// LogTail returns the last lines of the engine log.
func (m *Manager) LogTail(n int) []string {
	lines, err := logx.Tail(m.LogPath, n)
	if err != nil {
		return nil
	}
	return lines
}
