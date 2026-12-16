package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"lgvpn/internal/logx"
	"lgvpn/internal/netctl"
	"lgvpn/internal/store"
	"lgvpn/internal/version"
)

const (
	// githubRepo is the public repository that hosts releases. The TV has no
	// GitHub token: releases and their assets are public.
	githubRepo      = "rwarx/lg-vpn"
	githubLatestURL = "https://api.github.com/repos/" + githubRepo + "/releases/latest"
	githubAssetBase = "https://github.com/" + githubRepo + "/releases/download/"
	appID           = "com.lgvpn.app"
	updateCheckTTL  = 24 * time.Hour
	updateRetryTTL  = 30 * time.Minute
)

const (
	assetIPK  = "LG-VPN.ipk"
	assetSums = "SHA256SUMS"
	assetDaem = "lgvpnd"
	assetCfg  = "lgvpncfg"
	assetCtl  = "lgvpnctl"
	assetSup  = "lgvpn-supervisor"
	assetBoot = "init.d-lgvpn"
)

var (
	errAssetMissing = errors.New("файл отсутствует в релизе")
	validTagRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	HTMLURL     string    `json:"html_url"`
	Body        string    `json:"body"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []ghAsset `json:"assets"`
	Message     string    `json:"message"`
}

// sanitizeUpdate clears transient flags left over by a crash or power cut.
func sanitizeUpdate(u store.UpdateMeta) store.UpdateMeta {
	changed := false
	if u.Checking {
		u.Checking = false
		changed = true
	}
	if u.Installing {
		u.Installing = false
		changed = true
	}
	switch u.Status {
	case "downloading", "verifying", "installing":
		u.Status = "error"
		u.LastError = "обновление прервано перезапуском службы"
		u.Progress = ""
		changed = true
	}
	if changed {
		u.NextCheck = time.Now().UTC().Add(5 * time.Minute)
	}
	return u
}

func markedHTTPClient(timeout time.Duration) *http.Client {
	d := netctl.MarkedDialer(netctl.ControlMark, 15*time.Second)
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// mutateUpdate runs fn on the updater state under lock and persists it.
func (a *App) mutateUpdate(fn func(*store.UpdateMeta)) {
	a.updMu.Lock()
	if a.upd.Status == "" {
		a.upd.Status = "idle"
	}
	fn(&a.upd)
	snapshot := a.upd
	err := a.St.SaveUpdate(snapshot)
	a.updMu.Unlock()
	if err != nil {
		a.Log.Warnf("update.json: %v", err)
	}
}

func (a *App) updateState() store.UpdateMeta {
	a.updMu.Lock()
	defer a.updMu.Unlock()
	return a.upd
}

// currentVersion returns the effective installed version: a verified backend
// asset can be newer than the running process until the supervisor restarts
// it, and the UI/IPK part of the update may ship without a new daemon binary.
func (a *App) currentVersion() string {
	u := a.updateState()
	cur := version.Version
	if u.InstalledVersion != "" && semverGreater(u.InstalledVersion, cur) {
		cur = u.InstalledVersion
	}
	return cur
}

// UpdateView is the updater state exposed to the UI. It contains no secrets.
type UpdateView struct {
	CurrentVersion   string `json:"current_version"`
	LatestVersion    string `json:"latest_version,omitempty"`
	TagName          string `json:"tag_name,omitempty"`
	ReleaseURL       string `json:"release_url,omitempty"`
	Status           string `json:"status"`
	Available        bool   `json:"available"`
	Notes            string `json:"notes,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
	CheckedAt        string `json:"checked_at,omitempty"`
	NextCheck        string `json:"next_check,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	Progress         string `json:"progress,omitempty"`
	Checking         bool   `json:"checking"`
	Installing       bool   `json:"installing"`
	InstalledVersion string `json:"installed_version,omitempty"`
	InstalledAt      string `json:"installed_at,omitempty"`
	Repo             string `json:"repo"`
}

// UpdateStatus builds the UI view of the updater.
func (a *App) UpdateStatus() UpdateView {
	u := a.updateState()
	cur := a.currentVersion()
	status := u.Status
	if status == "" {
		status = "idle"
	}
	available := u.LatestVersion != "" && semverGreater(u.LatestVersion, cur)
	if u.Checking {
		status = "checking"
	}
	if u.Installing && status == "checking" {
		status = "installing"
	}
	return UpdateView{
		CurrentVersion:   cur,
		LatestVersion:    u.LatestVersion,
		TagName:          u.TagName,
		ReleaseURL:       u.ReleaseURL,
		Status:           status,
		Available:        available,
		Notes:            u.Notes,
		PublishedAt:      fmtTime(u.PublishedAt),
		CheckedAt:        fmtTime(u.CheckedAt),
		NextCheck:        fmtTime(u.NextCheck),
		LastError:        u.LastError,
		Progress:         u.Progress,
		Checking:         u.Checking,
		Installing:       u.Installing,
		InstalledVersion: u.InstalledVersion,
		InstalledAt:      fmtTime(u.InstalledAt),
		Repo:             githubRepo,
	}
}

// updateLoop checks GitHub Releases shortly after daemon start and then every
// 24 hours (or sooner after a failed check).
func (a *App) updateLoop(ctx context.Context) {
	t := time.NewTimer(20 * time.Second)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}

	for {
		u := a.updateState()
		due := u.NextCheck.IsZero() || !time.Now().Before(u.NextCheck)
		if due && !u.Installing {
			cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
			err := a.CheckForUpdates(cctx)
			cancel()
			if err != nil && ctx.Err() == nil {
				a.Log.Warnf("обновление: проверка не удалась: %s", logx.Redact(err.Error()))
			}
		}

		wait := time.Hour
		if nc := a.updateState().NextCheck; !nc.IsZero() {
			if d := time.Until(nc); d < wait {
				wait = d
			}
		}
		if wait < time.Minute {
			wait = time.Minute
		}
		tm := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			tm.Stop()
			return
		case <-tm.C:
		}
	}
}

// CheckForUpdates asks GitHub for the latest release and stores the result.
func (a *App) CheckForUpdates(ctx context.Context) error {
	a.updOpMu.Lock()
	defer a.updOpMu.Unlock()
	return a.checkForUpdatesLocked(ctx)
}

func (a *App) checkForUpdatesLocked(ctx context.Context) error {
	a.mutateUpdate(func(u *store.UpdateMeta) {
		u.Checking = true
	})
	a.Log.Infof("обновление: проверяю релизы %s", githubRepo)

	err := a.fetchLatestRelease(ctx)
	a.mutateUpdate(func(u *store.UpdateMeta) {
		u.Checking = false
		u.CheckedAt = time.Now().UTC()
		if err != nil {
			u.LastError = logx.Redact(err.Error())
			u.NextCheck = time.Now().UTC().Add(updateRetryTTL)
			if !u.Installing {
				u.Status = "error"
			}
		} else {
			u.LastError = ""
			u.NextCheck = time.Now().UTC().Add(updateCheckTTL)
		}
	})
	if err != nil {
		return err
	}
	return nil
}

func (a *App) fetchLatestRelease(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	client := markedHTTPClient(20 * time.Second)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, githubLatestURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "LG-VPN/"+version.Version)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub недоступен: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("ответ GitHub: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return errors.New("релизы на GitHub ещё не опубликованы")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return fmt.Errorf("ответ GitHub: %w", err)
	}
	tag := strings.TrimSpace(rel.TagName)
	latest := normalizeVersion(tag)
	if latest == "" || !validTagRe.MatchString(tag) {
		return errors.New("некорректный тег релиза")
	}
	cur := a.currentVersion()
	status := "up_to_date"
	if semverGreater(latest, cur) {
		status = "available"
	}
	releaseURL := strings.TrimSpace(rel.HTMLURL)
	if releaseURL != "" && !strings.HasPrefix(releaseURL, "https://github.com/") {
		releaseURL = ""
	}
	notes := strings.TrimSpace(rel.Body)
	if len(notes) > 4000 {
		notes = notes[:4000]
	}
	a.mutateUpdate(func(u *store.UpdateMeta) {
		if u.Installing {
			return
		}
		u.LatestVersion = latest
		u.TagName = tag
		u.ReleaseURL = releaseURL
		u.Notes = notes
		u.PublishedAt = rel.PublishedAt
		u.Status = status
	})
	a.Log.Infof("обновление: установлена %s, последняя %s (%s)", cur, latest, status)
	return nil
}

// InstallUpdate downloads, verifies and installs the latest release.
//
// Integrity is checked for every downloaded file before anything on the TV is
// changed. The IPK is installed through webOS appInstallService; the daemon
// and helper binaries are replaced atomically and the supervisor restarts
// the daemon, which reconnects the tunnel on its own.
func (a *App) InstallUpdate(ctx context.Context) error {
	a.updOpMu.Lock()
	defer a.updOpMu.Unlock()

	u := a.updateState()
	if u.TagName == "" || !semverGreater(u.LatestVersion, a.currentVersion()) {
		if err := a.checkForUpdatesLocked(ctx); err != nil {
			return err
		}
		u = a.updateState()
	}
	cur := a.currentVersion()
	if !semverGreater(u.LatestVersion, cur) {
		a.mutateUpdate(func(m *store.UpdateMeta) {
			m.Status = "up_to_date"
			m.Installing = false
			m.Progress = ""
			m.LastError = ""
			m.NextCheck = time.Now().UTC().Add(updateCheckTTL)
		})
		return nil
	}

	latest := u.LatestVersion
	tag := u.TagName
	if tag == "" {
		tag = "v" + latest
	}
	if !validTagRe.MatchString(tag) {
		return errors.New("некорректный тег релиза")
	}

	a.mutateUpdate(func(m *store.UpdateMeta) {
		m.Installing = true
		m.Checking = false
		m.TargetVersion = latest
		m.Status = "downloading"
		m.Progress = "загрузка обновления"
		m.LastError = ""
	})

	fail := func(err error) error {
		red := logx.Redact(err.Error())
		a.mutateUpdate(func(m *store.UpdateMeta) {
			m.Installing = false
			m.Status = "error"
			m.Progress = ""
			m.LastError = red
		})
		a.Log.Errorf("обновление: %s", red)
		return err
	}

	dir := a.St.UpdateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	cleanUpdateParts(dir)

	a.mutateUpdate(func(m *store.UpdateMeta) { m.Progress = "проверка контрольных сумм" })

	dlClient := markedHTTPClient(0)
	download := func(name string, max int64) (string, error) {
		assetURL := githubAssetBase + url.PathEscape(tag) + "/" + url.PathEscape(name)
		dctx, cancel := context.WithCancel(ctx)
		defer cancel()
		req, err := http.NewRequestWithContext(dctx, http.MethodGet, assetURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "LG-VPN/"+version.Version)
		req.Header.Set("Accept", "application/octet-stream")
		resp, err := dlClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return "", errAssetMissing
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("%s: HTTP %d", name, resp.StatusCode)
		}
		dst := filepath.Join(dir, name)
		part := dst + ".part"
		_ = os.Remove(part)
		f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return "", err
		}
		n, cerr := io.Copy(f, io.LimitReader(resp.Body, max+1))
		if cerr == nil {
			cerr = f.Sync()
		}
		closeErr := f.Close()
		if cerr == nil {
			cerr = closeErr
		}
		if cerr != nil {
			_ = os.Remove(part)
			return "", fmt.Errorf("%s: %w", name, cerr)
		}
		if n > max {
			_ = os.Remove(part)
			return "", fmt.Errorf("%s: файл больше допустимого размера", name)
		}
		if n == 0 {
			_ = os.Remove(part)
			return "", fmt.Errorf("%s: пустой файл", name)
		}
		if err := os.Rename(part, dst); err != nil {
			_ = os.Remove(part)
			return "", err
		}
		return dst, nil
	}

	sumsPath, err := download(assetSums, 64<<10)
	if err != nil {
		if errors.Is(err, errAssetMissing) {
			return fail(errors.New("в релизе нет файла SHA256SUMS"))
		}
		return fail(err)
	}
	ipkPath, err := download(assetIPK, 32<<20)
	if err != nil {
		return fail(err)
	}

	type pendingAsset struct {
		name string
		path string
	}
	var optional []pendingAsset
	for _, name := range []string{assetDaem, assetCfg, assetCtl, assetSup, assetBoot} {
		p, derr := download(name, 32<<20)
		if derr != nil {
			if errors.Is(derr, errAssetMissing) {
				continue
			}
			return fail(derr)
		}
		optional = append(optional, pendingAsset{name: name, path: p})
	}

	a.mutateUpdate(func(m *store.UpdateMeta) {
		m.Status = "verifying"
		m.Progress = "проверка подлинности файлов"
	})
	sumsRaw, err := os.ReadFile(sumsPath)
	if err != nil {
		return fail(err)
	}
	sums := parseSums(sumsRaw)
	if len(sums) == 0 {
		return fail(errors.New("SHA256SUMS пуст или имеет неверный формат"))
	}

	// Verify everything before touching the installed files.
	verify := func(name, path string) error {
		want, ok := sums[name]
		if !ok {
			return fmt.Errorf("в SHA256SUMS нет контрольной суммы для %s", name)
		}
		got, herr := sha256File(path)
		if herr != nil {
			return herr
		}
		if got != want {
			return fmt.Errorf("контрольная сумма %s не совпадает", name)
		}
		return nil
	}
	if err := verify(assetIPK, ipkPath); err != nil {
		return fail(err)
	}
	for _, oa := range optional {
		if err := verify(oa.name, oa.path); err != nil {
			return fail(err)
		}
	}

	a.mutateUpdate(func(m *store.UpdateMeta) {
		m.Status = "installing"
		m.Progress = "установка приложения"
	})
	if err := runLunaInstall(ctx, ipkPath); err != nil {
		return fail(err)
	}

	needRestart := false
	binDir := filepath.Join(a.BaseDir, "bin")
	for _, oa := range optional {
		a.mutateUpdate(func(m *store.UpdateMeta) {
			m.Progress = "обновление службы"
		})
		if oa.name == assetBoot {
			// Keep the boot hook in sync with the release, but only where
			// Homebrew exists; never overwrite another RootMyTV hook.
			if _, serr := os.Stat("/var/lib/webosbrew"); serr != nil {
				a.Log.Infof("обновление: /var/lib/webosbrew отсутствует, хук автозапуска не обновляется")
				continue
			}
			initd := "/var/lib/webosbrew/init.d"
			if err := os.MkdirAll(initd, 0o755); err != nil {
				a.Log.Warnf("обновление: каталог автозапуска: %v", err)
				continue
			}
			if err := installBootHook(oa.path, filepath.Join(initd, "lgvpn")); err != nil {
				a.Log.Warnf("обновление: хук автозапуска: %v", err)
			}
			continue
		}
		dst := filepath.Join(binDir, oa.name)
		if err := replaceBinary(oa.path, dst); err != nil {
			return fail(fmt.Errorf("%s: %w", oa.name, err))
		}
		if oa.name == assetDaem {
			needRestart = true
		}
	}

	a.mutateUpdate(func(m *store.UpdateMeta) {
		m.Installing = false
		m.Status = "installed"
		m.Progress = ""
		m.LastError = ""
		m.TargetVersion = ""
		m.InstalledVersion = latest
		m.InstalledAt = time.Now().UTC()
		m.LatestVersion = latest
		m.NextCheck = time.Now().UTC().Add(updateCheckTTL)
	})
	cleanUpdateParts(dir)
	a.Log.Infof("обновление: установлена версия %s (перезапуск службы: %v)", latest, needRestart)
	if needRestart {
		// Give the HTTP response time to reach the UI, then let the
		// supervisor start the new daemon binary.
		go terminateSelf()
	}
	return nil
}

func cleanUpdateParts(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".part") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// runLunaInstall asks webOS to install the IPK over the existing app and
// waits for the install service to report a terminal state.
//
// The verified IPK is staged in /tmp with world-readable permissions because
// appInstallService may run as an unprivileged user that cannot traverse the
// private state directory. The staged copy is removed afterwards.
func runLunaInstall(ctx context.Context, ipkPath string) error {
	data, err := os.ReadFile(ipkPath)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("пустой IPK")
	}
	staged, err := os.CreateTemp("/tmp", "lgvpn-update-*.ipk")
	if err != nil {
		return err
	}
	stagedPath := staged.Name()
	defer os.Remove(stagedPath)
	if _, err := staged.Write(data); err != nil {
		staged.Close()
		return err
	}
	if err := staged.Chmod(0o644); err != nil {
		staged.Close()
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}

	payload, err := json.Marshal(map[string]any{
		"id":        appID,
		"ipkUrl":    stagedPath,
		"subscribe": true,
	})
	if err != nil {
		return err
	}
	luna := "/usr/bin/luna-send-pub"
	if _, serr := os.Stat(luna); serr != nil {
		luna = "luna-send-pub"
	}
	lctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	cmd := exec.CommandContext(lctx, luna, "-i", "-w", "60000",
		"luna://com.webos.appInstallService/dev/install", string(payload))
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	runErr := cmd.Run()
	out := buf.String()

	installed := false
	failMsg := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev struct {
			StatusValue int `json:"statusValue"`
			Details     struct {
				State string `json:"state"`
			} `json:"details"`
			ErrorText string `json:"errorText"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		st := strings.ToLower(ev.Details.State)
		if st == "installed" {
			installed = true
		}
		if strings.Contains(st, "fail") || strings.Contains(st, "error") || strings.Contains(st, "reject") {
			failMsg = ev.Details.State
		}
		if ev.ErrorText != "" {
			failMsg = ev.ErrorText
		}
	}
	if installed {
		return nil
	}
	if lctx.Err() != nil {
		return errors.New("служба установки приложений не ответила вовремя")
	}
	if failMsg != "" {
		return fmt.Errorf("установка IPK отклонена: %s", logx.Redact(failMsg))
	}
	if runErr != nil {
		msg := strings.TrimSpace(out)
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		if msg != "" {
			return fmt.Errorf("установка IPK: %v: %s", runErr, logx.Redact(msg))
		}
		return fmt.Errorf("установка IPK: %v", runErr)
	}
	return errors.New("служба установки приложений не подтвердила установку")
}

// replaceBinary atomically swaps dst with the verified src file, keeping the
// previous file as <dst>.prev for manual recovery.
func replaceBinary(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("пустой файл")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	prev := dst + ".prev"
	_ = os.Remove(prev)
	hadOld := false
	if _, serr := os.Stat(dst); serr == nil {
		if err := os.Rename(dst, prev); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		hadOld = true
	}
	if err := os.Rename(tmp, dst); err != nil {
		if hadOld {
			_ = os.Rename(prev, dst)
		}
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// installBootHook atomically replaces a run-parts boot hook. Unlike
// replaceBinary it leaves no <name>.prev copy next to the hook: run-parts
// would execute every executable file in init.d, including the backup.
func installBootHook(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("пустой файл")
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".lgvpn-boot-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o755); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// parseSums parses a standard SHA256SUMS file ("<hex>  <name>" or "<hex> *<name>").
func parseSums(b []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		if len(hash) != 64 {
			continue
		}
		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if name == "" || name == "." || name == string(filepath.Separator) {
			continue
		}
		out[name] = hash
	}
	return out
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func normalizeVersion(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	return s
}

func parseSemver(s string) [3]int {
	s = normalizeVersion(s)
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	var v [3]int
	parts := strings.Split(s, ".")
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(strings.TrimSpace(parts[i]))
		if err != nil || n < 0 {
			n = 0
		}
		v[i] = n
	}
	return v
}

// semverGreater reports whether version a is newer than b.
func semverGreater(a, b string) bool {
	va, vb := parseSemver(a), parseSemver(b)
	for i := 0; i < 3; i++ {
		if va[i] != vb[i] {
			return va[i] > vb[i]
		}
	}
	return false
}
