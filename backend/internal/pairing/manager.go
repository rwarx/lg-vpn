// Package pairing implements a one-time phone pairing session for importing a
// subscription URL. The temporary HTTP server listens only on the TV's LAN
// address, serves a single embedded page, and shuts down as soon as the
// session finishes, expires or is cancelled. Secrets (token, encryption key)
// live only in memory and only inside the URL fragment of the QR code.
package pairing

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"lgvpn/internal/logx"
	"lgvpn/internal/sub"
)

const (
	statusPending   = "pending"
	statusImporting = "importing"
	statusSuccess   = "success"
	statusError     = "error"
	statusCancelled = "cancelled"
	statusExpired   = "expired"
	defaultTTL      = 120 * time.Second
	defaultAttempts = 10
	maxSubmitBytes  = 8 << 10
	importTimeout   = 240 * time.Second
	maxURLLength    = 2048
	shutdownTimeout = 2 * time.Second
	pageContentType = "text/html; charset=utf-8"
	cssContentType  = "text/css; charset=utf-8"
	jsContentType   = "application/javascript; charset=utf-8"
	cspHeader       = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

//go:embed web/page.html
var pageHTML string

//go:embed web/page.css
var pageCSS string

//go:embed web/page.js
var pageJS string

//go:embed web/crypto.js
var cryptoJS string

// Importer is the existing transactional subscription import pipeline.
type Importer func(ctx context.Context, rawURL string) error

// Options tunes the pairing manager. Zero values select production defaults.
type Options struct {
	TTL         time.Duration
	MaxAttempts int
	// LanIP overrides LAN address discovery (tests).
	LanIP func() (string, error)
	// Listen overrides the listener for tests; production binds the LAN IP.
	Listen func(network, addr string) (net.Listener, error)
	// Now overrides the clock (tests).
	Now func() time.Time
}

// View is the non-secret description of a pairing session for the local UI.
// URL (with the one-time secrets in its fragment) is only included in the
// response to a TV-side start request and never logged or persisted.
type View struct {
	Active       bool      `json:"active"`
	ID           string    `json:"id,omitempty"`
	Status       string    `json:"status,omitempty"`
	Error        string    `json:"error,omitempty"`
	URL          string    `json:"url,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	ExpiresInSec int       `json:"expires_in_sec"`
	TTL          int       `json:"ttl_sec"`
}

type session struct {
	id        string
	token     string
	key       []byte
	qrURL     string
	createdAt time.Time
	expiresAt time.Time
	status    string
	errMsg    string
	attempts  int
	srv       *http.Server
	ln        net.Listener
	timer     *time.Timer
	closeOnce sync.Once
}

func (s *session) closeServer() {
	s.closeOnce.Do(func() {
		if s.srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			_ = s.srv.Shutdown(ctx)
			cancel()
			_ = s.srv.Close()
		}
		if s.ln != nil {
			_ = s.ln.Close()
		}
	})
}

// Manager owns the single pairing session and its temporary server.
type Manager struct {
	mu          sync.Mutex
	importer    Importer
	log         *logx.Logger
	ttl         time.Duration
	maxAttempts int
	lanIP       func() (string, error)
	listen      func(network, addr string) (net.Listener, error)
	now         func() time.Time
	cur         *session
}

// New creates a pairing manager.
func New(importer Importer, log *logx.Logger, opts Options) *Manager {
	m := &Manager{
		importer:    importer,
		log:         log,
		ttl:         opts.TTL,
		maxAttempts: opts.MaxAttempts,
		lanIP:       opts.LanIP,
		listen:      opts.Listen,
		now:         opts.Now,
	}
	if m.listen == nil {
		m.listen = net.Listen
	}
	if m.ttl <= 0 {
		m.ttl = defaultTTL
	}
	if m.maxAttempts <= 0 {
		m.maxAttempts = defaultAttempts
	}
	if m.lanIP == nil {
		m.lanIP = DiscoverLANIP
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m
}

// Start opens the pairing session, or returns the existing active session
// when force is false. With force=true the old session is cancelled and
// destroyed before a new one is created. Only one session can be active.
func (m *Manager) Start(force bool) (View, error) {
	m.mu.Lock()
	if m.cur != nil && m.isActiveLocked(m.cur) {
		if !force {
			v := m.viewLocked(m.cur, true)
			m.mu.Unlock()
			return v, nil
		}
		old := m.cur
		m.terminateLocked(old, statusCancelled, "")
		// Close asynchronously: the old session may have an import handler
		// in flight that needs the manager lock to finish.
		go old.closeServer()
	}

	lan, err := m.lanIP()
	if err != nil || lan == "" {
		m.mu.Unlock()
		if err == nil {
			err = errors.New("не удалось определить адрес телевизора в локальной сети")
		}
		return View{}, err
	}
	ip := net.ParseIP(lan)
	if ip == nil || ip.To4() == nil {
		m.mu.Unlock()
		return View{}, errors.New("некорректный локальный адрес телевизора")
	}
	ln, err := m.listen("tcp4", net.JoinHostPort(lan, "0"))
	if err != nil {
		m.mu.Unlock()
		return View{}, errors.New("не удалось открыть временный порт для импорта с телефона")
	}
	port := ln.Addr().(*net.TCPAddr).Port

	sid, err := randomToken(16)
	if err != nil {
		_ = ln.Close()
		m.mu.Unlock()
		return View{}, err
	}
	token, err := randomToken(32)
	if err != nil {
		_ = ln.Close()
		m.mu.Unlock()
		return View{}, err
	}
	key, err := randomBytes(32)
	if err != nil {
		_ = ln.Close()
		m.mu.Unlock()
		return View{}, err
	}
	keyStr := base64.RawURLEncoding.EncodeToString(key)
	now := m.now()
	s := &session{
		id:        sid,
		token:     token,
		key:       key,
		createdAt: now,
		expiresAt: now.Add(m.ttl),
		status:    statusPending,
		ln:        ln,
	}
	s.qrURL = "http://" + net.JoinHostPort(lan, strconv.Itoa(port)) + "/p/" + sid + "#t=" + token + "&k=" + keyStr
	s.srv = &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serveSession(s, w, r) }),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      importTimeout + 15*time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	m.cur = s
	m.mu.Unlock()

	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.log.Warnf("pairing: временный сервер остановлен: %v", err)
		}
	}()
	// A previous terminal timer (if any) is cleared by terminateLocked; the
	// timer belongs to this new session only.
	m.mu.Lock()
	if m.cur == s {
		s.timer = time.AfterFunc(m.ttl, func() { m.expire(s) })
	}
	m.mu.Unlock()

	m.log.Infof("pairing: сессия открыта (TTL %d с)", int(m.ttl/time.Second))
	m.mu.Lock()
	v := m.viewLocked(s, true)
	m.mu.Unlock()
	return v, nil
}

func (m *Manager) isActiveLocked(s *session) bool {
	return s.status == statusPending || s.status == statusImporting
}

func (m *Manager) viewLocked(s *session, withURL bool) View {
	if s == nil {
		return View{TTL: int(m.ttl / time.Second)}
	}
	v := View{
		Active:    m.isActiveLocked(s),
		ID:        s.id,
		Status:    s.status,
		Error:     s.errMsg,
		ExpiresAt: s.expiresAt,
		TTL:       int(m.ttl / time.Second),
	}
	if rem := int(s.expiresAt.Sub(m.now()).Seconds() + 0.999); rem > 0 && v.Active {
		v.ExpiresInSec = rem
	}
	if withURL && m.isActiveLocked(s) && s.qrURL != "" {
		v.URL = s.qrURL
	}
	return v
}

// Status returns the current or last session without the one-time URL.
func (m *Manager) Status() View {
	m.mu.Lock()
	s := m.cur
	if s == nil {
		m.mu.Unlock()
		return View{TTL: int(m.ttl / time.Second)}
	}
	expired := false
	if s.status == statusPending && !m.now().Before(s.expiresAt) {
		m.terminateLocked(s, statusExpired, "")
		expired = true
	}
	v := m.viewLocked(s, false)
	m.mu.Unlock()
	if expired {
		s.closeServer()
		m.log.Infof("pairing: срок действия сессии истёк")
	}
	return v
}

// Cancel closes the active session on the TV side and destroys its secrets.
func (m *Manager) Cancel() error {
	m.mu.Lock()
	s := m.cur
	if s == nil || !m.isActiveLocked(s) {
		m.mu.Unlock()
		return errors.New("нет активной сессии импорта")
	}
	m.terminateLocked(s, statusCancelled, "")
	m.mu.Unlock()
	s.closeServer()
	m.log.Infof("pairing: сессия отменена")
	return nil
}

// Close cancels any active session (daemon shutdown).
func (m *Manager) Close() {
	m.mu.Lock()
	s := m.cur
	if s != nil && m.isActiveLocked(s) {
		m.terminateLocked(s, statusCancelled, "")
	}
	m.mu.Unlock()
	if s != nil {
		s.closeServer()
	}
}

func (m *Manager) expire(s *session) {
	m.mu.Lock()
	if m.cur != s || s.status != statusPending {
		m.mu.Unlock()
		return
	}
	if rem := s.expiresAt.Sub(m.now()); rem > 5*time.Millisecond {
		s.timer = time.AfterFunc(rem, func() { m.expire(s) })
		m.mu.Unlock()
		return
	}
	m.terminateLocked(s, statusExpired, "")
	m.mu.Unlock()
	s.closeServer()
	m.log.Infof("pairing: срок действия сессии истёк")
}

// terminateLocked marks the session terminal and destroys all secrets. The
// caller closes the HTTP server outside the lock.
func (m *Manager) terminateLocked(s *session, status, errMsg string) {
	s.status = status
	s.errMsg = errMsg
	s.token = ""
	s.qrURL = ""
	for i := range s.key {
		s.key[i] = 0
	}
	s.key = nil
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

func (m *Manager) failedAttemptLocked(s *session) bool {
	s.attempts++
	if s.attempts >= m.maxAttempts {
		m.terminateLocked(s, statusError, "превышено число попыток — создайте новый код на телевизоре")
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Restricted temporary HTTP server
// ---------------------------------------------------------------------------

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", cspHeader)
}

func writePairJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func pairFail(w http.ResponseWriter, code int, msg string) {
	writePairJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func writeText(w http.ResponseWriter, code int, ct, body string) {
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

func (m *Manager) serveSession(s *session, w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	path := r.URL.Path
	if !strings.HasPrefix(path, "/p/") {
		writeText(w, http.StatusNotFound, "text/plain; charset=utf-8", "not found")
		return
	}
	rest := strings.TrimPrefix(path, "/p/")
	gotSID := rest
	action := ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		gotSID = rest[:i]
		action = rest[i:]
	}
	if !secureEqual(gotSID, s.id) {
		writeText(w, http.StatusNotFound, "text/plain; charset=utf-8", "not found")
		return
	}
	switch action {
	case "", "/":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeText(w, http.StatusMethodNotAllowed, "text/plain; charset=utf-8", "method not allowed")
			return
		}
		base := "/p/" + s.id
		page := strings.ReplaceAll(pageHTML, "{{BASE}}", base)
		writeText(w, http.StatusOK, pageContentType, page)
	case "/p.css":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeText(w, http.StatusMethodNotAllowed, "text/plain; charset=utf-8", "method not allowed")
			return
		}
		writeText(w, http.StatusOK, cssContentType, pageCSS)
	case "/p.js":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeText(w, http.StatusMethodNotAllowed, "text/plain; charset=utf-8", "method not allowed")
			return
		}
		writeText(w, http.StatusOK, jsContentType, pageJS)
	case "/crypto.js":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeText(w, http.StatusMethodNotAllowed, "text/plain; charset=utf-8", "method not allowed")
			return
		}
		writeText(w, http.StatusOK, jsContentType, cryptoJS)
	case "/submit":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeText(w, http.StatusMethodNotAllowed, "text/plain; charset=utf-8", "method not allowed")
			return
		}
		m.handleSubmit(s, w, r)
	default:
		writeText(w, http.StatusNotFound, "text/plain; charset=utf-8", "not found")
	}
}

func (m *Manager) handleSubmit(s *session, w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSubmitBytes)
	defer r.Body.Close()
	var body struct {
		IV   string `json:"iv"`
		Data string `json:"data"`
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&body); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			pairFail(w, http.StatusRequestEntityTooLarge, "запрос слишком большой")
			return
		}
		pairFail(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	token := r.Header.Get("X-Pair-Token")

	m.mu.Lock()
	if m.cur != s {
		m.mu.Unlock()
		pairFail(w, http.StatusGone, "сессия закрыта")
		return
	}
	if s.status == statusPending && !m.now().Before(s.expiresAt) {
		m.terminateLocked(s, statusExpired, "")
		m.mu.Unlock()
		go s.closeServer()
		m.log.Infof("pairing: срок действия сессии истёк")
		pairFail(w, http.StatusGone, "срок действия кода истёк — создайте новый код на телевизоре")
		return
	}
	if s.status == statusImporting {
		m.mu.Unlock()
		pairFail(w, http.StatusConflict, "запрос уже отправлен")
		return
	}
	if s.status != statusPending {
		m.mu.Unlock()
		pairFail(w, http.StatusGone, "сессия закрыта — создайте новый код на телевизоре")
		return
	}
	if !secureEqual(token, s.token) {
		terminal := m.failedAttemptLocked(s)
		m.mu.Unlock()
		if terminal {
			go s.closeServer()
			m.log.Warnf("pairing: превышено число неудачных попыток")
		}
		pairFail(w, http.StatusForbidden, "неверный код сессии")
		return
	}

	iv, errIV := base64.RawURLEncoding.DecodeString(body.IV)
	sealed, errData := base64.RawURLEncoding.DecodeString(body.Data)
	var plain []byte
	decryptOK := errIV == nil && errData == nil && len(iv) == 12 && len(sealed) >= 16
	if decryptOK {
		block, err := aes.NewCipher(s.key)
		if err == nil {
			gcm, gerr := cipher.NewGCM(block)
			if gerr == nil {
				var oerr error
				plain, oerr = gcm.Open(nil, iv, sealed, []byte(s.id))
				decryptOK = oerr == nil
			} else {
				decryptOK = false
			}
		} else {
			decryptOK = false
		}
	}
	if !decryptOK {
		terminal := m.failedAttemptLocked(s)
		m.mu.Unlock()
		if terminal {
			go s.closeServer()
			m.log.Warnf("pairing: превышено число неудачных попыток")
		}
		pairFail(w, http.StatusBadRequest, "не удалось расшифровать данные")
		return
	}
	m.mu.Unlock()

	rawURL, verr := validateImportURL(string(plain))
	if verr != nil {
		// Invalid input is a user error, not an attack: keep the session open
		// so the user can correct the URL until the TTL expires.
		pairFail(w, http.StatusBadRequest, verr.Error())
		return
	}

	m.mu.Lock()
	if m.cur != s || s.status != statusPending {
		m.mu.Unlock()
		pairFail(w, http.StatusGone, "сессия закрыта")
		return
	}
	s.status = statusImporting
	m.mu.Unlock()
	m.log.Infof("pairing: получена зашифрованная ссылка, запускаю проверку подписки")

	ctx, cancel := context.WithTimeout(context.Background(), importTimeout)
	importErr := m.importer(ctx, rawURL)
	cancel()

	if importErr != nil {
		msg := redactImportError(importErr, rawURL)
		m.mu.Lock()
		if m.cur == s && s.status == statusImporting {
			m.terminateLocked(s, statusError, msg)
		}
		m.mu.Unlock()
		m.log.Warnf("pairing: импорт подписки не удался: %s", msg)
		pairFail(w, http.StatusBadGateway, msg)
	} else {
		m.mu.Lock()
		if m.cur == s && s.status == statusImporting {
			m.terminateLocked(s, statusSuccess, "")
		}
		m.mu.Unlock()
		m.log.Infof("pairing: подписка импортирована с телефона")
		writePairJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
	go s.closeServer()
}

// secureEqual compares two secrets in constant time regardless of length.
func secureEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func validateImportURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("ссылка пуста")
	}
	if len(raw) > maxURLLength {
		return "", errors.New("ссылка слишком длинная")
	}
	if strings.IndexFunc(raw, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", errors.New("ссылка содержит недопустимые символы")
	}
	if err := sub.ValidateURL(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func redactImportError(err error, rawURL string) string {
	msg := err.Error()
	if rawURL != "" {
		msg = strings.ReplaceAll(msg, rawURL, "<скрыто>")
	}
	msg = logx.Redact(msg)
	if strings.TrimSpace(msg) == "" {
		msg = "не удалось импортировать подписку"
	}
	if len(msg) > 400 {
		msg = msg[:400]
	}
	return msg
}

// ---------------------------------------------------------------------------
// LAN address discovery
// ---------------------------------------------------------------------------

type ifaceAddr struct {
	name string
	ip   string
}

func skipInterface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"lo", "tun", "tap", "wg", "tailscale", "docker", "veth", "virbr", "br-", "sit", "ip6tnl"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

func pickLANIPv4(cands []ifaceAddr) (string, bool) {
	preferred := ""
	fallback := ""
	for _, c := range cands {
		if skipInterface(c.name) {
			continue
		}
		ip := net.ParseIP(c.ip)
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil || v4.IsLoopback() || v4.IsUnspecified() || v4.IsMulticast() || v4.IsLinkLocalUnicast() {
			continue
		}
		n := strings.ToLower(c.name)
		if preferred == "" && (strings.HasPrefix(n, "eth") || strings.HasPrefix(n, "wlan") ||
			strings.HasPrefix(n, "en") || strings.HasPrefix(n, "wl")) {
			preferred = v4.String()
		}
		if fallback == "" {
			fallback = v4.String()
		}
	}
	if preferred != "" {
		return preferred, true
	}
	if fallback != "" {
		return fallback, true
	}
	return "", false
}

// DiscoverLANIP returns the IPv4 address of the physical LAN interface. The
// tunnel interface (tun0) and loopback are never advertised.
func DiscoverLANIP() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	var cands []ifaceAddr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil {
				continue
			}
			cands = append(cands, ifaceAddr{name: ifc.Name, ip: ip.To4().String()})
		}
	}
	if ip, ok := pickLANIPv4(cands); ok {
		return ip, nil
	}
	return "", fmt.Errorf("не найден сетевой интерфейс с IPv4-адресом")
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, errors.New("генератор случайных чисел недоступен")
	}
	return b, nil
}

func randomToken(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
