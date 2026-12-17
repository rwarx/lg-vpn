// Package api exposes the daemon over a loopback-only HTTP API.
//
// The UI is a webOS web app: it cannot open unix sockets or run shell, so a
// local HTTP endpoint is the simplest transport that works on webOS 1.x..6.x
// without a Node service. The socket is bound to 127.0.0.1 and every request
// must carry the per-install token from /var/lib/lgvpn/ipc.token.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lgvpn/internal/app"
	"lgvpn/internal/logx"
	"lgvpn/internal/pairing"
	"lgvpn/internal/version"
)

// Pairing is the TV-side pairing manager used by the local UI.
type Pairing interface {
	Start(force bool) (pairing.View, error)
	Status() pairing.View
	Cancel() error
}

type pairingResponse struct {
	OK bool `json:"ok"`
	pairing.View
}

// Server is the loopback API server.
type Server struct {
	App     *app.App
	Pairing Pairing
	Token   string
	Listen  string
	Log     *logx.Logger

	srv *http.Server
}

// New creates the API server.
func New(a *app.App, token, listen string, log *logx.Logger) *Server {
	if listen == "" {
		listen = "127.0.0.1:8787"
	}
	return &Server{App: a, Token: token, Listen: listen, Log: log}
}

// Start begins listening (non-blocking).
func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", s.handleHealth)
	mux.HandleFunc("/api/ping", s.auth(s.handlePing))
	mux.HandleFunc("/api/status", s.auth(s.handleStatus))
	mux.HandleFunc("/api/version", s.auth(s.handleVersion))
	mux.HandleFunc("/api/logs", s.auth(s.handleLogs))
	mux.HandleFunc("/api/connect", s.auth(s.handleConnect))
	mux.HandleFunc("/api/disconnect", s.auth(s.handleDisconnect))
	mux.HandleFunc("/api/reconnect", s.auth(s.handleReconnect))
	mux.HandleFunc("/api/refresh", s.auth(s.handleRefresh))
	mux.HandleFunc("/api/subscription", s.auth(s.handleSubscription))
	mux.HandleFunc("/api/select", s.auth(s.handleSelect))
	mux.HandleFunc("/api/settings", s.auth(s.handleSettings))
	mux.HandleFunc("/api/probe", s.auth(s.handleProbe))
	mux.HandleFunc("/api/diagnostics", s.auth(s.handleDiagnostics))
	mux.HandleFunc("/api/update/check", s.auth(s.handleUpdateCheck))
	mux.HandleFunc("/api/update/install", s.auth(s.handleUpdateInstall))
	mux.HandleFunc("/api/pairing/start", s.auth(s.handlePairingStart))
	mux.HandleFunc("/api/pairing/status", s.auth(s.handlePairingStatus))
	mux.HandleFunc("/api/pairing/cancel", s.auth(s.handlePairingCancel))
	mux.HandleFunc("/api/token", s.handleToken)
	mux.HandleFunc("/", s.handleRoot)

	s.srv = &http.Server{
		Addr:              s.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 8 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	ln, err := net.Listen("tcp4", s.Listen)
	if err != nil {
		return err
	}
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Errorf("api: %v", err)
		}
	}()
	s.Log.Infof("api: слушаю %s", s.Listen)
	return nil
}

// Shutdown stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}

// ---------------------------------------------------------------------------
// Middleware / helpers
// ---------------------------------------------------------------------------

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setCORS(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		got := r.URL.Query().Get("token")
		if got == "" {
			got = r.Header.Get("X-LG-VPN-Token")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func setCORS(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Content-Type, X-LG-VPN-Token")
	h.Set("Access-Control-Max-Age", "600")
	h.Set("Cache-Control", "no-store")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": logx.Redact(msg)})
}

func readBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	return json.Unmarshal(b, dst)
}

func wantMethod(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, m := range methods {
		if r.Method == m {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
	return false
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	// The UI reports its viewport here; the numbers are stored next to the
	// runtime files so scaling problems on an unknown TV model can be fixed
	// from the daemon side without guessing.
	q := r.URL.Query()
	if q.Get("w") != "" && s.App != nil {
		rec := fmt.Sprintf("viewport=%sx%s dpr=%s screen=%sx%s origin=%s ua=%s\n",
			q.Get("w"), q.Get("h"), q.Get("dpr"), q.Get("sw"), q.Get("sh"), q.Get("o"), q.Get("ua"))
		if p := filepath.Join(s.App.St.RuntimeDir(), "ui.txt"); true {
			_ = os.WriteFile(p, []byte(rec), 0o644)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "lgvpnd", "version": version.BackendVersion})
}

// handleToken hands the IPC token to local callers.
//
// The API listens on loopback only; the token keeps remote web pages out. A
// page loaded from the internet always sends its own Origin, which is refused
// here. The TV app is loaded from file:// (webOS may send Origin
// "file://com.lgvpn.app" or "null") or localhost.
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	origin := r.Header.Get("Origin")
	ok := origin == "" || origin == "null" || strings.HasPrefix(origin, "file://") ||
		strings.HasPrefix(origin, "http://localhost") ||
		strings.HasPrefix(origin, "http://127.0.0.1")
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "origin not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": s.Token})
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "service": "lgvpnd", "version": version.BackendVersion,
		"api": version.APIVersion, "time": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "app": version.Version, "backend": version.BackendVersion,
		"engine": version.EngineName, "engine_version": version.EngineVersion,
		"api": version.APIVersion,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, s.App.Status())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodGet) {
		return
	}
	which := r.URL.Query().Get("which")
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 || lines > 500 {
		lines = 80
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "which": which, "lines": s.App.Logs(which, lines)})
}

func asyncFlag(r *http.Request) bool {
	return r.URL.Query().Get("wait") != "1"
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := readBody(r, &body); err != nil {
		fail(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	if asyncFlag(r) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			_ = s.App.Connect(ctx, body.NodeID)
		}()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "accepted": true})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if err := s.App.Connect(ctx, body.NodeID); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	if err := s.App.Disconnect(ctx); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleReconnect(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		_ = s.App.Reconnect(ctx)
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "accepted": true})
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	if asyncFlag(r) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
			defer cancel()
			_ = s.App.Refresh(ctx, true)
		}()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "accepted": true})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	if err := s.App.Refresh(ctx, true); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost, http.MethodPut:
		var body struct {
			URL string `json:"url"`
		}
		if err := readBody(r, &body); err != nil {
			fail(w, http.StatusBadRequest, "некорректный запрос")
			return
		}
		body.URL = strings.TrimSpace(body.URL)
		// The URL is validated and stored synchronously: a rejected URL must
		// never replace a working one.
		if err := s.App.SetSubscriptionURL(r.Context(), body.URL); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case http.MethodDelete:
		if err := s.App.ClearSubscription(r.Context()); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		wantMethod(w, r, http.MethodPost, http.MethodPut, http.MethodDelete)
	}
}

func (s *Server) handleSelect(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		Mode   string `json:"mode"`
		NodeID string `json:"node_id"`
	}
	if err := readBody(r, &body); err != nil {
		fail(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	if err := s.App.SelectNode(r.Context(), body.Mode, body.NodeID); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost, http.MethodPatch) {
		return
	}
	var patch map[string]json.RawMessage
	if err := readBody(r, &patch); err != nil {
		fail(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	settings, err := s.App.UpdateSettings(r.Context(), patch)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": settings})
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		s.App.ProbeAll(ctx)
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "accepted": true})
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if err := readBody(r, &body); err != nil {
		fail(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()

	switch body.Action {
	case "restore_network":
		if err := s.App.RestoreNetwork(ctx); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": "сеть восстановлена"})
	case "external_ip":
		ip, err := s.App.ExternalIP(ctx)
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": ip})
	case "internet":
		ok := s.App.InternetAvailable(ctx)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "internet": ok})
	case "probe":
		s.App.ProbeAll(ctx)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "restart_engine":
		go func() {
			c, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			_ = s.App.Reconnect(c)
		}()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "accepted": true})
	default:
		fail(w, http.StatusBadRequest, fmt.Sprintf("неизвестное действие: %s", body.Action))
	}
}

func (s *Server) handlePairingStart(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	if s.Pairing == nil {
		fail(w, http.StatusServiceUnavailable, "импорт с телефона недоступен")
		return
	}
	var body struct {
		Restart bool `json:"restart"`
	}
	if err := readBody(r, &body); err != nil {
		fail(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	v, err := s.Pairing.Start(body.Restart)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pairingResponse{OK: true, View: v})
}

func (s *Server) handlePairingStatus(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodGet) {
		return
	}
	if s.Pairing == nil {
		fail(w, http.StatusServiceUnavailable, "импорт с телефона недоступен")
		return
	}
	writeJSON(w, http.StatusOK, pairingResponse{OK: true, View: s.Pairing.Status()})
}

func (s *Server) handlePairingCancel(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	if s.Pairing == nil {
		fail(w, http.StatusServiceUnavailable, "импорт с телефона недоступен")
		return
	}
	if err := s.Pairing.Cancel(); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pairingResponse{OK: true, View: s.Pairing.Status()})
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	if asyncFlag(r) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			_ = s.App.CheckForUpdates(ctx)
		}()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "accepted": true, "update": s.App.UpdateStatus()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	if err := s.App.CheckForUpdates(ctx); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": logx.Redact(err.Error()), "update": s.App.UpdateStatus()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "update": s.App.UpdateStatus()})
}

func (s *Server) handleUpdateInstall(w http.ResponseWriter, r *http.Request) {
	if !wantMethod(w, r, http.MethodPost) {
		return
	}
	if asyncFlag(r) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
			defer cancel()
			_ = s.App.InstallUpdate(ctx)
		}()
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "accepted": true, "update": s.App.UpdateStatus()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Minute)
	defer cancel()
	if err := s.App.InstallUpdate(ctx); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "update": s.App.UpdateStatus()})
}
