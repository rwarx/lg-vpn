package pairing

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lgvpn/internal/logx"
)

func newTestLogger(t *testing.T) (*logx.Logger, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pairing.log")
	l, err := logx.New(p, "info", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, p
}

func fixedLAN(ip string) func() (string, error) {
	return func() (string, error) { return ip, nil }
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func parseSession(t *testing.T, raw string) (host, sid, token, key string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse pairing url: %v", err)
	}
	if u.Scheme != "http" {
		t.Fatalf("scheme = %q, want http", u.Scheme)
	}
	if u.RawQuery != "" {
		t.Fatalf("query must stay empty, got %q", u.RawQuery)
	}
	if !strings.HasPrefix(u.Path, "/p/") {
		t.Fatalf("path = %q", u.Path)
	}
	sid = strings.TrimPrefix(u.Path, "/p/")
	frag := u.Fragment
	vals := map[string]string{}
	for _, kv := range strings.Split(frag, "&") {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 {
			vals[parts[0]] = parts[1]
		}
	}
	return u.Host, sid, vals["t"], vals["k"]
}

func encryptPayload(t *testing.T, keyB64, sid, plain string) (string, string) {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(keyB64)
	if err != nil || len(key) != 32 {
		t.Fatalf("bad key: %v len=%d", err, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, iv, []byte(plain), []byte(sid))
	return base64.RawURLEncoding.EncodeToString(iv), base64.RawURLEncoding.EncodeToString(sealed)
}

func submitBody(t *testing.T, keyB64, sid, plain string) string {
	t.Helper()
	iv, data := encryptPayload(t, keyB64, sid, plain)
	b, _ := json.Marshal(map[string]string{"iv": iv, "data": data})
	return string(b)
}

func postSubmit(t *testing.T, host, sid, token, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+host+"/p/"+sid+"/submit", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Pair-Token", token)
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("submit request: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestStartOneActiveSessionAndFragmentSecrets(t *testing.T) {
	log, _ := newTestLogger(t)
	m := New(func(context.Context, string) error { return nil }, log, Options{
		TTL: 120 * time.Second, LanIP: fixedLAN("127.0.0.1"),
	})
	defer m.Close()

	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Active || v.URL == "" || v.Status != "pending" {
		t.Fatalf("unexpected view: %+v", v)
	}
	host, sid, token, key := parseSession(t, v.URL)
	if !strings.HasPrefix(host, "127.0.0.1:") {
		t.Fatalf("host = %q, want loopback test host", host)
	}
	if sid != v.ID {
		t.Fatalf("sid %q != id %q", sid, v.ID)
	}
	if len(token) < 32 || len(key) != 43 {
		t.Fatalf("weak secrets: token=%d key=%d", len(token), len(key))
	}
	rawKey, _ := base64.RawURLEncoding.DecodeString(key)
	if len(rawKey) != 32 {
		t.Fatalf("key bytes = %d, want 32", len(rawKey))
	}
	// Secrets must never appear outside the fragment.
	head := strings.SplitN(v.URL, "#", 2)[0]
	if strings.Contains(head, token) || strings.Contains(head, key) {
		t.Fatal("token or key leaked outside the URL fragment")
	}
	if strings.Contains(head, "127.0.0.1:8787") || strings.Contains(head, "8787") {
		t.Fatal("pairing URL must not reference the loopback API port")
	}

	// Second start returns the same active session without creating a new one.
	v2, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	if v2.ID != v.ID || v2.URL != v.URL {
		t.Fatalf("active session was replaced: %+v", v2)
	}

	// Forced restart replaces it and closes the old listener.
	v3, err := m.Start(true)
	if err != nil {
		t.Fatal(err)
	}
	if v3.ID == v.ID {
		t.Fatal("forced start reused session id")
	}
	oldHost, oldSID, _, _ := parseSession(t, v.URL)
	cl := &http.Client{Timeout: 500 * time.Millisecond}
	waitFor(t, "old server closed", func() bool {
		resp, err := cl.Get("http://" + oldHost + "/p/" + oldSID)
		if err != nil {
			return true
		}
		resp.Body.Close()
		return false
	})
}

func TestExpiryDestroysSessionAndClosesServer(t *testing.T) {
	log, _ := newTestLogger(t)
	m := New(func(context.Context, string) error { return nil }, log, Options{
		TTL: 60 * time.Millisecond, LanIP: fixedLAN("127.0.0.1"),
	})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, token, key := parseSession(t, v.URL)
	waitFor(t, "session expiry", func() bool {
		st := m.Status()
		return !st.Active && st.Status == "expired"
	})
	m.mu.Lock()
	cur := m.cur
	m.mu.Unlock()
	if cur == nil || cur.token != "" || len(cur.key) != 0 || cur.qrURL != "" {
		t.Fatalf("secrets were not destroyed after expiry: %+v", cur)
	}
	cl := &http.Client{Timeout: 500 * time.Millisecond}
	if resp, err := cl.Get("http://" + host + "/p/" + sid); err == nil {
		resp.Body.Close()
		t.Fatal("pairing server still reachable after expiry")
	}
	_ = token
	_ = key
}

func TestCancelClosesServer(t *testing.T) {
	log, _ := newTestLogger(t)
	m := New(func(context.Context, string) error { return nil }, log, Options{
		TTL: 120 * time.Second, LanIP: fixedLAN("127.0.0.1"),
	})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, _, _ := parseSession(t, v.URL)
	if err := m.Cancel(); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	if st.Active || st.Status != "cancelled" {
		t.Fatalf("status after cancel: %+v", st)
	}
	m.mu.Lock()
	cur := m.cur
	m.mu.Unlock()
	if cur.token != "" || len(cur.key) != 0 || cur.qrURL != "" {
		t.Fatal("secrets were not destroyed after cancel")
	}
	cl := &http.Client{Timeout: 500 * time.Millisecond}
	waitFor(t, "server closed after cancel", func() bool {
		resp, err := cl.Get("http://" + host + "/p/" + sid)
		if err != nil {
			return true
		}
		resp.Body.Close()
		return false
	})
}

func TestBadTokenAttemptsAreLimited(t *testing.T) {
	log, _ := newTestLogger(t)
	var calls int32
	m := New(func(context.Context, string) error { atomic.AddInt32(&calls, 1); return nil }, log, Options{
		TTL: 120 * time.Second, MaxAttempts: 3, LanIP: fixedLAN("127.0.0.1"),
	})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, _, key := parseSession(t, v.URL)
	body := submitBody(t, key, sid, "https://example.com/sub")
	for i := 0; i < 3; i++ {
		resp, _ := postSubmit(t, host, sid, "wrong-token", body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("attempt %d: status %d, want 403", i+1, resp.StatusCode)
		}
	}
	waitFor(t, "session destroyed", func() bool {
		st := m.Status()
		return !st.Active && st.Status == "error"
	})
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("importer must not be called for unauthorised requests")
	}
	cl := &http.Client{Timeout: 500 * time.Millisecond}
	waitFor(t, "server closed after failed attempts", func() bool {
		resp, err := cl.Get("http://" + host + "/p/" + sid)
		if err != nil {
			return true
		}
		resp.Body.Close()
		return false
	})
}

func TestSubmitImportsEncryptedURLOnceAndDestroysSecrets(t *testing.T) {
	log, logPath := newTestLogger(t)
	var mu sync.Mutex
	var got []string
	m := New(func(_ context.Context, raw string) error {
		mu.Lock()
		got = append(got, raw)
		mu.Unlock()
		return nil
	}, log, Options{TTL: 120 * time.Second, LanIP: fixedLAN("127.0.0.1")})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, token, key := parseSession(t, v.URL)
	secretURL := "https://provider.example.com/api/sub?token=supersecret123"
	body := submitBody(t, key, sid, secretURL)
	resp, respBody := postSubmit(t, host, sid, token, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, respBody)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil || !out.OK {
		t.Fatalf("bad response: %s", respBody)
	}
	mu.Lock()
	if len(got) != 1 || got[0] != secretURL {
		t.Fatalf("importer calls = %v", got)
	}
	mu.Unlock()
	st := m.Status()
	if st.Active || st.Status != "success" {
		t.Fatalf("status = %+v", st)
	}
	m.mu.Lock()
	cur := m.cur
	m.mu.Unlock()
	if cur.token != "" || len(cur.key) != 0 || cur.qrURL != "" {
		t.Fatal("secrets not destroyed after successful import")
	}
	cl := &http.Client{Timeout: 500 * time.Millisecond}
	waitFor(t, "server closed after success", func() bool {
		r, err := cl.Get("http://" + host + "/p/" + sid)
		if err != nil {
			return true
		}
		r.Body.Close()
		return false
	})
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	logBytes, _ := os.ReadFile(logPath)
	for _, secret := range []string{secretURL, "supersecret123", token, key, sid} {
		if strings.Contains(string(logBytes), secret) {
			t.Fatalf("secret %q leaked into log: %s", secret, logBytes)
		}
	}

	// A finished session must not block a brand new one.
	v2, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	if v2.ID == v.ID || !v2.Active {
		t.Fatalf("new session after success: %+v", v2)
	}
}

func TestSubmitRejectsBadURLWithoutConsumingSession(t *testing.T) {
	log, _ := newTestLogger(t)
	var calls int32
	m := New(func(context.Context, string) error { atomic.AddInt32(&calls, 1); return nil }, log, Options{
		TTL: 120 * time.Second, LanIP: fixedLAN("127.0.0.1"),
	})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, token, key := parseSession(t, v.URL)
	for _, bad := range []string{"http://example.com/sub", "not a url", "https://example.com/" + strings.Repeat("a", 2100)} {
		body := submitBody(t, key, sid, bad)
		resp, respBody := postSubmit(t, host, sid, token, body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad url %q: status %d body=%s", bad[:min(20, len(bad))], resp.StatusCode, respBody)
		}
		if strings.Contains(string(respBody), "token") || strings.Contains(string(respBody), bad) {
			t.Fatalf("error response leaked details: %s", respBody)
		}
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("importer called for invalid URL")
	}
	if st := m.Status(); !st.Active || st.Status != "pending" {
		t.Fatalf("session should stay active after invalid URL: %+v", st)
	}
	// Valid URL still works after user corrects the input.
	resp, respBody := postSubmit(t, host, sid, token, submitBody(t, key, sid, "https://example.com/sub"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid submit after correction: %d %s", resp.StatusCode, respBody)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("importer calls = %d, want 1", calls)
	}
}

func TestSubmitImportFailureIsTerminalAndRedacted(t *testing.T) {
	log, _ := newTestLogger(t)
	m := New(func(context.Context, string) error {
		return errors.New("провайдер вернул HTML по адресу https://example.com/secret/path")
	}, log, Options{TTL: 120 * time.Second, LanIP: fixedLAN("127.0.0.1")})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, token, key := parseSession(t, v.URL)
	resp, respBody := postSubmit(t, host, sid, token, submitBody(t, key, sid, "https://example.com/secret/path"))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d body=%s", resp.StatusCode, respBody)
	}
	if strings.Contains(string(respBody), "secret/path") {
		t.Fatalf("error leaked secret: %s", respBody)
	}
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(respBody, &out)
	if out.OK || out.Error == "" {
		t.Fatalf("bad error body: %s", respBody)
	}
	st := m.Status()
	if st.Active || st.Status != "error" || st.Error == "" {
		t.Fatalf("status = %+v", st)
	}
	m.mu.Lock()
	cur := m.cur
	m.mu.Unlock()
	if cur.token != "" || len(cur.key) != 0 || cur.qrURL != "" {
		t.Fatal("secrets not destroyed after failed import")
	}
}

func TestConcurrentSubmitIsRejectedWhileImporting(t *testing.T) {
	log, _ := newTestLogger(t)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls int32
	m := New(func(ctx context.Context, raw string) error {
		atomic.AddInt32(&calls, 1)
		started <- struct{}{}
		<-release
		return nil
	}, log, Options{TTL: 120 * time.Second, LanIP: fixedLAN("127.0.0.1")})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, token, key := parseSession(t, v.URL)
	body := submitBody(t, key, sid, "https://example.com/sub")
	done := make(chan int, 1)
	go func() {
		resp, _ := postSubmit(t, host, sid, token, body)
		done <- resp.StatusCode
	}()
	<-started
	waitFor(t, "importing status", func() bool { return m.Status().Status == "importing" })
	resp, _ := postSubmit(t, host, sid, token, body)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second submit status = %d, want 409", resp.StatusCode)
	}
	close(release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("first submit status = %d, want 200", code)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("importer calls = %d, want 1", calls)
	}
}

func TestRestrictedSurfaceAndSecurityHeaders(t *testing.T) {
	log, _ := newTestLogger(t)
	m := New(func(context.Context, string) error { return nil }, log, Options{
		TTL: 120 * time.Second, LanIP: fixedLAN("127.0.0.1"),
	})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	host, sid, _, _ := parseSession(t, v.URL)
	cl := &http.Client{Timeout: 2 * time.Second}
	resp, err := cl.Get("http://" + host + "/p/" + sid)
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page status = %d", resp.StatusCode)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("content-type = %q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("pairing server must not send CORS headers")
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatal("missing no-store")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("weak CSP: %q", resp.Header.Get("Content-Security-Policy"))
	}
	html := string(htmlBytes)
	for _, needle := range []string{"/p/" + sid + "/p.css", "/p/" + sid + "/p.js", "/p/" + sid + "/crypto.js"} {
		if !strings.Contains(html, needle) {
			t.Fatalf("page missing local asset %q", needle)
		}
	}
	if strings.Contains(strings.ToLower(html), "cdn") || strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Fatal("page must not reference external resources")
	}

	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/p/" + sid + "/p.js", "javascript"},
		{"/p/" + sid + "/crypto.js", "javascript"},
		{"/p/" + sid + "/p.css", "text/css"},
	} {
		r, err := cl.Get("http://" + host + asset.path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), asset.ct) {
			t.Fatalf("asset %s: status=%d ct=%q", asset.path, r.StatusCode, r.Header.Get("Content-Type"))
		}
		low := strings.ToLower(string(b))
		if strings.Contains(low, "cdn.") || strings.Contains(low, "https://") && strings.Contains(low, "src=") {
			t.Fatalf("asset %s references external resources", asset.path)
		}
	}

	// Everything outside the pairing page protocol must be unavailable.
	otherPaths := []string{
		"/", "/api/status", "/api/connect", "/api/token", "/p/", "/p/wrongsid", "/p/" + sid + "/../../api/status",
	}
	for _, p := range otherPaths {
		r, err := cl.Get("http://" + host + p)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusMovedPermanently {
			t.Fatalf("path %s: status %d, want 404", p, r.StatusCode)
		}
		if r.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("path %s sent CORS header", p)
		}
	}
	r, err := cl.Post("http://"+host+"/api/connect", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /api/connect status = %d, want 404", r.StatusCode)
	}

	// The submit endpoint enforces method and body size.
	req, _ := http.NewRequest(http.MethodGet, "http://"+host+"/p/"+sid+"/submit", nil)
	r, err = cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET submit status = %d, want 405", r.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, "http://"+host+"/p/"+sid+"/submit", strings.NewReader(strings.Repeat("x", 32<<10)))
	r, err = cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusRequestEntityTooLarge && r.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized submit status = %d", r.StatusCode)
	}
}

func TestLANBindingUsesAdvertisedIP(t *testing.T) {
	log, _ := newTestLogger(t)
	var gotAddr string
	m := New(func(context.Context, string) error { return nil }, log, Options{
		TTL:   120 * time.Second,
		LanIP: fixedLAN("192.168.1.39"),
		Listen: func(network, addr string) (net.Listener, error) {
			gotAddr = addr
			return net.Listen("tcp4", "127.0.0.1:0")
		},
	})
	defer m.Close()
	v, err := m.Start(false)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Cancel()
	if gotAddr != "192.168.1.39:0" {
		t.Fatalf("listen addr = %q, want advertised LAN IP with ephemeral port", gotAddr)
	}
	host, _, _, _ := parseSession(t, v.URL)
	if !strings.HasPrefix(host, "192.168.1.39:") {
		t.Fatalf("pairing URL host = %q, want LAN IP", host)
	}
}

func TestBrowserCryptoInterop(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	script := `
const crypto = require(process.argv[1]);
const key = crypto.b64urlDecode(process.argv[2]);
const iv = crypto.b64urlDecode(process.argv[3]);
const aad = process.argv[4];
const plain = process.argv[5];
const sealed = crypto.aesGcmEncrypt(key, iv, plain, aad);
process.stdout.write(crypto.b64urlEncode(sealed));
`
	keyB64 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	ivB64 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x24}, 12))
	rawKey, _ := base64.RawURLEncoding.DecodeString(keyB64)
	rawIV, _ := base64.RawURLEncoding.DecodeString(ivB64)
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plains := []string{
		"",
		"a",
		"0123456789abcdef",
		"0123456789abcdefg",
		"https://provider.example.com/api/sub?token=abc123",
		"https://пример.рф/подписка?ключ=значение",
		strings.Repeat("x", 300),
	}
	cryptoPath, err := filepath.Abs(filepath.Join("web", "crypto.js"))
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range plains {
		cmd := exec.Command(node, "-e", script, cryptoPath, keyB64, ivB64, "sid-тест", plain)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("node encrypt %q: %v", plain, err)
		}
		sealed, err := base64.RawURLEncoding.DecodeString(string(out))
		if err != nil {
			t.Fatalf("node output not base64url: %v", err)
		}
		got, err := gcm.Open(nil, rawIV, sealed, []byte("sid-тест"))
		if err != nil {
			t.Fatalf("Go cannot decrypt JS ciphertext for %q: %v", plain, err)
		}
		if string(got) != plain {
			t.Fatalf("decrypted %q, want %q", got, plain)
		}
		// The Go-produced ciphertext must match the JS-produced one for the
		// same key/IV/AAD/plaintext (deterministic).
		want := gcm.Seal(nil, rawIV, []byte(plain), []byte("sid-тест"))
		if !bytes.Equal(want, sealed) {
			t.Fatalf("JS ciphertext differs from Go for %q", plain)
		}
	}
}

func TestLANIPDiscoverySkipsTunnelAndLoopback(t *testing.T) {
	cands := []ifaceAddr{
		{name: "lo", ip: "127.0.0.1"},
		{name: "tun0", ip: "10.10.0.2"},
		{name: "eth0", ip: "192.168.1.39"},
		{name: "wlan0", ip: "192.168.1.50"},
	}
	got, ok := pickLANIPv4(cands)
	if !ok || got != "192.168.1.39" {
		t.Fatalf("pickLANIPv4 = %q, %v", got, ok)
	}
	if _, ok := pickLANIPv4([]ifaceAddr{{name: "lo", ip: "127.0.0.1"}, {name: "tun0", ip: "10.8.0.2"}}); ok {
		t.Fatal("loopback/tunnel addresses must never be advertised")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
