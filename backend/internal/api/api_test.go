package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lgvpn/internal/pairing"
)

type fakePairing struct {
	view       pairing.View
	startErr   error
	cancelErr  error
	lastForce  bool
	startCalls int
	canceled   int
}

func (f *fakePairing) Start(force bool) (pairing.View, error) {
	f.startCalls++
	f.lastForce = force
	if f.startErr != nil {
		return pairing.View{}, f.startErr
	}
	return f.view, nil
}

func (f *fakePairing) Status() pairing.View { return f.view }

func (f *fakePairing) Cancel() error {
	f.canceled++
	if f.cancelErr != nil {
		return f.cancelErr
	}
	f.view.Active = false
	f.view.Status = "cancelled"
	return nil
}

func TestPairingEndpoints(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef"
	fp := &fakePairing{view: pairing.View{
		Active: true, ID: "sid123", Status: "pending", URL: "http://192.168.1.39:9999/p/sid123#t=x&k=y",
		ExpiresInSec: 120, TTL: 120,
	}}
	s := &Server{Token: tok, Pairing: fp}

	call := func(method, target, body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if auth {
			req.Header.Set("X-LG-VPN-Token", tok)
		}
		rec := httptest.NewRecorder()
		switch {
		case strings.HasPrefix(target, "/api/pairing/start"):
			s.auth(s.handlePairingStart)(rec, req)
		case strings.HasPrefix(target, "/api/pairing/status"):
			s.auth(s.handlePairingStatus)(rec, req)
		case strings.HasPrefix(target, "/api/pairing/cancel"):
			s.auth(s.handlePairingCancel)(rec, req)
		default:
			t.Fatalf("unexpected target %s", target)
		}
		return rec
	}

	if rec := call(http.MethodPost, "/api/pairing/start", "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated start: %d", rec.Code)
	}
	rec := call(http.MethodPost, "/api/pairing/start", `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), tok) {
		t.Fatal("IPC token leaked")
	}
	var startResp struct {
		OK           bool   `json:"ok"`
		Active       bool   `json:"active"`
		Status       string `json:"status"`
		URL          string `json:"url"`
		ExpiresInSec int    `json:"expires_in_sec"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &startResp); err != nil {
		t.Fatal(err)
	}
	if !startResp.OK || !startResp.Active || startResp.Status != "pending" || startResp.URL != fp.view.URL || startResp.ExpiresInSec != 120 {
		t.Fatalf("start response: %+v", startResp)
	}
	if fp.startCalls != 1 || fp.lastForce {
		t.Fatalf("start calls=%d force=%v", fp.startCalls, fp.lastForce)
	}
	// restart=true forces a fresh session.
	rec = call(http.MethodPost, "/api/pairing/start", `{"restart":true}`, true)
	if rec.Code != http.StatusOK || !fp.lastForce {
		t.Fatalf("restart: code=%d force=%v", rec.Code, fp.lastForce)
	}
	if rec := call(http.MethodGet, "/api/pairing/start", "", true); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET start: %d", rec.Code)
	}

	rec = call(http.MethodGet, "/api/pairing/status", "", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/pairing/status", "", true); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status: %d", rec.Code)
	}

	rec = call(http.MethodPost, "/api/pairing/cancel", "", true)
	if rec.Code != http.StatusOK || fp.canceled != 1 || !strings.Contains(rec.Body.String(), `"status":"cancelled"`) {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body.String())
	}
	fp.cancelErr = errors.New("нет активной сессии импорта")
	if rec := call(http.MethodPost, "/api/pairing/cancel", "", true); rec.Code != http.StatusConflict {
		t.Fatalf("cancel without session: %d", rec.Code)
	}

	fp.startErr = errors.New("не удалось определить адрес телевизора в локальной сети")
	if rec := call(http.MethodPost, "/api/pairing/start", "", true); rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatalf("start failure: %d %s", rec.Code, rec.Body.String())
	}

	s.Pairing = nil
	if rec := call(http.MethodPost, "/api/pairing/start", "", true); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil pairing: %d", rec.Code)
	}
}

func TestHandleTokenOrigin(t *testing.T) {
	s := &Server{Token: "0123456789abcdef0123456789abcdef"}
	cases := []struct {
		origin string
		allow  bool
	}{
		{"", true},
		{"null", true},
		{"file://", true},
		{"file://com.lgvpn.app", true},
		{"http://localhost:3000", true},
		{"http://127.0.0.1:8787", true},
		{"https://example.com", false},
		{"http://192.168.1.39:8787", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/token", nil)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		s.handleToken(rec, req)
		if tc.allow {
			if rec.Code != http.StatusOK {
				t.Fatalf("origin %q: status %d, want 200", tc.origin, rec.Code)
			}
			var body struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Token != s.Token {
				t.Fatalf("origin %q: bad body %q", tc.origin, rec.Body.String())
			}
		} else if rec.Code != http.StatusForbidden {
			t.Fatalf("origin %q: status %d, want 403", tc.origin, rec.Code)
		}
	}
}
