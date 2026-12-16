package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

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
