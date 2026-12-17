package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lgvpn/internal/model"
	"lgvpn/internal/store"
)

const testVLESS = "vless://11111111-2222-3333-4444-555555555555@nl1.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=Xr4t3Q0k9m2s7v1c5b8n0aZ2lP6yH4jK8wQ1eR3tY6u&sid=ab12&flow=xtls-rprx-vision&type=tcp#NL1"

func newTestApp(t *testing.T) *App {
	t.Helper()
	a, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.checkCfg = func(context.Context, string) error { return nil }
	t.Cleanup(func() { _ = a.Log.Close() })
	return a
}

func tlsSubServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *App) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	a := newTestApp(t)
	// Trust the test certificate while keeping the production URL policy.
	cl := srv.Client()
	cl.CheckRedirect = a.Fetcher.Client.CheckRedirect
	a.Fetcher.Client = cl
	return srv, a
}

func blockOnCtx(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Second):
		return errors.New("timeout")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition was not met")
}

func snapshotFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, name := range []string{"settings.json", "nodes.json", "subscription.json", "state.json"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil {
			out[name] = b
		}
	}
	return out
}

func TestSetSubscriptionURLKeepsOldStateOnFailure(t *testing.T) {
	srv, a := tlsSubServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>not a subscription</html>"))
	})
	// Seed a working subscription.
	oldURL := "https://old.example.com/sub/secret-token"
	oldNodes := []model.Node{{
		ID: "old-node", Name: "Old", Host: "old.example.com", Port: 443,
		UUID: "11111111-2222-3333-4444-555555555555", Network: "tcp",
		Security: "none", Valid: true,
	}}
	a.mu.Lock()
	a.settings.SubscriptionURL = oldURL
	a.settings.AutoConnect = false
	a.nodes = append([]model.Node(nil), oldNodes...)
	a.meta = store.SubMeta{URLMasked: "https://old.example.com/sub/sec…ken", NodeCount: 1, Rejected: 2}
	a.state.SubscriptionStatus = "ok"
	a.state.LastRefresh = time.Now().UTC().Add(-time.Hour)
	a.mu.Unlock()
	if err := a.St.SaveSettings(a.Settings()); err != nil {
		t.Fatal(err)
	}
	if err := a.St.SaveNodes(oldNodes); err != nil {
		t.Fatal(err)
	}
	if err := a.St.SaveMeta(a.meta); err != nil {
		t.Fatal(err)
	}
	if err := a.St.SaveState(a.state); err != nil {
		t.Fatal(err)
	}
	before := snapshotFiles(t, a.BaseDir)

	err := a.SetSubscriptionURL(context.Background(), srv.URL+"/sub/new")
	if err == nil {
		t.Fatal("expected failure for HTML body")
	}
	if got := a.Settings().SubscriptionURL; got != oldURL {
		t.Fatalf("URL changed on failure: %q", got)
	}
	if len(a.nodes) != 1 || a.nodes[0].ID != "old-node" {
		t.Fatalf("nodes changed on failure: %+v", a.nodes)
	}
	if a.meta.NodeCount != 1 || a.meta.Rejected != 2 {
		t.Fatalf("meta changed on failure: %+v", a.meta)
	}
	after := snapshotFiles(t, a.BaseDir)
	for name, want := range before {
		if string(after[name]) != string(want) {
			t.Errorf("%s changed after failed import", name)
		}
	}
}

func TestSetSubscriptionURLCommitsOnlyAfterValidation(t *testing.T) {
	srv, a := tlsSubServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(testVLESS + "\n"))
	})
	// Even when the engine rejects every config, the old subscription stays.
	a.checkCfg = func(context.Context, string) error { return errors.New("engine check rejected") }
	oldURL := "https://old.example.com/sub/old"
	a.mu.Lock()
	a.settings.SubscriptionURL = oldURL
	a.nodes = []model.Node{{ID: "old-node", Name: "Old", Host: "old.example.com", Port: 443,
		UUID: "11111111-2222-3333-4444-555555555555", Network: "tcp", Security: "none", Valid: true}}
	a.mu.Unlock()
	if err := a.St.SaveSettings(a.Settings()); err != nil {
		t.Fatal(err)
	}
	if err := a.St.SaveNodes(a.nodes); err != nil {
		t.Fatal(err)
	}
	beforeSettings, _ := os.ReadFile(a.St.Path("settings.json"))
	beforeNodes, _ := os.ReadFile(a.St.Path("nodes.json"))

	if err := a.SetSubscriptionURL(context.Background(), srv.URL+"/sub/new"); err == nil {
		t.Fatal("expected validation failure")
	}
	if a.Settings().SubscriptionURL != oldURL || len(a.nodes) != 1 {
		t.Fatalf("state mutated on validation failure: url=%q nodes=%d", a.Settings().SubscriptionURL, len(a.nodes))
	}
	settingsNow, _ := os.ReadFile(a.St.Path("settings.json"))
	nodesNow, _ := os.ReadFile(a.St.Path("nodes.json"))
	if string(settingsNow) != string(beforeSettings) || string(nodesNow) != string(beforeNodes) {
		t.Fatal("files mutated on validation failure")
	}
}

func TestImportSubscriptionSuccess(t *testing.T) {
	srv, a := tlsSubServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=10; download=20; total=100; expire=4102444800")
		_, _ = w.Write([]byte(testVLESS + "\n"))
	})
	// A non-default setting must be preserved by the import.
	a.mu.Lock()
	a.settings.AutoConnect = false
	a.mu.Unlock()
	if err := a.St.SaveSettings(a.Settings()); err != nil {
		t.Fatal(err)
	}
	var checked int32
	a.checkCfg = func(_ context.Context, p string) error {
		if _, err := os.Stat(p); err != nil {
			return err
		}
		atomic.AddInt32(&checked, 1)
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.SetSubscriptionURL(ctx, srv.URL+"/sub/verysecret"); err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if atomic.LoadInt32(&checked) != 1 {
		t.Fatalf("engine check calls = %d, want 1", checked)
	}
	st := a.Settings()
	if st.SubscriptionURL != srv.URL+"/sub/verysecret" {
		t.Fatalf("url not saved: %q", st.SubscriptionURL)
	}
	if st.AutoConnect {
		t.Fatal("unrelated setting was overwritten")
	}
	if len(a.nodes) != 1 || !a.nodes[0].Valid {
		t.Fatalf("nodes not applied: %+v", a.nodes)
	}
	if a.meta.NodeCount != 1 || a.meta.Total != 100 || a.meta.Expire.IsZero() {
		t.Fatalf("meta not updated: %+v", a.meta)
	}
	if a.state.SubscriptionStatus != "ok" || a.state.LastRefresh.IsZero() {
		t.Fatalf("state not updated: %+v", a.state)
	}
	diskNodes, err := a.St.LoadNodes()
	if err != nil || len(diskNodes) != 1 {
		t.Fatalf("nodes not persisted: %v %d", err, len(diskNodes))
	}
	diskSettings, err := a.St.LoadSettings()
	if err != nil || diskSettings.SubscriptionURL != st.SubscriptionURL {
		t.Fatalf("settings not persisted: %v %q", err, diskSettings.SubscriptionURL)
	}
}

func TestValidateNodesChecksEveryNode(t *testing.T) {
	a := newTestApp(t)
	var calls int32
	a.checkCfg = func(_ context.Context, p string) error {
		n := atomic.AddInt32(&calls, 1)
		if n == 7 {
			return errors.New("bad config")
		}
		return nil
	}
	nodes := make([]model.Node, 15)
	for i := range nodes {
		nodes[i] = model.Node{
			ID: "n" + string(rune('a'+i)), Name: "N", Host: "h.example.com", Port: 443,
			UUID: "11111111-2222-3333-4444-555555555555", Network: "tcp", Security: "none",
		}
	}
	out := a.validateNodes(context.Background(), nodes)
	if atomic.LoadInt32(&calls) != 15 {
		t.Fatalf("engine checked %d nodes, want 15", calls)
	}
	valid := 0
	for _, n := range out {
		if n.Valid {
			valid++
		}
	}
	if valid != 14 {
		t.Fatalf("valid = %d, want 14", valid)
	}
}

func TestRefreshWaitsForRunningRefreshInsteadOfSilentNil(t *testing.T) {
	var hits int32
	firstStarted := make(chan struct{}, 1)
	release := make(chan struct{})
	srv, a := tlsSubServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		if n == 1 {
			firstStarted <- struct{}{}
			<-release
		}
		_, _ = w.Write([]byte(testVLESS + "\n"))
	})
	a.mu.Lock()
	a.settings.SubscriptionURL = srv.URL + "/sub"
	a.settings.AutoConnect = false
	a.mu.Unlock()

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = a.Refresh(context.Background(), true)
		}(i)
	}
	<-firstStarted
	// The second caller must be serialized, not returned early with nil.
	time.Sleep(50 * time.Millisecond)
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("concurrent refresh started while first was running: hits=%d", hits)
	}
	close(release)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("refresh %d failed: %v", i, err)
		}
	}
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("hits = %d, want 2", hits)
	}
}

func TestMaskedURLNeverLoggedFromImport(t *testing.T) {
	srv, a := tlsSubServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(testVLESS + "\n"))
	})
	if err := a.SetSubscriptionURL(context.Background(), srv.URL+"/sub/topsecretvalue"); err != nil {
		t.Fatal(err)
	}
	logBytes, _ := os.ReadFile(a.St.ServiceLog())
	if strings.Contains(string(logBytes), "topsecretvalue") {
		t.Fatal("subscription secret leaked into service log")
	}
}
