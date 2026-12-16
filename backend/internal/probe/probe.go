// Package probe measures node reachability and tunnel health.
package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"lgvpn/internal/model"
	"lgvpn/internal/netctl"
)

// Result is the outcome of probing one node.
type Result struct {
	NodeID  string        `json:"node_id"`
	OK      bool          `json:"ok"`
	Latency time.Duration `json:"latency"`
	Err     string        `json:"error,omitempty"`
}

// TCP probes host:port through the physical uplink (fwmark bypass).
func TCP(ctx context.Context, mark int, timeout time.Duration, host string, port int) (time.Duration, error) {
	d := netctl.MarkedDialer(mark, timeout)
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return time.Since(start), nil
}

// All probes every node with a small worker pool (TV CPU friendly).
func All(ctx context.Context, nodes []model.Node, mark int, timeout time.Duration, workers int) map[string]Result {
	if workers < 1 {
		workers = 2
	}
	out := make(map[string]Result, len(nodes))
	type job struct{ n model.Node }
	jobs := make(chan job)
	results := make(chan Result, len(nodes))

	for i := 0; i < workers; i++ {
		go func() {
			for j := range jobs {
				l, err := TCP(ctx, mark, timeout, j.n.Host, j.n.Port)
				r := Result{NodeID: j.n.ID, OK: err == nil, Latency: l}
				if err != nil {
					r.Err = shortErr(err)
				}
				results <- r
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, n := range nodes {
			select {
			case <-ctx.Done():
				return
			case jobs <- job{n: n}:
			}
		}
	}()
	for i := 0; i < len(nodes); i++ {
		select {
		case <-ctx.Done():
			return out
		case r := <-results:
			out[r.NodeID] = r
		}
	}
	return out
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// NewClient builds an HTTP client. When direct is true the traffic bypasses
// the tunnel (control plane); otherwise it goes through the tunnel and proves
// that real user traffic is flowing.
func NewClient(direct bool, mark int, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if direct {
		d := netctl.MarkedDialer(mark, timeout)
		tr.DialContext = d.DialContext
	} else {
		tr.DialContext = (&net.Dialer{Timeout: timeout}).DialContext
	}
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// HTTPStatus fetches a URL and returns the status code.
func HTTPStatus(ctx context.Context, c *http.Client, url string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "LG-VPN/0.2")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}

// PublicIP asks a few echo services for the current external address.
func PublicIP(ctx context.Context, c *http.Client) (string, error) {
	urls := []string{
		"https://api.ipify.org?format=text",
		"https://checkip.amazonaws.com",
		"https://ifconfig.me/ip",
	}
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8")
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		s := string(b)
		for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
			s = s[:len(s)-1]
		}
		if ip := net.ParseIP(s); ip != nil {
			return s, nil
		}
		lastErr = fmt.Errorf("некорректный ответ %s", u)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("нет ответа")
	}
	return "", lastErr
}
