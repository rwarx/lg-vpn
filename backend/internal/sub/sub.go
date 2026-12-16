package sub

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lgvpn/internal/model"
)

const (
	maxBodyBytes = 4 << 20 // 4 MiB is far beyond any real subscription
	maxRedirects = 5
	userAgent    = "LG-VPN/0.2 (webOS; +https://github.com/rwarx/lg-vpn)"
	// clientUA is only used when a provider answers the placeholder body that
	// HWID-gated panels serve to unknown clients.
	clientUA = "Happ/1.0.0"
)

// ErrorKind classifies subscription failures for the UI.
type ErrorKind string

const (
	KindNetwork ErrorKind = "network"
	KindHTTP    ErrorKind = "http"
	KindHTML    ErrorKind = "html"
	KindDecode  ErrorKind = "decode"
	KindEmpty   ErrorKind = "empty"
	KindInvalid ErrorKind = "invalid"
	KindURL     ErrorKind = "url"
)

// Error is a user-presentable subscription error. It never contains secrets.
type Error struct {
	Kind    ErrorKind `json:"kind"`
	Message string    `json:"message"`
	Status  int       `json:"status,omitempty"`
}

func (e *Error) Error() string { return e.Message }

func newErr(kind ErrorKind, format string, args ...any) *Error {
	return &Error{Kind: kind, Message: fmt.Sprintf(format, args...)}
}

// Reject describes a single unusable entry of a subscription.
type Reject struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

// Fetcher downloads and parses subscriptions.
type Fetcher struct {
	Client *http.Client
}

// NewFetcher returns a fetcher with sane timeouts for a TV CPU.
func NewFetcher() *Fetcher {
	return &Fetcher{Client: &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("слишком много перенаправлений")
			}
			return nil
		},
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			DisableKeepAlives:     true,
			MaxIdleConns:          1,
		},
	}}
}

// ValidateURL checks that a user supplied subscription URL is acceptable.
func ValidateURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return newErr(KindURL, "ссылка пуста")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return newErr(KindURL, "ссылка не разбирается как URL")
	}
	if u.Scheme != "https" {
		return newErr(KindURL, "поддерживаются только HTTPS-ссылки")
	}
	if u.Host == "" {
		return newErr(KindURL, "в ссылке нет домена")
	}
	if len(raw) > 2048 {
		return newErr(KindURL, "ссылка слишком длинная")
	}
	return nil
}

// MaskURL hides the subscription token for display.
func MaskURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	path := u.Path
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) > 1 {
		last := segs[len(segs)-1]
		if len(last) > 6 {
			last = last[:3] + "…" + last[len(last)-3:]
		} else if last != "" {
			last = "…"
		}
		segs = append(segs[:len(segs)-1], last)
		path = "/" + strings.Join(segs, "/")
	}
	masked := u.Host + path
	if u.RawQuery != "" {
		masked += "?•••"
	}
	return "https://" + masked
}

// Fetch downloads the subscription body.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	r, err := f.FetchWithMeta(ctx, rawURL, "")
	if err != nil {
		return nil, err
	}
	return r.Body, nil
}

// FetchResult is a downloaded subscription plus provider metadata.
type FetchResult struct {
	Body     []byte
	Expire   time.Time
	Upload   int64
	Download int64
	Total    int64
}

// FetchWithMeta downloads the body and parses Subscription-Userinfo.
//
// Some providers (BlaBla/BuyVPN-style panels) refuse to hand out real VLESS
// links unless the client identifies itself with an X-HWID header; without it
// they return a single placeholder node named "App not supported". We send the
// per-install identifier and, if the body still looks like that placeholder,
// retry once with the client name those panels expect.
func (f *Fetcher) FetchWithMeta(ctx context.Context, rawURL, hwid string) (*FetchResult, error) {
	res, err := f.fetch(ctx, rawURL, hwid, userAgent)
	if err != nil {
		return nil, err
	}
	if looksUnsupported(res.Body) {
		if res2, err2 := f.fetch(ctx, rawURL, hwid, clientUA); err2 == nil {
			return res2, nil
		}
	}
	return res, nil
}

func (f *Fetcher) fetch(ctx context.Context, rawURL, hwid, ua string) (*FetchResult, error) {
	if err := ValidateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
	if err != nil {
		return nil, newErr(KindURL, "не удалось создать запрос")
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	if hwid != "" {
		req.Header.Set("X-HWID", hwid)
		req.Header.Set("X-Device-OS", "webOS")
		req.Header.Set("X-Device-Model", "LG TV")
		req.Header.Set("X-Ver-OS", "3.9.3")
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		if isTimeout(err) {
			return nil, newErr(KindNetwork, "сервер подписки не ответил вовремя")
		}
		return nil, newErr(KindNetwork, "нет соединения с сервером подписки")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &Error{Kind: KindHTTP, Status: resp.StatusCode,
			Message: fmt.Sprintf("сервер подписки ответил HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, newErr(KindNetwork, "ошибка чтения ответа подписки")
	}
	if len(body) > maxBodyBytes {
		return nil, newErr(KindInvalid, "ответ подписки слишком большой")
	}
	if len(body) == 0 {
		return nil, newErr(KindEmpty, "сервер вернул пустой ответ")
	}
	res := &FetchResult{Body: body}
	parseUserinfo(resp.Header.Get("Subscription-Userinfo"), res)
	return res, nil
}

// looksUnsupported detects the placeholder body HWID-gated panels return.
func looksUnsupported(body []byte) bool {
	low := strings.ToLower(string(body))
	return strings.Contains(low, "app%20not%20supported") || strings.Contains(low, "app not supported")
}

// parseUserinfo reads `upload=1; download=2; total=3; expire=1700000000`.
func parseUserinfo(h string, r *FetchResult) {
	if h == "" {
		return
	}
	for _, part := range strings.Split(h, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "upload":
			r.Upload = val
		case "download":
			r.Download = val
		case "total":
			r.Total = val
		case "expire":
			if val > 0 {
				r.Expire = time.Unix(val, 0).UTC()
			}
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return ne.Timeout()
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout")
}

var (
	reScheme  = regexp.MustCompile(`(?i)vless://`)
	reSpace   = regexp.MustCompile(`\s+`)
	reHTMLish = regexp.MustCompile(`(?is)^\s*(<!doctype|<html|<head|<body)`)
)

// DecodeBody turns a subscription body into a plain text list of URIs.
// Both plain text and Base64 / Base64URL (padded or not) are accepted.
func DecodeBody(body []byte) (text string, wasBase64 bool, err error) {
	s := strings.TrimPrefix(string(body), "\ufeff")
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false, newErr(KindEmpty, "ответ подписки пуст")
	}
	if reHTMLish.MatchString(s) {
		return "", false, newErr(KindHTML, "вместо подписки получена веб-страница (проверьте ссылку)")
	}
	if strings.Contains(strings.ToLower(s), "vless://") {
		return s, false, nil
	}

	compact := reSpace.ReplaceAllString(s, "")
	candidates := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	}
	for _, enc := range candidates {
		dec, derr := enc.DecodeString(compact)
		if derr != nil || len(dec) == 0 {
			// Some providers base64 a JSON or plain list with newlines; retry
			// after removing padding characters only.
			continue
		}
		out := string(dec)
		if strings.Contains(strings.ToLower(out), "://") {
			return out, true, nil
		}
	}
	return "", false, newErr(KindDecode, "не удалось декодировать подписку (ни текст, ни Base64)")
}

// Extract parses all VLESS URIs from decoded subscription text.
func Extract(text string) ([]model.Node, []Reject) {
	var nodes []model.Node
	var rejects []Reject
	seen := map[string]bool{}

	// Splitting on the scheme (instead of regex matching the whole URI) also
	// handles providers that concatenate URIs without separators.
	parts := reScheme.Split(text, -1)
	for i, part := range parts[1:] {
		raw := strings.TrimSpace(part)
		if j := strings.IndexAny(raw, " \t\r\n\"'<>"); j >= 0 {
			raw = raw[:j]
		}
		if raw == "" {
			continue
		}
		res, err := ParseVLESS("vless://" + raw)
		if err != nil {
			rejects = append(rejects, Reject{Index: i + 1, Reason: err.Error()})
			continue
		}
		if seen[res.Node.ID] {
			continue
		}
		seen[res.Node.ID] = true
		nodes = append(nodes, res.Node)
	}
	SortNodes(nodes)
	return nodes, rejects
}

// SortNodes orders nodes by country then name for a stable UI list.
func SortNodes(nodes []model.Node) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if a.CountryName != b.CountryName {
			return a.CountryName < b.CountryName
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
}

// ParseBody runs the full offline pipeline: decode + extract.
func ParseBody(body []byte) (nodes []model.Node, rejects []Reject, wasBase64 bool, err error) {
	text, enc, err := DecodeBody(body)
	if err != nil {
		return nil, nil, enc, err
	}
	nodes, rejects = Extract(text)
	if len(nodes) == 0 {
		if len(rejects) > 0 {
			return nil, rejects, enc, newErr(KindInvalid,
				"в подписке нет валидных VLESS-серверов (отклонено: %d)", len(rejects))
		}
		return nil, rejects, enc, newErr(KindEmpty, "в подписке не найдено ни одного VLESS-сервера")
	}
	return nodes, rejects, enc, nil
}

// Merge keeps previously measured state for nodes that survived a refresh.
func Merge(oldNodes, fresh []model.Node) []model.Node {
	byID := make(map[string]model.Node, len(oldNodes))
	byFP := make(map[string]model.Node, len(oldNodes))
	byName := make(map[string]model.Node, len(oldNodes))
	for _, n := range oldNodes {
		byID[n.ID] = n
		if n.FP != "" {
			byFP[n.FP] = n
		}
		byName[strings.ToLower(n.Name)+"|"+n.Host] = n
	}
	for i := range fresh {
		var prev model.Node
		var ok bool
		if prev, ok = byID[fresh[i].ID]; !ok && fresh[i].FP != "" {
			prev, ok = byFP[fresh[i].FP]
		}
		if !ok {
			prev, ok = byName[strings.ToLower(fresh[i].Name)+"|"+fresh[i].Host]
		}
		if !ok {
			continue
		}
		fresh[i].LatencyMs = prev.LatencyMs
		fresh[i].Alive = prev.Alive
		fresh[i].Checked = prev.Checked
		fresh[i].LastProbe = prev.LastProbe
		fresh[i].LastError = prev.LastError
		// Validity is re-established by config validation after refresh.
		fresh[i].Valid = prev.Valid
	}
	return fresh
}
