package importer

import (
	"errors"
	"strings"

	"lgvpn/internal/model"
)

// ParseHTTP parses http:// and https:// proxy links.
func ParseHTTP(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	lower := strings.ToLower(raw)
	scheme := ""
	switch {
	case strings.HasPrefix(lower, "https://"):
		scheme = "https"
	case strings.HasPrefix(lower, "http://"):
		scheme = "http"
	default:
		return res, errors.New("not an http proxy uri")
	}
	parsedScheme, body, name, q, err := splitAnyURI(raw)
	if err != nil {
		return res, err
	}
	if parsedScheme != "http" && parsedScheme != "https" {
		return res, errors.New("not an http proxy uri")
	}
	if insecureRequested(q) {
		return res, errors.New("небезопасный TLS (insecure) не поддерживается")
	}
	if t := lowerTrim(qGetFold(q, "type")); t != "" && t != "tcp" && t != "raw" && t != "none" {
		return res, errors.New("неподдерживаемый транспорт HTTP-прокси")
	}
	userinfo, hostport, hasUser := splitUserinfoAt(body)
	if i := strings.Index(hostport, "/"); i >= 0 {
		path := hostport[i:]
		hostport = hostport[:i]
		if path != "/" {
			return res, errors.New("HTTP-прокси с путём не поддерживается")
		}
	}
	var username, password string
	if hasUser && userinfo != "" {
		if u, p, ok := strings.Cut(userinfo, ":"); ok {
			username, password = unescapeUserinfo(u), unescapeUserinfo(p)
		} else {
			username = unescapeUserinfo(userinfo)
		}
	}
	defaultPort := 80
	security := "none"
	if scheme == "https" {
		defaultPort = 443
		security = "tls"
	}
	if qs := lowerTrim(qGetFold(q, "security")); qs != "" {
		if qs != security && !(qs == "none" && security == "none") {
			return res, errors.New("неподдерживаемый тип безопасности HTTP-прокси")
		}
	}
	host, port, err := splitHostPortDefault(hostport, defaultPort)
	if err != nil {
		return res, err
	}
	n := model.Node{
		Protocol:    "http",
		Host:        host,
		Port:        port,
		Username:    username,
		Password:    password,
		Name:        name,
		Security:    security,
		SNI:         qGetFold(q, "sni", "peer"),
		ALPN:        parseALPN(qGetFold(q, "alpn")),
		Fingerprint: qGetFold(q, "fp"),
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	res.Node = node
	return res, nil
}
