package importer

import (
	"errors"
	"strings"

	"lgvpn/internal/model"
)

// ParseSOCKS parses socks://, socks5://, socks5h://, socks4:// and socks4a://
// proxy links. Credentials may be plain user:pass or base64(user:pass).
func ParseSOCKS(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	lower := strings.ToLower(raw)
	version := ""
	for _, pref := range []struct{ prefix, v string }{
		{"socks5h://", "5"}, {"socks5://", "5"}, {"socks4a://", "4a"}, {"socks4://", "4"}, {"socks://", "5"},
	} {
		if strings.HasPrefix(lower, pref.prefix) {
			version = pref.v
			break
		}
	}
	if version == "" {
		return res, errors.New("not a socks uri")
	}
	_, body, name, q, err := splitAnyURI(raw)
	if err != nil {
		return res, err
	}
	if qGetFold(q, "security") != "" && lowerTrim(qGetFold(q, "security")) != "none" {
		return res, errors.New("SOCKS с TLS не поддерживается")
	}
	if parseTruthy(qGetFold(q, "tls")) || insecureRequested(q) {
		return res, errors.New("SOCKS с TLS не поддерживается")
	}
	if t := lowerTrim(qGetFold(q, "type")); t != "" && t != "tcp" && t != "raw" {
		return res, errors.New("неподдерживаемый транспорт SOCKS")
	}
	userinfo, hostport, hasUser := splitUserinfoAt(body)
	var username, password string
	if hasUser && userinfo != "" {
		if strings.Contains(userinfo, ":") {
			u, p, _ := strings.Cut(unescapeUserinfo(userinfo), ":")
			username, password = u, p
		} else if dec, derr := decodeBase64Flexible(unescapeUserinfo(userinfo)); derr == nil {
			plain := string(dec)
			if u, p, ok := strings.Cut(plain, ":"); ok {
				username, password = unescapeUserinfo(u), unescapeUserinfo(p)
			} else {
				username = unescapeUserinfo(plain)
			}
		} else {
			username = unescapeUserinfo(userinfo)
		}
	}
	host, port, err := splitHostPortDefault(hostport, 1080)
	if err != nil {
		return res, err
	}
	if version == "4" || version == "4a" {
		password = ""
	}
	n := model.Node{
		Protocol:     "socks",
		Host:         host,
		Port:         port,
		Username:     username,
		Password:     password,
		SocksVersion: version,
		Name:         name,
		Security:     "none",
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	res.Node = node
	return res, nil
}
