package importer

import (
	"errors"
	"strings"

	"lgvpn/internal/model"
)

// ParseHysteria2 parses hysteria2:// (and the hy2:// alias) share links.
func ParseHysteria2(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	lower := strings.ToLower(raw)
	if raw == "" || (!strings.HasPrefix(lower, "hysteria2://") && !strings.HasPrefix(lower, "hy2://")) {
		return res, errors.New("not a hysteria2 uri")
	}
	scheme, body, name, q, err := splitAnyURI(raw)
	if err != nil {
		return res, err
	}
	if scheme != "hysteria2" && scheme != "hy2" {
		return res, errors.New("not a hysteria2 uri")
	}
	if insecureRequested(q) {
		return res, errors.New("небезопасный TLS (insecure) не поддерживается")
	}
	if qGetFold(q, "pinSHA256", "pin_sha256") != "" {
		return res, errors.New("Hysteria2: закрепление сертификата (pinSHA256) не поддерживается")
	}
	if qGetFold(q, "mport", "server_ports") != "" {
		return res, errors.New("Hysteria2: перебор портов (mport) не поддерживается")
	}
	userinfo, hostport, hasUser := splitUserinfoAt(body)
	password := ""
	if hasUser && userinfo != "" {
		password = unescapeUserinfo(userinfo)
	}
	if password == "" {
		password = unescapeUserinfo(qGetFold(q, "auth"))
	}
	if password == "" {
		return res, errors.New("Hysteria2: пустой пароль")
	}
	host, port, err := splitHostPortDefault(hostport, 443)
	if err != nil {
		return res, err
	}

	up, _, err := parseOptionalInt(q, "upmbps", "up_mbps", "up")
	if err != nil {
		return res, errors.New("Hysteria2: некорректная полоса пропускания")
	}
	down, _, err := parseOptionalInt(q, "downmbps", "down_mbps", "down")
	if err != nil {
		return res, errors.New("Hysteria2: некорректная полоса пропускания")
	}
	obfs := lowerTrim(qGetFold(q, "obfs"))
	obfsPassword := qGetFold(q, "obfs-password", "obfs_password")
	if obfs != "" && obfs != "salamander" {
		return res, errors.New("неподдерживаемый obfs Hysteria2")
	}

	n := model.Node{
		Protocol:     "hysteria2",
		Host:         host,
		Port:         port,
		Password:     password,
		Name:         name,
		Security:     "tls",
		SNI:          qGetFold(q, "sni", "peer"),
		ALPN:         parseALPN(qGetFold(q, "alpn")),
		ObfsType:     obfs,
		ObfsPassword: obfsPassword,
		UpMbps:       up,
		DownMbps:     down,
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	res.Node = node
	return res, nil
}
