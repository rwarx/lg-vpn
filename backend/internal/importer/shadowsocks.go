package importer

import (
	"errors"
	"strings"

	"lgvpn/internal/model"
)

// ParseShadowsocks parses SIP002 and legacy ss:// links.
func ParseShadowsocks(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	if raw == "" || !strings.HasPrefix(strings.ToLower(raw), "ss://") {
		return res, errors.New("not a shadowsocks uri")
	}
	_, body, name, q, err := splitAnyURI(raw)
	if err != nil {
		return res, err
	}
	if strings.TrimSpace(qGetFold(q, "plugin")) != "" {
		return res, errors.New("Shadowsocks с плагином не поддерживается")
	}
	for k := range q {
		if strings.EqualFold(k, "plugin") || strings.EqualFold(k, "plugin-opts") || strings.EqualFold(k, "plugin_opts") {
			return res, errors.New("Shadowsocks с плагином не поддерживается")
		}
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return res, errors.New("Shadowsocks: пустая ссылка")
	}

	var userinfo, hostport string
	if at := strings.LastIndex(body, "@"); at >= 0 {
		userinfo = body[:at]
		hostport = body[at+1:]
	} else {
		// Legacy format: base64(method:password@host:port)
		dec, derr := decodeBase64Flexible(body)
		if derr != nil {
			return res, errors.New("Shadowsocks: некорректные данные ссылки")
		}
		plain := strings.TrimSpace(string(dec))
		at := strings.LastIndex(plain, "@")
		if at < 0 {
			return res, errors.New("Shadowsocks: в ссылке нет адреса сервера")
		}
		userinfo = plain[:at]
		hostport = plain[at+1:]
	}
	if userinfo == "" {
		return res, errors.New("Shadowsocks: не указан метод и пароль")
	}

	var method, password string
	if strings.Contains(userinfo, ":") {
		method, password, _ = strings.Cut(userinfo, ":")
		method = lowerTrim(unescapeUserinfo(method))
		password = unescapeUserinfo(password)
	} else {
		dec, derr := decodeBase64Flexible(userinfo)
		if derr != nil {
			return res, errors.New("Shadowsocks: некорректные данные метода и пароля")
		}
		plain := string(dec)
		if !strings.Contains(plain, ":") {
			return res, errors.New("Shadowsocks: некорректные данные метода и пароля")
		}
		method, password, _ = strings.Cut(plain, ":")
		method = lowerTrim(method)
		password = unescapeUserinfo(password)
	}
	if method == "" || password == "" {
		return res, errors.New("Shadowsocks: пустой метод или пароль")
	}

	host, port, err := splitHostPortDefault(hostport, 8388)
	if err != nil {
		return res, err
	}

	n := model.Node{
		Protocol: "shadowsocks",
		Host:     host,
		Port:     port,
		Method:   method,
		Password: password,
		Name:     name,
		Security: "none",
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	res.Node = node
	return res, nil
}
