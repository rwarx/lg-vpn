package importer

import (
	"errors"
	"fmt"
	"strings"

	"lgvpn/internal/model"
)

// ParseTrojan parses trojan://PASSWORD@HOST:PORT?...#Name.
func ParseTrojan(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	if raw == "" || !strings.HasPrefix(strings.ToLower(raw), "trojan://") {
		return res, errors.New("not a trojan uri")
	}
	body, name, q, err := splitURIParts(raw, "trojan://")
	if err != nil {
		return res, err
	}
	userinfo, hostport, hasUser := splitUserinfoAt(body)
	if !hasUser || strings.TrimSpace(userinfo) == "" {
		return res, errors.New("Trojan: пустой пароль")
	}
	password := unescapeUserinfo(userinfo)
	if password == "" {
		return res, errors.New("Trojan: пустой пароль")
	}
	host, port, err := splitHostPortDefault(hostport, 443)
	if err != nil {
		return res, err
	}
	if insecureRequested(q) {
		return res, errors.New("небезопасный TLS (insecure) не поддерживается")
	}
	network := lowerTrim(firstNonEmpty(qGetFold(q, "type"), "tcp"))
	if network == "raw" {
		network = "tcp"
	}
	if headerType := lowerTrim(qGetFold(q, "headerType", "header_type")); network == "tcp" && headerType != "" && headerType != "none" {
		return res, fmt.Errorf("неподдерживаемый транспорт %q", "tcp+"+headerType)
	}
	if network == "grpc" {
		if mode := lowerTrim(qGetFold(q, "mode")); mode != "" && mode != "gun" {
			return res, fmt.Errorf("неподдерживаемый режим gRPC %q", mode)
		}
	}
	security := lowerTrim(firstNonEmpty(qGetFold(q, "security"), "tls"))
	if security == "none" || security == "reality" {
		return res, fmt.Errorf("Trojan поддерживается только с TLS (получено %q)", security)
	}
	if security != "tls" {
		return res, fmt.Errorf("неподдерживаемый тип безопасности %q", security)
	}

	serviceName := ""
	path := qGetFold(q, "path")
	hostHeader := qGetFold(q, "host")
	if network == "grpc" {
		serviceName = firstNonEmpty(qGetFold(q, "serviceName", "service_name"), path)
		path = ""
		hostHeader = ""
	}

	n := model.Node{
		Protocol:    "trojan",
		Host:        host,
		Port:        port,
		Password:    password,
		Name:        name,
		Network:     network,
		Security:    "tls",
		SNI:         qGetFold(q, "sni", "peer"),
		Fingerprint: firstNonEmpty(qGetFold(q, "fp"), "chrome"),
		ALPN:        parseALPN(qGetFold(q, "alpn")),
		Path:        path,
		HostHeader:  hostHeader,
		ServiceName: serviceName,
	}
	if n.Network == "ws" && n.SNI == "" && n.HostHeader != "" {
		n.SNI = n.HostHeader
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	res.Node = node
	return res, nil
}
