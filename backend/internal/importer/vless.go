package importer

import (
	"errors"
	"fmt"
	"strings"

	"lgvpn/internal/model"
)

// ErrNotVLESS is returned for lines that are not vless URIs.
var ErrNotVLESS = errors.New("not a vless uri")

// ParseVLESS parses a single vless:// URI.
//
// Supported shape:
//
//	vless://UUID@HOST:PORT?encryption=none&security=reality&sni=...&fp=chrome&pbk=...&sid=...&flow=...&type=tcp#Name
func ParseVLESS(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	if raw == "" || !strings.HasPrefix(strings.ToLower(raw), "vless://") {
		return res, ErrNotVLESS
	}
	body, name, q, err := splitURIParts(raw, "vless://")
	if err != nil {
		return res, err
	}
	userinfo, hostport, hasUser := splitUserinfoAt(body)
	if !hasUser || strings.TrimSpace(userinfo) == "" {
		return res, errors.New("в URI отсутствует UUID (userinfo@host)")
	}
	if strings.TrimSpace(hostport) == "" {
		return res, errors.New("в URI отсутствует адрес сервера")
	}
	uuid, err := normalizeUUID(userinfo)
	if err != nil {
		return res, err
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
	if bt := lowerTrim(qGetFold(q, "packetEncoding", "packet_encoding")); bt != "" {
		// VLESS UDP packet encoding is a client-only optimisation that the
		// engine chooses itself; an explicit unsupported value is rejected.
		if bt != "none" && bt != "packetaddr" && bt != "xudp" {
			return res, errors.New("неподдерживаемый packet encoding")
		}
	}

	n := model.Node{
		Protocol:    "vless",
		Host:        host,
		Port:        port,
		UUID:        uuid,
		Name:        name,
		Network:     network,
		Security:    lowerTrim(firstNonEmpty(qGetFold(q, "security"), "none")),
		SNI:         qGetFold(q, "sni", "peer"),
		Fingerprint: firstNonEmpty(qGetFold(q, "fp"), "chrome"),
		PublicKey:   qGetFold(q, "pbk"),
		ShortID:     qGetFold(q, "sid"),
		Flow:        qGetFold(q, "flow"),
		Encryption:  firstNonEmpty(qGetFold(q, "encryption"), "none"),
		ALPN:        parseALPN(qGetFold(q, "alpn")),
		Path:        qGetFold(q, "path"),
		HostHeader:  qGetFold(q, "host"),
		ServiceName: firstNonEmpty(qGetFold(q, "serviceName", "service_name")),
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	if node.PublicKey != "" {
		if err := validateRealityKey(node.PublicKey); err != nil {
			res.Warnings = append(res.Warnings, err.Error())
		}
	}
	if node.Security == "reality" && node.ShortID != "" && !isHex(node.ShortID) {
		res.Warnings = append(res.Warnings, "short id содержит не hex-символы")
	}
	res.Node = node
	return res, nil
}
