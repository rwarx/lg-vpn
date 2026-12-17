package importer

import (
	"errors"
	"strings"

	"lgvpn/internal/model"
)

// ParseTUIC parses tuic://UUID:PASSWORD@HOST:PORT?...#Name.
func ParseTUIC(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	if raw == "" || !strings.HasPrefix(strings.ToLower(raw), "tuic://") {
		return res, errors.New("not a tuic uri")
	}
	_, body, name, q, err := splitAnyURI(raw)
	if err != nil {
		return res, err
	}
	if insecureRequested(q) {
		return res, errors.New("небезопасный TLS (insecure) не поддерживается")
	}
	if parseTruthy(qGetFold(q, "disable_sni", "disable-sni")) {
		return res, errors.New("TUIC: disable_sni не поддерживается")
	}
	if parseTruthy(qGetFold(q, "udp_over_stream", "udp-over-stream")) {
		return res, errors.New("TUIC: udp_over_stream не поддерживается")
	}
	if parseTruthy(qGetFold(q, "zero_rtt_handshake", "zero-rtt-handshake")) {
		return res, errors.New("TUIC: zero_rtt_handshake не поддерживается")
	}
	userinfo, hostport, hasUser := splitUserinfoAt(body)
	if !hasUser || strings.TrimSpace(userinfo) == "" {
		return res, errors.New("TUIC: не указаны UUID и пароль")
	}
	decodedUser := unescapeUserinfo(userinfo)
	rawUUID, password, ok := strings.Cut(decodedUser, ":")
	if !ok || rawUUID == "" || password == "" {
		return res, errors.New("TUIC: не указаны UUID и пароль")
	}
	uuid, err := normalizeUUID(rawUUID)
	if err != nil {
		return res, err
	}
	host, port, err := splitHostPortDefault(hostport, 443)
	if err != nil {
		return res, err
	}
	n := model.Node{
		Protocol:          "tuic",
		Host:              host,
		Port:              port,
		UUID:              uuid,
		Password:          password,
		Name:              name,
		Security:          "tls",
		SNI:               qGetFold(q, "sni", "peer"),
		ALPN:              parseALPN(qGetFold(q, "alpn")),
		CongestionControl: lowerTrim(qGetFold(q, "congestion_control", "congestion-controller", "cc")),
		UDPRelayMode:      lowerTrim(qGetFold(q, "udp_relay_mode")),
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	res.Node = node
	return res, nil
}
