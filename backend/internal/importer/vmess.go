package importer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"lgvpn/internal/model"
)

// ParseVMess parses the standard vmess://BASE64(JSON) share format.
func ParseVMess(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	if raw == "" || !strings.HasPrefix(strings.ToLower(raw), "vmess://") {
		return res, errors.New("not a vmess uri")
	}
	rest := raw[len("vmess://"):]
	fragName := ""
	if i := strings.LastIndex(rest, "#"); i >= 0 {
		fragName = decodeName(rest[i+1:])
		rest = rest[:i]
	}
	if i := strings.Index(rest, "?"); i >= 0 {
		rest = rest[:i]
	}
	dec, err := decodeBase64Flexible(rest)
	if err != nil {
		return res, errors.New("VMess: некорректный формат ссылки")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(dec, &m); err != nil || m == nil {
		return res, errors.New("VMess: некорректный JSON в ссылке")
	}

	add := strings.TrimSpace(rawText(m, "add"))
	if add == "" {
		return res, errors.New("VMess: не указан адрес сервера")
	}
	port, ok, _ := rawInt(m, "port")
	if !ok || port < 1 || port > 65535 {
		return res, errors.New("VMess: некорректный порт сервера")
	}
	uuid, err := normalizeUUID(rawText(m, "id"))
	if err != nil {
		return res, err
	}
	aid, _, _ := rawInt(m, "aid")
	if aid < 0 || aid > 65535 {
		return res, errors.New("VMess: некорректный alterId")
	}
	if rawBool(m, "allowInsecure", "allow_insecure", "insecure", "skip-cert-verify") {
		return res, errors.New("небезопасный TLS (insecure) не поддерживается")
	}

	tlsMode := lowerTrim(rawText(m, "tls"))
	security := "none"
	switch tlsMode {
	case "", "none":
		security = "none"
	case "tls":
		security = "tls"
	default:
		return res, fmt.Errorf("неподдерживаемый тип безопасности %q", tlsMode)
	}

	network := lowerTrim(rawText(m, "net"))
	switch network {
	case "", "tcp", "raw":
		network = "tcp"
	}
	headerType := lowerTrim(rawText(m, "type"))
	if network == "tcp" && headerType != "" && headerType != "none" {
		return res, fmt.Errorf("неподдерживаемый транспорт %q", "tcp+"+headerType)
	}
	if network == "grpc" && headerType == "multi" {
		return res, errors.New("неподдерживаемый режим gRPC multi")
	}

	hostHeader := strings.TrimSpace(rawText(m, "host"))
	path := rawText(m, "path")
	serviceName := ""
	if network == "grpc" {
		serviceName = firstNonEmpty(rawText(m, "serviceName", "service_name"), path)
		path = ""
		hostHeader = ""
	}
	if network != "ws" {
		if network == "tcp" {
			hostHeader = ""
		}
		if network == "grpc" {
			path = ""
		}
	}
	name := firstNonEmpty(strings.TrimSpace(rawText(m, "ps")), fragName)

	n := model.Node{
		Protocol:      "vmess",
		Host:          add,
		Port:          port,
		UUID:          uuid,
		Name:          name,
		VMessSecurity: lowerTrim(firstNonEmpty(rawText(m, "scy"), "auto")),
		AlterID:       aid,
		Network:       network,
		Security:      security,
		SNI:           strings.TrimSpace(rawText(m, "sni")),
		Fingerprint:   firstNonEmpty(rawText(m, "fp"), "chrome"),
		ALPN:          parseALPN(rawText(m, "alpn")),
		Path:          path,
		HostHeader:    hostHeader,
		ServiceName:   serviceName,
	}
	if security == "tls" && n.SNI == "" && network == "ws" && n.HostHeader != "" {
		n.SNI = n.HostHeader
	}
	node, err := finalizeNode(n)
	if err != nil {
		return res, err
	}
	res.Node = node
	return res, nil
}
