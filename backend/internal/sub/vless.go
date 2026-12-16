package sub

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"lgvpn/internal/model"
)

// ParseResult carries warnings that do not invalidate a node.
type ParseResult struct {
	Node     model.Node
	Warnings []string
}

// ErrNotVLESS is returned for lines that are not vless URIs.
var ErrNotVLESS = errors.New("not a vless uri")

// ParseVLESS parses a single vless:// URI.
//
// Supported shape:
//
//	vless://UUID@HOST:PORT?encryption=none&security=reality&sni=...&fp=chrome&pbk=...&sid=...&flow=...&type=tcp#Name
func ParseVLESS(raw string) (ParseResult, error) {
	var res ParseResult
	raw = strings.TrimSpace(raw)
	// Strip a UTF-8 BOM and stray quotes that some providers emit.
	raw = strings.Trim(raw, "\"'")
	if raw == "" {
		return res, ErrNotVLESS
	}
	if !strings.HasPrefix(strings.ToLower(raw), "vless://") {
		return res, ErrNotVLESS
	}
	rest := raw[len("vless://"):]

	// Fragment -> display name.
	name := ""
	if i := strings.LastIndex(rest, "#"); i >= 0 {
		name = rest[i+1:]
		rest = rest[:i]
	}

	// Query.
	q := url.Values{}
	if i := strings.Index(rest, "?"); i >= 0 {
		qraw := rest[i+1:]
		rest = rest[:i]
		parsed, err := url.ParseQuery(qraw)
		if err != nil {
			return res, fmt.Errorf("некорректные параметры URI: %w", err)
		}
		q = parsed
	}

	// userinfo@host:port
	at := strings.LastIndex(rest, "@")
	if at <= 0 {
		return res, errors.New("в URI отсутствует UUID (userinfo@host)")
	}
	userinfo := rest[:at]
	hostport := rest[at+1:]
	if hostport == "" {
		return res, errors.New("в URI отсутствует адрес сервера")
	}

	uuid, err := normalizeUUID(userinfo)
	if err != nil {
		return res, err
	}

	host, portStr, err := splitHostPort(hostport)
	if err != nil {
		return res, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return res, fmt.Errorf("некорректный порт %q", portStr)
	}
	if strings.TrimSpace(host) == "" {
		return res, errors.New("пустой адрес сервера")
	}

	n := model.Node{
		Host:       strings.Trim(host, "[]"),
		Port:       port,
		UUID:       uuid,
		Name:       decodeName(name),
		Network:    firstNonEmpty(strings.ToLower(q.Get("type")), "tcp"),
		Security:   firstNonEmpty(strings.ToLower(q.Get("security")), "none"),
		SNI:        q.Get("sni"),
		Fingerprint: firstNonEmpty(q.Get("fp"), "chrome"),
		PublicKey:  q.Get("pbk"),
		ShortID:    q.Get("sid"),
		Flow:       q.Get("flow"),
		Encryption: firstNonEmpty(q.Get("encryption"), "none"),
		ALPN:       q.Get("alpn"),
		Path:       q.Get("path"),
		HostHeader: q.Get("host"),
		ServiceName: q.Get("serviceName"),
	}
	if n.Network == "raw" {
		n.Network = "tcp"
	}
	if n.Name == "" {
		n.Name = net.JoinHostPort(n.Host, strconv.Itoa(n.Port))
	}
	n.CountryCode, n.CountryName = detectCountry(n.Name)
	n.ID = stableID(n)
	n.FP = fingerprint(n)
	n.Valid = true

	if err := n.Validate(); err != nil {
		return res, err
	}
	if n.PublicKey != "" {
		if err := validateRealityKey(n.PublicKey); err != nil {
			res.Warnings = append(res.Warnings, err.Error())
		}
	}
	if n.Security == "reality" && n.ShortID != "" && !isHex(n.ShortID) {
		res.Warnings = append(res.Warnings, "short id содержит не hex-символы")
	}
	res.Node = n
	return res, nil
}

func splitHostPort(hostport string) (string, string, error) {
	hostport = strings.TrimSpace(hostport)
	if strings.HasPrefix(hostport, "[") {
		end := strings.Index(hostport, "]")
		if end < 0 {
			return "", "", errors.New("некорректный IPv6 адрес")
		}
		host := hostport[1:end]
		rest := hostport[end+1:]
		if !strings.HasPrefix(rest, ":") {
			return "", "", errors.New("не указан порт")
		}
		return host, rest[1:], nil
	}
	i := strings.LastIndex(hostport, ":")
	if i < 0 {
		return hostport, "443", nil
	}
	return hostport[:i], hostport[i+1:], nil
}

func normalizeUUID(s string) (string, error) {
	s = strings.TrimSpace(s)
	plain := strings.ReplaceAll(s, "-", "")
	if len(plain) != 32 || !isHex(plain) {
		return "", errors.New("некорректный UUID")
	}
	return strings.ToLower(plain[0:8] + "-" + plain[8:12] + "-" + plain[12:16] + "-" + plain[16:20] + "-" + plain[20:32]), nil
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.Is(unicode.Hex_Digit, r) {
			return false
		}
	}
	return true
}

func validateRealityKey(pbk string) error {
	if len(pbk) < 20 || len(pbk) > 64 {
		return errors.New("public key reality имеет подозрительную длину")
	}
	for _, r := range pbk {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '=') {
			return errors.New("public key reality содержит недопустимые символы")
		}
	}
	return nil
}

func decodeName(fragment string) string {
	if fragment == "" {
		return ""
	}
	n, err := url.QueryUnescape(fragment)
	if err != nil {
		n = fragment
	}
	n = strings.TrimSpace(strings.ReplaceAll(n, "+", " "))
	return strings.Join(strings.Fields(n), " ")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func stableID(n model.Node) string {
	h := sha256.Sum256([]byte("lgvpn-node-v1|" + n.UUID + "|" + strings.ToLower(n.Host) + "|" + strconv.Itoa(n.Port)))
	return hex.EncodeToString(h[:8])
}

func fingerprint(n model.Node) string {
	h := sha256.Sum256([]byte("lgvpn-fp-v1|" + n.UUID + "|" + n.PublicKey + "|" + n.SNI + "|" + n.ShortID))
	return hex.EncodeToString(h[:8])
}
