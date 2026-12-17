package importer

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"lgvpn/internal/model"
)

func splitHostPortDefault(hostport string, defaultPort int) (string, int, error) {
	hostport = strings.TrimSpace(hostport)
	// Some URI shapes leave a trailing slash after host:port once the query
	// is stripped (hysteria2://host:443/?sni=...).
	hostport = strings.TrimSuffix(hostport, "/")
	if hostport == "" {
		return "", 0, errors.New("не указан адрес сервера")
	}
	var host, portStr string
	if strings.HasPrefix(hostport, "[") {
		end := strings.Index(hostport, "]")
		if end < 0 {
			return "", 0, errors.New("некорректный IPv6 адрес")
		}
		host = hostport[1:end]
		rest := hostport[end+1:]
		if rest == "" {
			portStr = strconv.Itoa(defaultPort)
		} else if strings.HasPrefix(rest, ":") {
			portStr = rest[1:]
		} else {
			return "", 0, errors.New("некорректный адрес сервера")
		}
	} else {
		i := strings.LastIndex(hostport, ":")
		if i < 0 {
			host = hostport
			portStr = strconv.Itoa(defaultPort)
		} else {
			host = hostport[:i]
			portStr = hostport[i+1:]
			// Bare IPv6 without brackets has several colons. Treat the last
			// group as host only when everything is hex/colons; otherwise the
			// last colon was a port separator.
			if strings.Count(hostport, ":") > 1 && !isBareIPv6(host) {
				return "", 0, errors.New("IPv6 адрес должен быть в квадратных скобках")
			}
			if strings.Count(hostport, ":") > 1 {
				return "", 0, errors.New("IPv6 адрес должен быть в квадратных скобках")
			}
		}
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", 0, errors.New("пустой адрес сервера")
	}
	port := defaultPort
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("некорректный порт %q", portStr)
		}
		port = p
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("некорректный порт сервера")
	}
	return host, port, nil
}

func isBareIPv6(s string) bool {
	// Only used to distinguish an unbracketed IPv6 address from host:port.
	// Such addresses are rejected, so this only helps produce a clearer error.
	return strings.Count(s, ":") >= 2 && !strings.ContainsAny(s, "[]")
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

func unescapeUserinfo(s string) string {
	if s == "" {
		return ""
	}
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func lowerTrim(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func splitURIParts(raw, prefix string) (body, name string, q url.Values, err error) {
	if !strings.HasPrefix(strings.ToLower(raw), prefix) {
		return "", "", nil, errors.New("URI другого типа")
	}
	rest := raw[len(prefix):]
	q = url.Values{}
	if i := strings.LastIndex(rest, "#"); i >= 0 {
		name = decodeName(rest[i+1:])
		rest = rest[:i]
	}
	if i := strings.Index(rest, "?"); i >= 0 {
		qraw := rest[i+1:]
		rest = rest[:i]
		parsed, perr := url.ParseQuery(qraw)
		if perr != nil {
			return "", "", nil, errors.New("некорректные параметры URI")
		}
		q = parsed
	}
	return rest, name, q, nil
}

func splitUserinfoAt(body string) (userinfo, hostport string, hasUser bool) {
	if at := strings.LastIndex(body, "@"); at >= 0 {
		return body[:at], body[at+1:], true
	}
	return "", body, false
}

func parseALPN(v string) string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}

func insecureRequested(q url.Values) bool {
	for _, key := range []string{"allowinsecure", "allow_insecure", "insecure", "skip-cert-verify", "skip_cert_verify"} {
		v := lowerTrim(qGetFold(q, key))
		if v == "1" || v == "true" || v == "yes" || v == "on" {
			return true
		}
	}
	return false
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

// finalizeNode computes display metadata and identifiers, then validates the
// node. IDs and fingerprints for VLESS stay byte-for-byte compatible with the
// original VLESS-only parser.
func finalizeNode(n model.Node) (model.Node, error) {
	if n.Name == "" {
		n.Name = n.Endpoint()
	}
	n.CountryCode, n.CountryName = DetectCountry(n.Name)
	if n.Protocol == "" {
		n.Protocol = n.ProtocolID()
	}
	n.ID = stableID(n)
	n.FP = fingerprint(n)
	n.Valid = true
	if err := n.Validate(); err != nil {
		return model.Node{}, err
	}
	return n, nil
}

func stableID(n model.Node) string {
	proto := n.ProtocolID()
	if proto == "vless" {
		h := sha256.Sum256([]byte("lgvpn-node-v1|" + n.UUID + "|" + strings.ToLower(n.Host) + "|" + strconv.Itoa(n.Port)))
		return hex.EncodeToString(h[:8])
	}
	h := sha256.Sum256([]byte("lgvpn-node-v2|" + proto + "|" + n.Security + "|" + n.Network + "|" + credentialSeed(n) + "|" + strings.ToLower(n.Host) + "|" + strconv.Itoa(n.Port)))
	return hex.EncodeToString(h[:8])
}

func fingerprint(n model.Node) string {
	proto := n.ProtocolID()
	if proto == "vless" {
		h := sha256.Sum256([]byte("lgvpn-fp-v1|" + n.UUID + "|" + n.PublicKey + "|" + n.SNI + "|" + n.ShortID))
		return hex.EncodeToString(h[:8])
	}
	h := sha256.Sum256([]byte("lgvpn-fp-v2|" + proto + "|" + n.Security + "|" + n.Network + "|" + credentialSeed(n) + "|" + n.PublicKey + "|" + n.SNI + "|" + n.ShortID))
	return hex.EncodeToString(h[:8])
}

func decodeBase64Flexible(s string) ([]byte, error) {
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	if compact == "" {
		return nil, errors.New("пустые base64-данные")
	}
	encs := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	}
	for _, enc := range encs {
		dec, err := enc.DecodeString(compact)
		if err == nil && len(dec) > 0 {
			return dec, nil
		}
	}
	return nil, errors.New("некорректные base64-данные")
}

// splitAnyURI splits scheme://body?query#name for any scheme.
func splitAnyURI(raw string) (scheme, body, name string, q url.Values, err error) {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return "", "", "", nil, errors.New("URI без схемы")
	}
	scheme = strings.ToLower(raw[:i])
	rest := raw[i+3:]
	q = url.Values{}
	if j := strings.LastIndex(rest, "#"); j >= 0 {
		name = decodeName(rest[j+1:])
		rest = rest[:j]
	}
	if j := strings.Index(rest, "?"); j >= 0 {
		parsed, perr := url.ParseQuery(rest[j+1:])
		if perr != nil {
			return "", "", "", nil, errors.New("некорректные параметры URI")
		}
		rest = rest[:j]
		q = parsed
	}
	return scheme, rest, name, q, nil
}

func qGetFold(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	for _, k := range keys {
		for qk, vals := range q {
			if strings.EqualFold(qk, k) && len(vals) > 0 && vals[0] != "" {
				return vals[0]
			}
		}
	}
	return ""
}

func parseTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func parseOptionalInt(q url.Values, keys ...string) (int, bool, error) {
	v := strings.TrimSpace(qGetFold(q, keys...))
	if v == "" {
		return 0, false, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, true, errors.New("некорректное числовое значение параметра")
	}
	return n, true, nil
}

func credentialSeed(n model.Node) string {
	switch n.ProtocolID() {
	case "vless", "vmess":
		return n.UUID
	case "trojan", "hysteria2":
		return n.Password
	case "shadowsocks":
		return n.Method + ":" + n.Password
	case "tuic":
		return n.UUID + ":" + n.Password
	case "socks":
		return n.SocksVersion + ":" + n.Username + ":" + n.Password
	case "http":
		return n.Security + ":" + n.Username + ":" + n.Password
	default:
		return n.UUID + ":" + n.Username + ":" + n.Password
	}
}
