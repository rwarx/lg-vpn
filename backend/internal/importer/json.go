package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"lgvpn/internal/model"
)

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return fmt.Sprintf("%v", x)
	}
	return ""
}

func asHeaderString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		if len(x) > 0 {
			return strings.TrimSpace(asString(x[0]))
		}
	}
	return ""
}

func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return int(i), true
		}
		if f, err := x.Float64(); err == nil {
			return int(f), true
		}
	case float64:
		return int(x), true
	case string:
		var n json.Number = json.Number(strings.TrimSpace(x))
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case json.Number:
		return x.String() != "0" && x.String() != ""
	case float64:
		return x != 0
	case string:
		return parseTruthy(x)
	}
	return false
}

func mapGet(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func mapGetFold(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	for _, k := range keys {
		for mk, v := range m {
			if strings.EqualFold(mk, k) && v != nil {
				return v
			}
		}
	}
	return nil
}

func mapString(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	return strings.TrimSpace(asString(mapGetFold(m, keys...)))
}

func stringList(v any) string {
	switch x := v.(type) {
	case []any:
		parts := make([]string, 0, len(x))
		for _, it := range x {
			if s := strings.TrimSpace(asString(it)); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	case string:
		return strings.TrimSpace(x)
	}
	return ""
}

func listNonEmpty(v any) bool {
	switch x := v.(type) {
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	case string:
		return strings.TrimSpace(x) != ""
	}
	return v != nil
}

// optionEnabled treats an option object as enabled only when it explicitly
// says enabled=true (or is a truthy scalar). An object with just tuning
// sub-fields is treated as disabled, matching sing-box defaults.
func optionEnabled(v any) bool {
	if v == nil {
		return false
	}
	if m := asMap(v); m != nil {
		if ev := mapGetFold(m, "enabled"); ev != nil {
			return asBool(ev)
		}
		return false
	}
	return asBool(v)
}

func decodeJSONValue(body []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, errors.New("некорректный JSON")
	}
	return root, nil
}

// ParseJSONDocument imports proxies from a sing-box config (outbounds) or an
// Xray config (outbounds / proxies). It returns the parsed nodes and per-entry
// rejects; aux outbounds such as direct/block/selector are skipped silently.
func ParseJSONDocument(body []byte) ([]model.Node, []Reject, error) {
	root, err := decodeJSONValue(body)
	if err != nil {
		return nil, nil, err
	}
	var entries []any
	switch r := root.(type) {
	case map[string]any:
		if v, ok := r["outbounds"]; ok {
			entries = asList(v)
		} else if v, ok := r["proxies"]; ok {
			entries = asList(v)
		} else if _, hasType := r["type"]; hasType {
			entries = []any{r}
		} else if _, hasProto := r["protocol"]; hasProto {
			entries = []any{r}
		} else {
			return nil, nil, errors.New("JSON не содержит outbounds или proxies")
		}
	case []any:
		entries = r
	default:
		return nil, nil, errors.New("JSON не содержит outbounds или proxies")
	}
	if len(entries) == 0 {
		return nil, nil, errors.New("JSON не содержит ни одного подключения")
	}

	var nodes []model.Node
	var rejects []Reject
	seen := map[string]bool{}
	for i, raw := range entries {
		m := asMap(raw)
		if m == nil {
			rejects = append(rejects, Reject{Index: i + 1, Reason: "элемент не является объектом"})
			continue
		}
		var (
			n    model.Node
			skip bool
			perr error
		)
		if _, hasType := m["type"].(string); hasType {
			n, skip, perr = parseSingBoxOutbound(m)
		} else if _, hasProto := m["protocol"].(string); hasProto {
			n, skip, perr = parseXrayProxy(m)
		} else {
			perr = errors.New("не удалось определить формат подключения (нет type/protocol)")
		}
		if skip {
			continue
		}
		if perr != nil {
			rejects = append(rejects, Reject{Index: i + 1, Reason: perr.Error()})
			continue
		}
		if n.ID == "" || seen[n.ID] {
			continue
		}
		seen[n.ID] = true
		nodes = append(nodes, n)
	}
	return nodes, rejects, nil
}

func rejectUnsupportedOutboundOptions(m map[string]any) error {
	if mapString(m, "detour") != "" {
		return errors.New("цепочка detour не поддерживается")
	}
	if optionEnabled(mapGetFold(m, "multiplex")) {
		return errors.New("multiplex не поддерживается")
	}
	if mapString(m, "bind_interface") != "" {
		return errors.New("привязка к интерфейсу (bind_interface) не поддерживается")
	}
	if mapString(m, "domain_strategy") != "" {
		return errors.New("domain_strategy не поддерживается")
	}
	if mapGetFold(m, "domain_resolver") != nil {
		return errors.New("domain_resolver не поддерживается")
	}
	if listNonEmpty(mapGetFold(m, "network")) {
		return errors.New("ограничение сети (network) не поддерживается")
	}
	return nil
}

func optionalIntStrict(m map[string]any, keys ...string) (int, bool, error) {
	v := mapGetFold(m, keys...)
	if v == nil {
		return 0, false, nil
	}
	iv, ok := asInt(v)
	if !ok {
		return 0, false, errors.New("некорректное числовое значение")
	}
	return iv, true, nil
}

func parseSingBoxOutbound(m map[string]any) (model.Node, bool, error) {
	var zero model.Node
	typ := strings.ToLower(mapString(m, "type"))
	switch typ {
	case "direct", "block", "dns", "selector", "urltest", "loadbalance":
		return zero, true, nil
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "socks", "http":
	default:
		return zero, false, fmt.Errorf("неподдерживаемый тип подключения %q", typ)
	}
	if err := rejectUnsupportedOutboundOptions(m); err != nil {
		return zero, false, err
	}

	server := mapString(m, "server")
	port, ok := asInt(mapGet(m, "server_port"))
	if server == "" {
		return zero, false, errors.New("не указан адрес сервера")
	}
	if !ok || port < 1 || port > 65535 {
		return zero, false, errors.New("некорректный порт сервера")
	}
	name := mapString(m, "tag", "name")
	tlsMap := asMap(mapGet(m, "tls"))
	if mapGetFold(m, "tls") != nil && tlsMap == nil {
		return zero, false, errors.New("некорректный блок tls")
	}
	if tlsMap != nil && asBool(mapGetFold(tlsMap, "insecure")) {
		return zero, false, errors.New("небезопасный TLS (insecure) не поддерживается")
	}

	n := model.Node{
		Protocol: typ,
		Name:     name,
		Host:     server,
		Port:     port,
	}

	switch typ {
	case "vless":
		uuid, err := normalizeUUID(mapString(m, "uuid"))
		if err != nil {
			return zero, false, err
		}
		n.UUID = uuid
		n.Flow = mapString(m, "flow")
		if err := checkPacketEncoding(mapString(m, "packet_encoding")); err != nil {
			return zero, false, err
		}
		n.Network = "tcp"
		n.Security = "none"
		if err := applySingBoxTLS(&n, tlsMap, true, false); err != nil {
			return zero, false, err
		}
		if mapGetFold(m, "transport") != nil && asMap(mapGetFold(m, "transport")) == nil {
			return zero, false, errors.New("некорректный блок transport")
		}
		if err := applySingBoxTransport(&n, asMap(mapGet(m, "transport"))); err != nil {
			return zero, false, err
		}
	case "vmess":
		uuid, err := normalizeUUID(mapString(m, "uuid"))
		if err != nil {
			return zero, false, err
		}
		n.UUID = uuid
		n.VMessSecurity = lowerTrim(firstNonEmpty(mapString(m, "security"), "auto"))
		if mapGetFold(m, "alter_id") != nil {
			aid, aok := asInt(mapGetFold(m, "alter_id"))
			if !aok {
				return zero, false, errors.New("VMess: некорректный alter_id")
			}
			n.AlterID = aid
		}
		if asBool(mapGetFold(m, "global_padding")) {
			return zero, false, errors.New("VMess global_padding не поддерживается")
		}
		if asBool(mapGetFold(m, "authenticated_length")) {
			return zero, false, errors.New("VMess authenticated_length не поддерживается")
		}
		if err := checkPacketEncoding(mapString(m, "packet_encoding")); err != nil {
			return zero, false, err
		}
		n.Network = "tcp"
		n.Security = "none"
		if err := applySingBoxTLS(&n, tlsMap, false, false); err != nil {
			return zero, false, err
		}
		if err := applySingBoxTransport(&n, asMap(mapGet(m, "transport"))); err != nil {
			return zero, false, err
		}
	case "trojan":
		n.Password = mapString(m, "password")
		if n.Password == "" {
			return zero, false, errors.New("Trojan: пустой пароль")
		}
		n.Network = "tcp"
		n.Security = "tls"
		if err := applySingBoxTLS(&n, tlsMap, false, true); err != nil {
			return zero, false, err
		}
		if err := applySingBoxTransport(&n, asMap(mapGet(m, "transport"))); err != nil {
			return zero, false, err
		}
	case "shadowsocks":
		if mapString(m, "plugin") != "" || mapString(m, "plugin_opts") != "" {
			return zero, false, errors.New("Shadowsocks с плагином не поддерживается")
		}
		if optionEnabled(mapGetFold(m, "udp_over_tcp")) {
			return zero, false, errors.New("Shadowsocks udp_over_tcp не поддерживается")
		}
		if listNonEmpty(mapGetFold(m, "network")) {
			return zero, false, errors.New("Shadowsocks с ограничением сети не поддерживается")
		}
		n.Method = lowerTrim(mapString(m, "method"))
		n.Password = mapString(m, "password")
		n.Security = "none"
		if tlsMap != nil && asBool(mapGetFold(tlsMap, "enabled")) {
			return zero, false, errors.New("TLS для Shadowsocks не поддерживается")
		}
	case "hysteria2":
		if listNonEmpty(mapGetFold(m, "server_ports")) {
			return zero, false, errors.New("Hysteria2: перебор портов не поддерживается")
		}
		if mapString(m, "hop_interval") != "" || mapString(m, "hop_interval_max") != "" {
			return zero, false, errors.New("Hysteria2: смена портов не поддерживается")
		}
		if mapGetFold(m, "realm") != nil {
			return zero, false, errors.New("Hysteria2: realm не поддерживается")
		}
		if mapString(m, "bbr_profile") != "" {
			return zero, false, errors.New("Hysteria2: bbr_profile не поддерживается")
		}
		if asBool(mapGetFold(m, "brutal_debug")) || asBool(mapGetFold(m, "disable_chrome_parrot")) {
			return zero, false, errors.New("Hysteria2: дополнительная отладка не поддерживается")
		}
		n.Password = mapString(m, "password")
		if n.Password == "" {
			return zero, false, errors.New("Hysteria2: пустой пароль")
		}
		if mapGetFold(m, "up_mbps") != nil {
			v, ok, err := optionalIntStrict(m, "up_mbps")
			if err != nil || !ok {
				return zero, false, errors.New("Hysteria2: некорректная полоса пропускания")
			}
			n.UpMbps = v
		}
		if mapGetFold(m, "down_mbps") != nil {
			v, ok, err := optionalIntStrict(m, "down_mbps")
			if err != nil || !ok {
				return zero, false, errors.New("Hysteria2: некорректная полоса пропускания")
			}
			n.DownMbps = v
		}
		if obfsRaw := mapGetFold(m, "obfs"); obfsRaw != nil {
			obfs := asMap(obfsRaw)
			if obfs == nil {
				return zero, false, errors.New("Hysteria2: некорректный блок obfs")
			}
			n.ObfsType = lowerTrim(mapString(obfs, "type"))
			n.ObfsPassword = mapString(obfs, "password")
		}
		n.Security = "tls"
		if err := applySingBoxTLS(&n, tlsMap, false, true); err != nil {
			return zero, false, err
		}
	case "tuic":
		uuid, err := normalizeUUID(mapString(m, "uuid"))
		if err != nil {
			return zero, false, err
		}
		n.UUID = uuid
		n.Password = mapString(m, "password")
		if n.Password == "" {
			return zero, false, errors.New("TUIC: пустой пароль")
		}
		if asBool(mapGetFold(m, "udp_over_stream")) {
			return zero, false, errors.New("TUIC: udp_over_stream не поддерживается")
		}
		if asBool(mapGetFold(m, "zero_rtt_handshake")) {
			return zero, false, errors.New("TUIC: zero_rtt_handshake не поддерживается")
		}
		if mapGetFold(m, "heartbeat") != nil {
			return zero, false, errors.New("TUIC: heartbeat не поддерживается")
		}
		n.CongestionControl = lowerTrim(mapString(m, "congestion_control"))
		n.UDPRelayMode = lowerTrim(mapString(m, "udp_relay_mode"))
		n.Security = "tls"
		if err := applySingBoxTLS(&n, tlsMap, false, true); err != nil {
			return zero, false, err
		}
	case "socks":
		if optionEnabled(mapGetFold(m, "udp_over_tcp")) {
			return zero, false, errors.New("SOCKS udp_over_tcp не поддерживается")
		}
		ver := mapString(m, "version")
		if ver == "" {
			ver = "5"
		}
		n.SocksVersion = strings.ToLower(ver)
		n.Username = mapString(m, "username")
		n.Password = mapString(m, "password")
		n.Security = "none"
		if tlsMap != nil && asBool(mapGetFold(tlsMap, "enabled")) {
			return zero, false, errors.New("SOCKS с TLS не поддерживается")
		}
	case "http":
		if p := mapString(m, "path"); p != "" && p != "/" {
			return zero, false, errors.New("HTTP-прокси с путём не поддерживается")
		}
		if listNonEmpty(mapGetFold(m, "headers")) {
			return zero, false, errors.New("HTTP-прокси с дополнительными заголовками не поддерживается")
		}
		if v, vok := asInt(mapGetFold(m, "version")); vok && v != 0 {
			return zero, false, errors.New("HTTP-прокси с фиксированной версией не поддерживается")
		}
		if asBool(mapGetFold(m, "disable_version_fallback")) {
			return zero, false, errors.New("HTTP-прокси: disable_version_fallback не поддерживается")
		}
		n.Username = mapString(m, "username")
		n.Password = mapString(m, "password")
		n.Security = "none"
		if err := applySingBoxTLS(&n, tlsMap, false, false); err != nil {
			return zero, false, err
		}
	}
	node, err := finalizeNode(n)
	if err != nil {
		return zero, false, err
	}
	return node, false, nil
}

func checkPacketEncoding(v string) error {
	v = lowerTrim(v)
	if v == "" || v == "none" || v == "packetaddr" || v == "xudp" {
		return nil
	}
	return errors.New("неподдерживаемый packet encoding")
}

func applySingBoxTLS(n *model.Node, t map[string]any, allowReality, requireTLS bool) error {
	if t == nil {
		if requireTLS {
			return fmt.Errorf("%s требует TLS", n.ProtocolLabel())
		}
		return nil
	}
	if asBool(mapGetFold(t, "insecure")) {
		return errors.New("небезопасный TLS (insecure) не поддерживается")
	}
	if asBool(mapGetFold(t, "disable_sni")) {
		return errors.New("TLS disable_sni не поддерживается")
	}
	if mapString(t, "min_version") != "" || mapString(t, "max_version") != "" {
		return errors.New("фиксация версии TLS не поддерживается")
	}
	if mapGetFold(t, "ech") != nil || mapGetFold(t, "fragment") != nil || mapString(t, "spoof") != "" {
		return errors.New("дополнительные TLS-расширения не поддерживаются")
	}
	if mapGetFold(t, "certificate") != nil || mapString(t, "certificate_path") != "" ||
		mapGetFold(t, "client_certificate") != nil || mapString(t, "client_certificate_path") != "" {
		return errors.New("закрепление сертификатов (certificate) не поддерживается")
	}
	enabled := true
	if v := mapGetFold(t, "enabled"); v != nil {
		enabled = asBool(v)
	}
	if !enabled {
		if mapGetFold(t, "reality") != nil && optionEnabled(mapGetFold(t, "reality")) {
			return errors.New("Reality требует включённого TLS")
		}
		if requireTLS {
			return fmt.Errorf("%s требует TLS", n.ProtocolLabel())
		}
		return nil
	}
	n.Security = "tls"
	if v := mapString(t, "server_name", "serverName"); v != "" {
		n.SNI = v
	}
	if v := stringList(mapGetFold(t, "alpn")); v != "" {
		n.ALPN = parseALPN(v)
	}
	if u := asMap(mapGetFold(t, "utls")); u != nil {
		if !asBool(mapGetFold(u, "enabled")) {
			if mapString(u, "fingerprint") != "" {
				return errors.New("utls с выключенным enabled не поддерживается")
			}
		} else if fp := mapString(u, "fingerprint"); fp != "" {
			n.Fingerprint = fp
		}
	}
	if rRaw := mapGetFold(t, "reality"); rRaw != nil {
		r := asMap(rRaw)
		if r == nil {
			return errors.New("некорректный блок reality")
		}
		if !asBool(mapGetFold(r, "enabled")) {
			return errors.New("reality требует enabled=true")
		}
		if !allowReality {
			return errors.New("Reality поддерживается только для VLESS")
		}
		if asBool(mapGetFold(r, "insecure")) {
			return errors.New("небезопасный TLS (insecure) не поддерживается")
		}
		n.Security = "reality"
		n.PublicKey = mapString(r, "public_key", "publicKey")
		n.ShortID = mapString(r, "short_id", "shortId")
		if v := mapString(r, "server_name", "serverName"); v != "" && n.SNI == "" {
			n.SNI = v
		}
		if fp := mapString(r, "fingerprint"); fp != "" && n.Fingerprint == "" {
			n.Fingerprint = fp
		}
	}
	return nil
}

func applySingBoxTransport(n *model.Node, tr map[string]any) error {
	if tr == nil {
		return nil
	}
	typ := lowerTrim(mapString(tr, "type"))
	switch typ {
	case "":
		return nil
	case "ws":
		if v := mapGetFold(tr, "max_early_data"); v != nil {
			if iv, ok := asInt(v); !ok || iv > 0 {
				return errors.New("WS early data не поддерживается")
			}
		}
		if mapString(tr, "early_data_header_name") != "" {
			return errors.New("WS early data не поддерживается")
		}
		n.Network = "ws"
		n.Path = mapString(tr, "path")
		headers := asMap(mapGetFold(tr, "headers"))
		host := ""
		for k, v := range headers {
			val := asHeaderString(v)
			if val == "" {
				continue
			}
			if strings.EqualFold(k, "host") {
				if host == "" {
					host = val
				}
				continue
			}
			return errors.New("дополнительные заголовки WS не поддерживаются")
		}
		if host == "" {
			host = mapString(tr, "host")
		}
		n.HostHeader = host
	case "grpc":
		if mapString(tr, "idle_timeout") != "" || mapString(tr, "ping_timeout") != "" {
			return errors.New("таймауты gRPC не поддерживаются")
		}
		if asBool(mapGetFold(tr, "permit_without_stream")) {
			return errors.New("gRPC permit_without_stream не поддерживается")
		}
		n.Network = "grpc"
		n.ServiceName = mapString(tr, "service_name", "serviceName")
	default:
		return fmt.Errorf("неподдерживаемый транспорт %q", typ)
	}
	return nil
}

func rejectUnsupportedXrayProxy(m map[string]any) error {
	if mapGetFold(m, "proxySettings") != nil && listNonEmpty(mapGetFold(m, "proxySettings")) {
		return errors.New("proxySettings не поддерживается")
	}
	if mapGetFold(m, "mux") != nil {
		if mux := asMap(mapGetFold(m, "mux")); mux != nil {
			if ev := mapGetFold(mux, "enabled"); ev == nil || asBool(ev) {
				return errors.New("mux не поддерживается")
			}
		} else if asBool(mapGetFold(m, "mux")) {
			return errors.New("mux не поддерживается")
		}
	}
	if stream := asMap(mapGetFold(m, "streamSettings")); stream != nil {
		if sock := asMap(mapGetFold(stream, "sockopt")); sock != nil {
			if mapString(sock, "dialerProxy") != "" {
				return errors.New("цепочка dialerProxy не поддерживается")
			}
			if mapString(sock, "interfaceName") != "" {
				return errors.New("привязка к интерфейсу (interfaceName) не поддерживается")
			}
			if ds := lowerTrim(mapString(sock, "domainStrategy")); ds != "" && ds != "as_is" {
				return errors.New("domainStrategy не поддерживается")
			}
		}
	}
	return nil
}

func parseXrayProxy(m map[string]any) (model.Node, bool, error) {
	var zero model.Node
	proto := lowerTrim(mapString(m, "protocol"))
	switch proto {
	case "freedom", "blackhole", "dns", "loopback":
		return zero, true, nil
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
	default:
		return zero, false, fmt.Errorf("неподдерживаемый протокол %q", proto)
	}
	if err := rejectUnsupportedXrayProxy(m); err != nil {
		return zero, false, err
	}

	settings := asMap(mapGet(m, "settings"))
	srv := settings
	if settings != nil {
		if v := asList(mapGet(settings, "vnext")); len(v) > 1 {
			return zero, false, errors.New("несколько серверов в одном outbound не поддерживаются")
		} else if len(v) == 1 {
			if sm := asMap(v[0]); sm != nil {
				srv = sm
			}
		} else if v := asList(mapGet(settings, "servers")); len(v) > 1 {
			return zero, false, errors.New("несколько серверов в одном outbound не поддерживаются")
		} else if len(v) == 1 {
			if sm := asMap(v[0]); sm != nil {
				srv = sm
			}
		}
	}
	if srv == nil {
		srv = map[string]any{}
	}
	address := firstNonEmpty(mapString(srv, "address", "server"), mapString(m, "address", "server"))
	port, ok := asInt(mapGet(srv, "port"))
	if !ok {
		port, ok = asInt(mapGet(m, "port"))
	}
	if address == "" {
		return zero, false, errors.New("не указан адрес сервера")
	}
	if !ok || port < 1 || port > 65535 {
		return zero, false, errors.New("некорректный порт сервера")
	}
	user := srv
	if users := asList(mapGet(srv, "users")); len(users) > 0 {
		if um := asMap(users[0]); um != nil {
			user = um
		}
	}

	stream := asMap(mapGetFold(m, "streamSettings"))
	if mapGetFold(m, "streamSettings") != nil && stream == nil {
		return zero, false, errors.New("некорректный блок streamSettings")
	}
	n := model.Node{
		Protocol: proto,
		Name:     mapString(m, "remarks", "tag", "ps"),
		Host:     address,
		Port:     port,
	}

	switch proto {
	case "vless":
		uuid, err := normalizeUUID(mapString(user, "id"))
		if err != nil {
			return zero, false, err
		}
		n.UUID = uuid
		n.Flow = mapString(user, "flow")
		n.Encryption = lowerTrim(firstNonEmpty(mapString(user, "encryption"), "none"))
		n.Network = "tcp"
		n.Security = "none"
		if err := applyXrayStream(&n, stream, true, "none"); err != nil {
			return zero, false, err
		}
	case "vmess":
		uuid, err := normalizeUUID(mapString(user, "id"))
		if err != nil {
			return zero, false, err
		}
		n.UUID = uuid
		n.VMessSecurity = lowerTrim(firstNonEmpty(mapString(user, "security", "scy"), "auto"))
		if mapGetFold(user, "alterId") != nil || mapGetFold(user, "alter_id") != nil {
			aid, aok := asInt(mapGetFold(user, "alterId", "alter_id"))
			if !aok {
				return zero, false, errors.New("VMess: некорректный alterId")
			}
			n.AlterID = aid
		}
		n.Network = "tcp"
		n.Security = "none"
		if err := applyXrayStream(&n, stream, false, "none"); err != nil {
			return zero, false, err
		}
	case "trojan":
		n.Password = firstNonEmpty(mapString(user, "password"), mapString(srv, "password"))
		if n.Password == "" {
			return zero, false, errors.New("Trojan: пустой пароль")
		}
		n.Network = "tcp"
		n.Security = "tls"
		if err := applyXrayStream(&n, stream, false, "tls"); err != nil {
			return zero, false, err
		}
	case "shadowsocks":
		n.Method = lowerTrim(mapString(user, "method", "scy"))
		n.Password = mapString(user, "password")
		if p := firstNonEmpty(mapString(user, "plugin"), mapString(srv, "plugin")); p != "" {
			return zero, false, errors.New("Shadowsocks с плагином не поддерживается")
		}
		if stream != nil {
			if sec := lowerTrim(mapString(stream, "security")); sec != "" && sec != "none" {
				return zero, false, errors.New("TLS для Shadowsocks не поддерживается")
			}
			if netw := lowerTrim(mapString(stream, "network")); netw != "" && netw != "tcp" && netw != "raw" {
				return zero, false, errors.New("неподдерживаемый транспорт Shadowsocks")
			}
		}
		n.Security = "none"
	case "socks":
		n.SocksVersion = "5"
		n.Username = mapString(user, "user", "username")
		n.Password = mapString(user, "pass", "password")
		if stream != nil {
			if sec := lowerTrim(mapString(stream, "security")); sec != "" && sec != "none" {
				return zero, false, errors.New("SOCKS с TLS не поддерживается")
			}
			if netw := lowerTrim(mapString(stream, "network")); netw != "" && netw != "tcp" && netw != "raw" {
				return zero, false, errors.New("неподдерживаемый транспорт SOCKS")
			}
		}
		n.Security = "none"
	case "http":
		n.Username = mapString(user, "user", "username")
		n.Password = mapString(user, "pass", "password")
		if stream != nil {
			if netw := lowerTrim(mapString(stream, "network")); netw != "" && netw != "tcp" && netw != "raw" {
				return zero, false, errors.New("неподдерживаемый транспорт HTTP-прокси")
			}
		}
		if err := applyXrayStream(&n, stream, false, "none"); err != nil {
			return zero, false, err
		}
		if n.Security != "none" && n.Security != "tls" {
			return zero, false, fmt.Errorf("неподдерживаемый тип безопасности %q", n.Security)
		}
	}
	node, err := finalizeNode(n)
	if err != nil {
		return zero, false, err
	}
	return node, false, nil
}

func applyXrayStream(n *model.Node, stream map[string]any, allowReality bool, defaultSecurity string) error {
	if stream == nil {
		n.Security = defaultSecurity
		return nil
	}
	network := lowerTrim(mapString(stream, "network"))
	switch network {
	case "", "tcp", "raw":
		n.Network = "tcp"
	case "ws", "grpc":
		n.Network = network
	default:
		return fmt.Errorf("неподдерживаемый транспорт %q", network)
	}
	security := lowerTrim(mapString(stream, "security"))
	if security == "" {
		security = defaultSecurity
	}
	switch security {
	case "none":
		if defaultSecurity == "tls" {
			return errors.New("Trojan поддерживается только с TLS")
		}
		n.Security = "none"
	case "tls":
		tlsMap := asMap(mapGetFold(stream, "tlsSettings"))
		if asBool(mapGetFold(tlsMap, "allowInsecure", "insecure")) {
			return errors.New("небезопасный TLS (insecure) не поддерживается")
		}
		if asBool(mapGetFold(tlsMap, "disableSystemRoot")) {
			return errors.New("TLS disableSystemRoot не поддерживается")
		}
		if mapGetFold(tlsMap, "certificates") != nil && listNonEmpty(mapGetFold(tlsMap, "certificates")) {
			return errors.New("закрепление сертификатов (certificates) не поддерживается")
		}
		n.Security = "tls"
		if tlsMap != nil {
			if v := mapString(tlsMap, "serverName", "sni"); v != "" {
				n.SNI = v
			}
			if v := stringList(mapGetFold(tlsMap, "alpn")); v != "" {
				n.ALPN = parseALPN(v)
			}
			if fp := mapString(tlsMap, "fingerprint", "fp"); fp != "" {
				n.Fingerprint = fp
			}
		}
	case "reality":
		if !allowReality {
			return errors.New("Reality поддерживается только для VLESS")
		}
		r := asMap(mapGetFold(stream, "realitySettings"))
		if asBool(mapGetFold(r, "allowInsecure", "insecure")) {
			return errors.New("небезопасный TLS (insecure) не поддерживается")
		}
		n.Security = "reality"
		if r != nil {
			n.PublicKey = mapString(r, "publicKey", "public_key")
			n.ShortID = mapString(r, "shortId", "short_id")
			if v := mapString(r, "serverName", "sni"); v != "" {
				n.SNI = v
			}
			if fp := mapString(r, "fingerprint", "fp"); fp != "" {
				n.Fingerprint = fp
			}
		}
	default:
		return fmt.Errorf("неподдерживаемый тип безопасности %q", security)
	}

	switch n.Network {
	case "ws":
		ws := asMap(mapGetFold(stream, "wsSettings"))
		if ws != nil {
			if v := mapGetFold(ws, "maxEarlyData"); v != nil {
				if iv, ok := asInt(v); !ok || iv > 0 {
					return errors.New("WS early data не поддерживается")
				}
			}
			n.Path = mapString(ws, "path")
			headers := asMap(mapGetFold(ws, "headers"))
			host := ""
			for k, v := range headers {
				val := asHeaderString(v)
				if val == "" {
					continue
				}
				if strings.EqualFold(k, "host") {
					if host == "" {
						host = val
					}
					continue
				}
				return errors.New("дополнительные заголовки WS не поддерживаются")
			}
			if host == "" {
				host = mapString(ws, "host")
			}
			n.HostHeader = host
		}
	case "grpc":
		grpc := asMap(mapGetFold(stream, "grpcSettings"))
		if grpc != nil {
			if asBool(mapGetFold(grpc, "multiMode")) {
				return errors.New("неподдерживаемый режим gRPC multi")
			}
			n.ServiceName = mapString(grpc, "serviceName", "service_name")
		}
	case "tcp":
		for _, key := range []string{"tcpSettings", "rawSettings"} {
			ts := asMap(mapGetFold(stream, key))
			if ts == nil {
				continue
			}
			header := asMap(mapGetFold(ts, "header"))
			if header != nil {
				if htype := lowerTrim(mapString(header, "type")); htype != "" && htype != "none" {
					return fmt.Errorf("неподдерживаемый транспорт %q", "tcp+"+htype)
				}
				// HTTP header obfuscation carries request path/host settings;
				// even an explicit "none" header with leftover fields is fine
				// to ignore because type=none means plain TCP.
			}
		}
	}
	return nil
}
