package importer

import (
	"errors"
	"regexp"
	"sort"
	"strings"

	"lgvpn/internal/model"
)

// reAnyURI finds the start of every URI in subscription text. Using any
// scheme (not only supported ones) keeps extraction working for providers
// that concatenate URIs without separators and lets unsupported entries be
// reported as rejects instead of disappearing silently.
var reAnyURI = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)

// LooksLikePayload reports whether a decoded subscription body looks like a
// plain URI list or a JSON document.
func LooksLikePayload(text string) bool {
	s := strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if s == "" {
		return false
	}
	if s[0] == '{' || s[0] == '[' {
		return true
	}
	return strings.Contains(s, "://")
}

// ParseURI dispatches a single share URI to the parser for its scheme.
func ParseURI(raw string) (Result, error) {
	var res Result
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	i := strings.Index(raw, "://")
	if i <= 0 {
		return res, errors.New("ссылка без схемы")
	}
	scheme := strings.ToLower(raw[:i])
	switch scheme {
	case "vless":
		return ParseVLESS(raw)
	case "vmess":
		return ParseVMess(raw)
	case "trojan":
		return ParseTrojan(raw)
	case "ss":
		return ParseShadowsocks(raw)
	case "hysteria2", "hy2":
		return ParseHysteria2(raw)
	case "tuic":
		return ParseTUIC(raw)
	case "socks", "socks5", "socks5h", "socks4", "socks4a":
		return ParseSOCKS(raw)
	case "http", "https":
		return ParseHTTP(raw)
	default:
		return res, errors.New("неподдерживаемая схема ссылки")
	}
}

// Extract parses every supported proxy URI from decoded subscription text.
// JSON payloads (sing-box/Xray) are delegated to ParseJSONDocument.
func Extract(text string) ([]model.Node, []Reject) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if trimmed == "" {
		return nil, nil
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		nodes, rejects, err := ParseJSONDocument([]byte(trimmed))
		if err != nil {
			return nil, []Reject{{Index: 1, Reason: err.Error()}}
		}
		SortNodes(nodes)
		return nodes, rejects
	}

	matches := reAnyURI.FindAllStringIndex(text, -1)
	if len(matches) == 0 {
		return nil, nil
	}
	// Concatenated URIs (name#NextScheme://...) glue the previous fragment to
	// the next scheme, so the raw match may include fragment characters before
	// a known scheme (e.g. "NLvless://"). Trim such matches to the longest
	// supported scheme suffix while keeping the prefix in the previous URI.
	known := make(map[string]bool, 16)
	longest := 0
	for _, s := range Schemes() {
		known[s] = true
		if len(s) > longest {
			longest = len(s)
		}
	}
	adjusted := make([]int, len(matches))
	for i, m := range matches {
		start := m[0]
		scheme := strings.ToLower(text[start : start+strings.Index(text[start:], "://")])
		if !known[scheme] {
			maxLen := len(scheme)
			if maxLen > longest {
				maxLen = longest
			}
			for l := maxLen; l > 0; l-- {
				if known[scheme[len(scheme)-l:]] {
					start += len(scheme) - l
					break
				}
			}
		}
		adjusted[i] = start
	}
	var nodes []model.Node
	var rejects []Reject
	seen := map[string]bool{}
	for i := range matches {
		end := len(text)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		if adjusted[i] >= end {
			continue
		}
		raw := strings.TrimSpace(text[adjusted[i]:end])
		if j := strings.IndexAny(raw, " \t\r\n\"'<>"); j >= 0 {
			raw = raw[:j]
		}
		raw = strings.TrimRight(raw, ",;")
		if raw == "" {
			continue
		}
		res, err := ParseURI(raw)
		if err != nil {
			rejects = append(rejects, Reject{Index: i + 1, Reason: err.Error()})
			continue
		}
		if seen[res.Node.ID] {
			continue
		}
		seen[res.Node.ID] = true
		nodes = append(nodes, res.Node)
	}
	SortNodes(nodes)
	return nodes, rejects
}

// SortNodes orders nodes by country then name for a stable UI list.
func SortNodes(nodes []model.Node) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if a.CountryName != b.CountryName {
			return a.CountryName < b.CountryName
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
}
