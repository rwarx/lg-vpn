package importer

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Helpers for the VMess v2rayN JSON payload where numeric fields are often
// encoded as strings.

func rawText(m map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		var s string
		if json.Unmarshal(v, &s) == nil {
			if s != "" {
				return s
			}
			continue
		}
		var n json.Number
		if json.Unmarshal(v, &n) == nil {
			return n.String()
		}
		var b bool
		if json.Unmarshal(v, &b) == nil {
			return strconv.FormatBool(b)
		}
	}
	return ""
}

func rawInt(m map[string]json.RawMessage, keys ...string) (int, bool, error) {
	s := strings.TrimSpace(rawText(m, keys...))
	if s == "" {
		return 0, false, nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		// Some panels emit "443.0".
		if f != float64(int(f)) {
			return 0, true, nil
		}
		return int(f), true, nil
	}
	return 0, true, nil
}

func rawBool(m map[string]json.RawMessage, keys ...string) bool {
	s := strings.TrimSpace(rawText(m, keys...))
	return parseTruthy(s)
}
