package sub

import "lgvpn/internal/importer"

// ParseResult carries warnings that do not invalidate a node.
type ParseResult = importer.Result

// ErrNotVLESS is returned for lines that are not vless URIs.
var ErrNotVLESS = importer.ErrNotVLESS

// ParseVLESS parses a single vless:// URI. Parsing of all supported protocols
// lives in the importer package; this alias keeps existing callers working.
func ParseVLESS(raw string) (ParseResult, error) {
	return importer.ParseVLESS(raw)
}
