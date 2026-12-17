package sub

import "lgvpn/internal/importer"

// Country detection lives in the importer package so every protocol shares the
// same conservative rules. This wrapper keeps the package-local API used by
// tests and callers.
func detectCountry(name string) (string, string) {
	return importer.DetectCountry(name)
}
