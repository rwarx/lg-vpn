// Package store persists daemon state with crash-safe atomic writes.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lgvpn/internal/fsutil"
	"lgvpn/internal/model"
)

const (
	fileSettings = "settings.json"
	fileNodes    = "nodes.json"
	fileState    = "state.json"
	fileToken    = "ipc.token"
	fileMeta     = "subscription.json"
	fileUpdate   = "update.json"
)

// Store is rooted at /var/lib/lgvpn on the TV.
type Store struct {
	Dir string
}

// New returns a store for dir.
func New(dir string) *Store { return &Store{Dir: dir} }

// Layout creates the directory tree and tightens permissions.
func (s *Store) Layout() error {
	for _, d := range []string{s.Dir, s.LogsDir(), s.RuntimeDir(), s.BackupDir(), s.UpdateDir()} {
		if err := fsutil.EnsureDir(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// LogsDir is the log directory.
func (s *Store) LogsDir() string { return filepath.Join(s.Dir, "logs") }

// RuntimeDir holds generated engine configs.
func (s *Store) RuntimeDir() string { return filepath.Join(s.Dir, "runtime") }

// BackupDir keeps the last known good subscription.
func (s *Store) BackupDir() string { return filepath.Join(s.Dir, "backup") }

// UpdateDir holds downloaded release assets before they are verified and
// installed.
func (s *Store) UpdateDir() string { return filepath.Join(s.Dir, "update") }

// Path joins a file name inside the state directory.
func (s *Store) Path(name string) string { return filepath.Join(s.Dir, name) }

// LoadSettings reads settings, creating defaults on first run.
func (s *Store) LoadSettings() (model.Settings, error) {
	var st model.Settings
	b, err := os.ReadFile(s.Path(fileSettings))
	if err != nil {
		if !os.IsNotExist(err) {
			return st, err
		}
		st = model.DefaultSettings()
		return st, s.SaveSettings(st)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		// A corrupt settings file must not brick the daemon: fall back to
		// defaults but keep the broken file for diagnostics.
		_ = os.Rename(s.Path(fileSettings), s.Path(fileSettings+".broken"))
		st = model.DefaultSettings()
		return st, s.SaveSettings(st)
	}
	st.Normalize()
	return st, nil
}

// SaveSettings persists settings atomically.
func (s *Store) SaveSettings(st model.Settings) error {
	st.Normalize()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path(fileSettings), b, 0o600)
}

// LoadNodes reads the last parsed node list.
func (s *Store) LoadNodes() ([]model.Node, error) {
	b, err := os.ReadFile(s.Path(fileNodes))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var nodes []model.Node
	if err := json.Unmarshal(b, &nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

// SaveNodes persists nodes, keeping the previous revision as a backup.
func (s *Store) SaveNodes(nodes []model.Node) error {
	if b, err := os.ReadFile(s.Path(fileNodes)); err == nil {
		_ = fsutil.WriteFileAtomic(filepath.Join(s.BackupDir(), "nodes.prev.json"), b, 0o600)
	}
	b, err := json.MarshalIndent(nodes, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path(fileNodes), b, 0o600)
}

// RestoreNodesFromBackup recovers the previous node list.
func (s *Store) RestoreNodesFromBackup() ([]model.Node, error) {
	b, err := os.ReadFile(filepath.Join(s.BackupDir(), "nodes.prev.json"))
	if err != nil {
		return nil, err
	}
	var nodes []model.Node
	if err := json.Unmarshal(b, &nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

// LoadState reads the runtime status.
func (s *Store) LoadState() (model.State, error) {
	var st model.State
	b, err := os.ReadFile(s.Path(fileState))
	if err != nil {
		if os.IsNotExist(err) {
			return model.State{VPN: model.StateDisconnected, SubscriptionStatus: "never"}, nil
		}
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return model.State{VPN: model.StateDisconnected, SubscriptionStatus: "never"}, nil
	}
	return st, nil
}

// SaveState persists the runtime status.
func (s *Store) SaveState(st model.State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path(fileState), b, 0o600)
}

// SubMeta holds non-secret subscription metadata.
type SubMeta struct {
	URLMasked   string    `json:"url_masked"`
	LastSuccess time.Time `json:"last_success"`
	NodeCount   int       `json:"node_count"`
	ETag        string    `json:"etag,omitempty"`
	Encoded     bool      `json:"encoded"`
	Rejected    int       `json:"rejected"`
	Expire      time.Time `json:"expire,omitempty"`
	Upload      int64     `json:"upload,omitempty"`
	Download    int64     `json:"download,omitempty"`
	Total       int64     `json:"total,omitempty"`
}

// LoadMeta reads subscription metadata.
func (s *Store) LoadMeta() SubMeta {
	var m SubMeta
	b, err := os.ReadFile(s.Path(fileMeta))
	if err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// SaveMeta writes subscription metadata.
func (s *Store) SaveMeta(m SubMeta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path(fileMeta), b, 0o600)
}

// UpdateMeta is the persisted state of the GitHub Releases updater. It keeps
// no secrets and no download URLs beyond the public release page.
type UpdateMeta struct {
	Status           string    `json:"status,omitempty"` // up_to_date | available | error | downloading | verifying | installing | installed
	LatestVersion    string    `json:"latest_version,omitempty"`
	TagName          string    `json:"tag_name,omitempty"`
	ReleaseURL       string    `json:"release_url,omitempty"`
	Notes            string    `json:"notes,omitempty"`
	PublishedAt      time.Time `json:"published_at,omitempty"`
	CheckedAt        time.Time `json:"checked_at,omitempty"`
	NextCheck        time.Time `json:"next_check,omitempty"`
	LastError        string    `json:"last_error,omitempty"`
	InstalledVersion string    `json:"installed_version,omitempty"`
	InstalledAt      time.Time `json:"installed_at,omitempty"`
	Progress         string    `json:"progress,omitempty"`
	Checking         bool      `json:"checking,omitempty"`
	Installing       bool      `json:"installing,omitempty"`
	TargetVersion    string    `json:"target_version,omitempty"`
}

// LoadUpdate reads the updater state.
func (s *Store) LoadUpdate() UpdateMeta {
	var u UpdateMeta
	if b, err := os.ReadFile(s.Path(fileUpdate)); err == nil {
		_ = json.Unmarshal(b, &u)
	}
	return u
}

// SaveUpdate persists the updater state atomically.
func (s *Store) SaveUpdate(u UpdateMeta) error {
	b, err := json.MarshalIndent(u, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path(fileUpdate), b, 0o600)
}

// Token returns the IPC token, generating it on first use.
func (s *Store) Token() (string, error) {
	p := s.Path(fileToken)
	if b, err := os.ReadFile(p); err == nil {
		t := strings.TrimSpace(string(b))
		if len(t) >= 16 {
			return t, nil
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	t := hex.EncodeToString(buf)
	if err := fsutil.WriteFileAtomic(p, []byte(t+"\n"), 0o600); err != nil {
		return "", err
	}
	return t, nil
}

// EngineLog is the engine log path.
func (s *Store) EngineLog() string { return filepath.Join(s.LogsDir(), "engine.log") }

// ServiceLog is the daemon log path.
func (s *Store) ServiceLog() string { return filepath.Join(s.LogsDir(), "lgvpnd.log") }
