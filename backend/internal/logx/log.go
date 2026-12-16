package logx

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Logger is a size-rotated file logger with secret redaction.
type Logger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
	level    int
}

var levels = map[string]int{"trace": 0, "debug": 1, "info": 2, "warn": 3, "error": 4, "fatal": 5}

// New opens (or creates) the log file. maxBytes <= 0 disables rotation.
func New(path, level string, maxBytes int64) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	st, _ := f.Stat()
	l := &Logger{path: path, maxBytes: maxBytes, f: f, level: 2}
	if st != nil {
		l.size = st.Size()
	}
	if r, ok := levels[level]; ok {
		l.level = r
	}
	return l, nil
}

// Close flushes and closes the log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}

// SetLevel changes the verbosity.
func (l *Logger) SetLevel(level string) {
	if r, ok := levels[level]; ok {
		l.mu.Lock()
		l.level = r
		l.mu.Unlock()
	}
}

func (l *Logger) write(level, format string, args ...any) {
	if l == nil {
		return
	}
	if r, ok := levels[level]; ok && r < l.level {
		return
	}
	msg := Redact(fmt.Sprintf(format, args...))
	line := fmt.Sprintf("%s %-5s %s\n", time.Now().Format("2006-01-02 15:04:05.000"), strings.ToUpper(level), msg)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	n, err := l.f.WriteString(line)
	if err == nil {
		l.size += int64(n)
		if l.maxBytes > 0 && l.size > l.maxBytes {
			l.rotate()
		}
	}
}

func (l *Logger) rotate() {
	l.f.Close()
	_ = os.Rename(l.path, l.path+".1")
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		l.f = nil
		return
	}
	l.f = f
	l.size = 0
}

// Infof logs at info level.
func (l *Logger) Infof(format string, args ...any) { l.write("info", format, args...) }

// Warnf logs at warn level.
func (l *Logger) Warnf(format string, args ...any) { l.write("warn", format, args...) }

// Errorf logs at error level.
func (l *Logger) Errorf(format string, args ...any) { l.write("error", format, args...) }

// Debugf logs at debug level.
func (l *Logger) Debugf(format string, args ...any) { l.write("debug", format, args...) }

var (
	reUUID    = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	reVLESS   = regexp.MustCompile(`vless://[^\s"']+`)
	reKeyVal  = regexp.MustCompile(`(?i)\b(pbk|public_key|short_id|sid|uuid|flow|token|spx|password|secret|sub_url|subscription_url)=([^&\s"',}]+)`)
	reURLPath = regexp.MustCompile(`(https?://[^/\s"']+/)[^\s"']{6,}`)
	reJSONKey = regexp.MustCompile(`(?i)"(uuid|public_key|short_id|password|token)"\s*:\s*"[^"]*"`)
)

// Redact removes credentials from any string before it reaches a log or API.
func Redact(s string) string {
	if s == "" {
		return s
	}
	s = reJSONKey.ReplaceAllStringFunc(s, func(m string) string {
		i := strings.Index(m, ":")
		return m[:i] + `: "<скрыто>"`
	})
	s = reVLESS.ReplaceAllString(s, "vless://<скрыто>")
	s = reUUID.ReplaceAllString(s, "<uuid>")
	s = reKeyVal.ReplaceAllString(s, "$1=<скрыто>")
	s = reURLPath.ReplaceAllString(s, "$1<скрыто>")
	return s
}

// Tail returns up to n last lines of a log file.
func Tail(path string, n int) ([]string, error) {
	if n <= 0 {
		n = 100
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	const window = 256 << 10
	if len(b) > window {
		b = b[len(b)-window:]
		if i := strings.IndexByte(string(b), '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for i := range lines {
		lines[i] = Redact(lines[i])
	}
	return lines, nil
}
