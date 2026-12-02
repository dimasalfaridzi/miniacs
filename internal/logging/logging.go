package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/security"
)

// Supported structured log modules.
const (
	ModAPP       = "APP"
	ModNETWORK   = "NETWORK"
	ModDHCP      = "DHCP"
	ModDNS       = "DNS"
	ModHTTP      = "HTTP"
	ModCWMP      = "CWMP"
	ModSESSION   = "SESSION"
	ModPROVISION = "PROVISION"
	ModQUEUE     = "QUEUE"
	ModSECURITY  = "SECURITY"
)

// Entry represents a single redacted log event stored in the ring buffer.
type Entry struct {
	Seq    uint64
	Time   time.Time
	Level  string
	Module string
	Msg    string
	Attrs  string
}

// FormatLine formats an Entry using MiniACS's standard text layout:
// YYYY-MM-DD HH:MM:SS.mmm [LEVEL] [MODULE] message key=val
func (e Entry) FormatLine() string {
	ts := e.Time.Format("2006-01-02 15:04:05.000")
	if e.Attrs != "" {
		return fmt.Sprintf("%s [%s] [%s] %s %s", ts, e.Level, e.Module, e.Msg, e.Attrs)
	}
	return fmt.Sprintf("%s [%s] [%s] %s", ts, e.Level, e.Module, e.Msg)
}

// FormatCompact formats an Entry without the date prefix for compact UI views.
func (e Entry) FormatCompact() string {
	if e.Attrs != "" {
		return fmt.Sprintf("[%s] [%s] %s %s", e.Level, e.Module, e.Msg, e.Attrs)
	}
	return fmt.Sprintf("[%s] [%s] %s", e.Level, e.Module, e.Msg)
}

const defaultRingCapacity = 10000

// Options configures the centralized Manager.
type Options struct {
	Level      slog.Level
	EnableFile bool
	LogDir     string
	Stderr     io.Writer
	Capacity   int
}

// Manager fans out structured logs to an in-memory ring buffer, optional daily file,
// and optional stderr, applying credential redaction centrally prior to output.
type Manager struct {
	mu       sync.RWMutex
	level    *slog.LevelVar
	entries  []Entry
	capacity int
	seq      atomic.Uint64

	enableFile bool
	logDir     string
	fileDay    string
	file       *os.File
	stderr     io.Writer
}

// NewManager creates a logging Manager with the given options.
func NewManager(opts Options) *Manager {
	capSize := opts.Capacity
	if capSize <= 0 {
		capSize = defaultRingCapacity
	}
	lv := &slog.LevelVar{}
	lv.Set(opts.Level)
	m := &Manager{
		level:      lv,
		entries:    make([]Entry, 0, min(capSize, 1024)),
		capacity:   capSize,
		enableFile: opts.EnableFile,
		logDir:     opts.LogDir,
		stderr:     opts.Stderr,
	}
	return m
}

// DefaultLogDir returns %LOCALAPPDATA%\MiniACS\logs on Windows.
func DefaultLogDir() string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "MiniACS", "logs")
}

// ParseLevel converts a string level name into slog.Level.
func ParseLevel(s string) slog.Level {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DEBUG":
		return slog.LevelDebug
	case "WARN", "WARNING":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// SetLevel updates the minimum log level at runtime.
func (m *Manager) SetLevel(lvl slog.Level) {
	m.level.Set(lvl)
}

// Level returns the current minimum log level.
func (m *Manager) Level() slog.Level {
	return m.level.Level()
}

// SetFileLogging enables or disables daily log file output.
func (m *Manager) SetFileLogging(enabled bool, dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enableFile = enabled
	if dir != "" {
		m.logDir = dir
	}
	if !enabled && m.file != nil {
		_ = m.file.Close()
		m.file = nil
		m.fileDay = ""
	}
}

// Close closes any open log file handle.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.file != nil {
		err := m.file.Close()
		m.file = nil
		m.fileDay = ""
		return err
	}
	return nil
}

// For returns a *slog.Logger tagged with the given module name.
func (m *Manager) For(module string) *slog.Logger {
	h := &handler{
		mgr:    m,
		module: strings.ToUpper(strings.TrimSpace(module)),
	}
	return slog.New(h)
}

// Since returns all buffered entries with Seq > afterSeq, along with the latest sequence number.
func (m *Manager) Since(afterSeq uint64) ([]Entry, uint64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	latest := m.seq.Load()
	if len(m.entries) == 0 {
		return nil, latest
	}
	out := make([]Entry, 0, len(m.entries))
	for _, e := range m.entries {
		if e.Seq > afterSeq {
			out = append(out, e)
		}
	}
	return out, latest
}

// Recent returns up to limit most recent entries.
func (m *Manager) Recent(limit int) []Entry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit >= len(m.entries) {
		cp := make([]Entry, len(m.entries))
		copy(cp, m.entries)
		return cp
	}
	start := len(m.entries) - limit
	cp := make([]Entry, limit)
	copy(cp, m.entries[start:])
	return cp
}

// Clear clears the in-memory log ring buffer.
func (m *Manager) Clear() {
	m.mu.Lock()
	m.entries = m.entries[:0]
	m.mu.Unlock()
}

func (m *Manager) record(e Entry) {
	// Redact centrally before anything enters ring buffer, file, or stderr.
	e.Msg = security.RedactString(e.Msg)
	e.Attrs = security.RedactString(e.Attrs)
	e.Seq = m.seq.Add(1)

	line := e.FormatLine()

	m.mu.Lock()
	if len(m.entries) >= m.capacity {
		// Drop oldest 10% to keep append amortized O(1).
		drop := max(1, m.capacity/10)
		copy(m.entries, m.entries[drop:])
		m.entries = m.entries[:len(m.entries)-drop]
	}
	m.entries = append(m.entries, e)

	if m.enableFile {
		m.writeFileLocked(e.Time, line)
	}
	stderr := m.stderr
	m.mu.Unlock()

	if stderr != nil {
		_, _ = io.WriteString(stderr, line+"\n")
	}
}

func (m *Manager) writeFileLocked(ts time.Time, line string) {
	dir := m.logDir
	if dir == "" {
		dir = DefaultLogDir()
	}
	day := ts.Format("2006-01-02")
	if m.file == nil || m.fileDay != day {
		if m.file != nil {
			_ = m.file.Close()
			m.file = nil
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return
		}
		path := filepath.Join(dir, fmt.Sprintf("miniacs-%s.log", day))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
		m.file = f
		m.fileDay = day
	}
	_, _ = io.WriteString(m.file, line+"\n")
}

type handler struct {
	mgr    *Manager
	module string
	attrs  []slog.Attr
	group  string
}

func (h *handler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= h.mgr.Level()
}

func (h *handler) Handle(_ context.Context, r slog.Record) error {
	mod := h.module
	var kvParts []string

	appendAttr := func(a slog.Attr) {
		if a.Equal(slog.Attr{}) {
			return
		}
		if a.Key == "module" && mod == "" {
			mod = strings.ToUpper(a.Value.String())
			return
		}
		key := a.Key
		if h.group != "" {
			key = h.group + "." + key
		}
		valStr := a.Value.String()
		if security.IsSensitiveKey(key) {
			valStr = security.RedactedPlaceholder
		} else {
			valStr = security.RedactString(valStr)
		}
		kvParts = append(kvParts, fmt.Sprintf("%s=%s", key, valStr))
	}

	for _, a := range h.attrs {
		appendAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		appendAttr(a)
		return true
	})

	if mod == "" {
		mod = ModAPP
	}

	ts := r.Time
	if ts.IsZero() {
		ts = time.Now()
	}

	h.mgr.record(Entry{
		Time:   ts,
		Level:  levelLabel(r.Level),
		Module: mod,
		Msg:    r.Message,
		Attrs:  strings.Join(kvParts, " "),
	})
	return nil
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(cp, h.attrs)
	copy(cp[len(h.attrs):], attrs)
	return &handler{
		mgr:    h.mgr,
		module: h.module,
		attrs:  cp,
		group:  h.group,
	}
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	g := name
	if h.group != "" {
		g = h.group + "." + name
	}
	return &handler{
		mgr:    h.mgr,
		module: h.module,
		attrs:  h.attrs,
		group:  g,
	}
}

func levelLabel(lvl slog.Level) string {
	switch {
	case lvl >= slog.LevelError:
		return "ERROR"
	case lvl >= slog.LevelWarn:
		return "WARN"
	case lvl >= slog.LevelInfo:
		return "INFO"
	default:
		return "DEBUG"
	}
}
