package logging

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"miniacs/internal/security"
)

func TestCentralRedactionAndModules(t *testing.T) {
	security.ClearSecrets()
	t.Cleanup(security.ClearSecrets)
	security.RegisterSecret("MyLabSecret99")

	var buf bytes.Buffer
	mgr := NewManager(Options{
		Level:  slog.LevelDebug,
		Stderr: &buf,
	})
	log := mgr.For(ModCWMP)
	log.Info("Inform received", "password", "plain-pass", "url", "http://192.168.77.1:7547/", "note", "contains MyLabSecret99")
	log.Warn("Authorization: Basic dXNlcjpzZWNyZXQ=")

	entries, latest := mgr.Since(0)
	if latest != 2 || len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d (latest=%d)", len(entries), latest)
	}
	if entries[0].Module != ModCWMP || entries[0].Level != "INFO" {
		t.Fatalf("unexpected entry metadata: %+v", entries[0])
	}
	out := buf.String()
	if strings.Contains(out, "plain-pass") || strings.Contains(out, "MyLabSecret99") || strings.Contains(out, "dXNlcjpzZWNyZXQ=") {
		t.Fatalf("sensitive value leaked in log output:\n%s", out)
	}
	if !strings.Contains(out, "[INFO] [CWMP] Inform received") {
		t.Fatalf("expected standard format in output:\n%s", out)
	}
}

func TestRingBufferAndFileLogging(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(Options{
		Level:      slog.LevelInfo,
		EnableFile: true,
		LogDir:     dir,
		Capacity:   20,
	})
	defer mgr.Close()

	log := mgr.For(ModAPP)
	for i := 0; i < 25; i++ {
		log.Info("msg", "i", i)
	}
	recent := mgr.Recent(0)
	if len(recent) > 20 {
		t.Fatalf("ring buffer exceeded capacity: %d", len(recent))
	}

	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir failed: %v", err)
	}
	if len(files) != 1 || !strings.HasPrefix(files[0].Name(), "miniacs-") {
		t.Fatalf("unexpected log files: %v", files)
	}
	data, err := os.ReadFile(filepath.Join(dir, files[0].Name()))
	if err != nil {
		t.Fatalf("read log file failed: %v", err)
	}
	if !strings.Contains(string(data), "[INFO] [APP] msg") {
		t.Fatalf("missing log line in file: %s", string(data))
	}
}
