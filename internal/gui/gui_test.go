package gui

import (
	"log/slog"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2/test"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/logging"
)

func TestBuildMainUISmoke(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("Test")

	logMgr := logging.NewManager(logging.Options{Level: slog.LevelInfo})
	cfg := config.Default()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	ctrl := app.NewController(cfgPath, cfg, logMgr)

	root, stop := BuildMainUI(a, w, ctrl, nil)
	defer stop()
	if root == nil {
		t.Fatal("BuildMainUI returned nil root")
	}
	w.SetContent(root)
}
