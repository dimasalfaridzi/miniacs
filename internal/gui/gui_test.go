package gui

import (
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/device"
	"miniacs/internal/logging"
)

func TestBuildMainUISmoke(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("Test")

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelInfo})
	defer logMgr.Close()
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

func TestMainUIMinSizeFitsSmallScreens(t *testing.T) {
	setUIScale(1.0)
	defer setUIScale(1.0)

	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("MinSize")

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelInfo})
	defer logMgr.Close()
	cfg := config.Default()
	cfg.GUI.UIScale = 1.0
	ctrl := app.NewController(filepath.Join(t.TempDir(), "config.json"), cfg, logMgr)

	th := newCompactTheme("light", 1.0)
	a.Settings().SetTheme(th)

	root, stop := BuildMainUI(a, w, ctrl, th)
	defer stop()
	w.SetContent(root)

	ms := root.MinSize()
	if ms.Width > 900 || ms.Height > 600 {
		tabs := []struct {
			name string
			obj  fyne.CanvasObject
		}{
			{"dashboard", newDashboardTab(w, ctrl).root},
			{"network", newNetworkTab(w, ctrl).root},
			{"dhcp", newDHCPTab(w, ctrl).root},
			{"dns", newDNSTab(w, ctrl).root},
			{"portdetect", newPortDetectTab(w, ctrl).root},
			{"wanproxy", newLabNetTab(w, ctrl).root},
			{"usp", newUSPTab(w, ctrl).root},
			{"devices", newDevicesTab(w, ctrl).root},
			{"provisioning", newProvisioningTab(w, ctrl).root},
			{"inspector", newInspectorTab(a, w, ctrl).root},
			{"logs", newLogsTab(w, ctrl).root},
			{"settings", newSettingsTab(a, w, ctrl, th).root},
		}
		for _, tb := range tabs {
			t.Logf("tab %-12s MinSize = %.1fx%.1f", tb.name, tb.obj.MinSize().Width, tb.obj.MinSize().Height)
		}
		t.Fatalf("main UI MinSize %.1fx%.1f exceeds 900x600", ms.Width, ms.Height)
	}
}

func TestDeviceWorkspaceMinSize(t *testing.T) {
	setUIScale(1.0)
	defer setUIScale(1.0)

	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("DeviceWorkspace")

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelInfo})
	defer logMgr.Close()
	cfg := config.Default()
	ctrl := app.NewController(filepath.Join(t.TempDir(), "config.json"), cfg, logMgr)

	params := make([]device.ParamUpdate, 0, 200)
	for i := 0; i < 200; i++ {
		params = append(params, device.ParamUpdate{
			Name:  fmt.Sprintf("Device.X_LAB.Param%03d", i),
			Value: fmt.Sprintf("val-%d", i),
			Type:  "xsd:string",
		})
	}
	dev, _ := ctrl.Registry().UpsertFromInform(device.InformInfo{
		Manufacturer: "ZOWEE",
		OUI:          "10E840",
		ProductClass: "H173-681",
		SerialNumber: "TEST200",
		IPAddress:    "192.168.77.101",
		Events:       []string{"1 BOOT"},
		Params:       params,
		Now:          time.Now(),
	})

	devTab := newDevicesTab(w, ctrl)
	devTab.openDevice(dev)
	w.SetContent(devTab.root)

	ms := devTab.root.MinSize()
	if ms.Width > 900 || ms.Height > 600 {
		t.Fatalf("device workspace MinSize %.1fx%.1f exceeds 900x600", ms.Width, ms.Height)
	}
}

func TestThemeScale(t *testing.T) {
	defer setUIScale(1.0)
	th := newCompactTheme("light", 1.3)
	got := th.Size(theme.SizeNameText)
	want := float32(12.5 * 1.3)
	if math.Abs(float64(got-want)) > 0.01 {
		t.Fatalf("scaled SizeNameText = %.4f, want %.4f", got, want)
	}
}
