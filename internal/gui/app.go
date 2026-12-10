package gui

import (
	"context"
	_ "embed"
	"fmt"
	"image/color"
	"time"

	"fyne.io/fyne/v2"
	fyneapp "fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/logging"
)

//go:embed icon.png
var iconPNG []byte

type refreshable interface {
	refresh(snap app.DashboardSnapshot)
}

// Run launches the MiniACS Fyne desktop GUI and blocks until closed.
func Run(ctrl *app.Controller) {
	a := fyneapp.NewWithID("io.github.dimasalfaridzi.miniacs")
	iconRes := fyne.NewStaticResource("icon.png", iconPNG)
	a.SetIcon(iconRes)

	cfg := ctrl.Config()
	th := newCompactTheme(cfg.GUI.Theme, float32(cfg.GUI.UIScale))
	a.Settings().SetTheme(th)

	w := a.NewWindow("MiniACS — Offline CPE Provisioning & Diagnostic Utility")
	w.SetIcon(iconRes)
	w.SetMaster()

	ww := float32(cfg.GUI.WindowWidth)
	wh := float32(cfg.GUI.WindowHeight)
	if ww < 640 {
		ww = 1024
	}
	if wh < 480 {
		wh = 680
	}
	w.Resize(fyne.NewSize(ww, wh))

	root, stopTicker := BuildMainUI(a, w, ctrl, th)
	w.SetContent(root)

	saveWindowSize := func() {
		if w.Canvas() == nil {
			return
		}
		sz := w.Canvas().Size()
		if sz.Width >= 640 && sz.Height >= 480 {
			c := ctrl.Config()
			c.GUI.WindowWidth = int(sz.Width)
			c.GUI.WindowHeight = int(sz.Height)
			_ = ctrl.SaveConfig(c)
		}
	}

	w.SetCloseIntercept(func() {
		if ctrl.ServicesRunning() {
			dialog.ShowConfirm("Stop Services & Exit",
				"MiniACS services are still running. Stop all services, restore any temporary network changes, and exit?",
				func(ok bool) {
					if !ok {
						return
					}
					go func() {
						saveWindowSize()
						ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
						defer cancel()
						_ = ctrl.StopServices(ctx)
						stopTicker()
						w.Close()
					}()
				}, w)
			return
		}
		saveWindowSize()
		stopTicker()
		w.Close()
	})

	// Check for leftover recovery state from a previous ungraceful exit.
	if rec, err := ctrl.PendingRecovery(); err == nil && rec != nil {
		dialog.ShowConfirm("Incomplete Network Session Detected",
			"MiniACS found an un-restored network configuration for adapter \""+rec.AdapterName+
				"\". Would you like to restore the original configuration and clean up temporary firewall rules now?",
			func(ok bool) {
				if ok {
					runAsync(w, ctrl.RestoreNetwork, nil)
				}
			}, w)
	}

	w.ShowAndRun()
}

// BuildMainUI constructs the tabbed workspace and starts the 500ms refresh ticker.
// Returns the root canvas object and a stop function for the ticker.
func BuildMainUI(a fyne.App, w fyne.Window, ctrl *app.Controller, th *compactTheme) (fyne.CanvasObject, func()) {
	if th == nil {
		cfg := ctrl.Config()
		th = newCompactTheme(cfg.GUI.Theme, float32(cfg.GUI.UIScale))
	}

	bannerBg := canvas.NewRectangle(color.NRGBA{R: 217, G: 119, B: 6, A: 255})
	bannerText := widget.NewLabelWithStyle(
		"PROVISIONING MODE ACTIVE — Explicit device approval will send configuration-changing CWMP RPCs",
		fyne.TextAlignCenter, fyne.TextStyle{Bold: true},
	)
	bannerText.Truncation = fyne.TextTruncateEllipsis
	provBanner := container.NewStack(bannerBg, container.NewPadded(bannerText))
	provBanner.Hide()

	statusLeft := widget.NewLabel("Monitor | ACS: Stopped | Devices: 0")
	statusRight := widget.NewLabel("")
	statusRight.Truncation = fyne.TextTruncateEllipsis
	statusRight.Alignment = fyne.TextAlignTrailing
	statusBar := container.NewBorder(widget.NewSeparator(), nil, statusLeft, nil, statusRight)

	dashTab := newDashboardTab(w, ctrl)
	netTab := newNetworkTab(w, ctrl)
	dhcpTab := newDHCPTab(w, ctrl)
	dnsTab := newDNSTab(w, ctrl)
	portTab := newPortDetectTab(w, ctrl)
	labnetTab := newLabNetTab(w, ctrl)
	uspTab := newUSPTab(w, ctrl)
	devTab := newDevicesTab(w, ctrl)
	provTab := newProvisioningTab(w, ctrl)
	inspTab := newInspectorTab(a, w, ctrl)
	logsTab := newLogsTab(w, ctrl)
	setTab := newSettingsTab(a, w, ctrl, th)

	tabs := container.NewAppTabs(
		container.NewTabItem("Dashboard", dashTab.root),
		container.NewTabItem("Network", netTab.root),
		container.NewTabItem("DHCP", dhcpTab.root),
		container.NewTabItem("DNS", dnsTab.root),
		container.NewTabItem("Port Detector", portTab.root),
		container.NewTabItem("WAN & Proxy", labnetTab.root),
		container.NewTabItem("USP (TR-369)", uspTab.root),
		container.NewTabItem("Devices", devTab.root),
		container.NewTabItem("Provisioning", provTab.root),
		container.NewTabItem("Inspector", inspTab.root),
		container.NewTabItem("Logs", logsTab.root),
		container.NewTabItem("Settings", setTab.root),
	)
	tabs.SetTabLocation(container.TabLocationLeading)

	pages := []refreshable{dashTab, netTab, dhcpTab, dnsTab, portTab, labnetTab, uspTab, devTab, provTab, inspTab, logsTab, setTab}

	applySnap := func(snap app.DashboardSnapshot) {
		if snap.Mode == config.ModeProvisioning {
			provBanner.Show()
		} else {
			provBanner.Hide()
		}
		for _, p := range pages {
			p.refresh(snap)
		}
		recent := ctrl.LogManager().Recent(150)
		var dashLines []string
		var dhcpLines []string
		startDash := len(recent) - 20
		if startDash < 0 {
			startDash = 0
		}
		for i := startDash; i < len(recent); i++ {
			dashLines = append(dashLines, recent[i].FormatLine())
		}
		for _, e := range recent {
			if e.Module == logging.ModDHCP {
				dhcpLines = append(dhcpLines, e.FormatLine())
			}
		}
		dashTab.setRecentLines(dashLines)
		dhcpTab.setDHCPLogs(dhcpLines)

		modeLbl := "Monitor"
		if snap.Mode == config.ModeProvisioning {
			modeLbl = "PROVISIONING"
		}
		uspText := "Stopped"
		if snap.USPStatus.Running {
			uspText = fmt.Sprintf("Running (%d)", len(snap.USPStatus.Agents))
		}
		statusLeft.SetText(fmt.Sprintf("%s | ACS: %s | USP: %s | Devices: %d", modeLbl, formatSvcStatus(snap.ACSStatus), uspText, len(snap.Devices)))
		if snap.Notice != "" && !snap.NoticeTime.IsZero() {
			statusRight.SetText(fmt.Sprintf("[%s] %s", snap.NoticeTime.Format("15:04:05"), snap.Notice))
		}
	}

	applySnap(ctrl.Snapshot())

	doneCh := make(chan struct{})
	ticker := time.NewTicker(500 * time.Millisecond)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-ticker.C:
				snap := ctrl.Snapshot()
				applySnap(snap)
			}
		}
	}()

	stop := func() {
		select {
		case <-doneCh:
		default:
			close(doneCh)
		}
	}

	root := container.NewBorder(provBanner, statusBar, nil, nil, tabs)
	return root, stop
}
