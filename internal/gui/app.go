package gui

import (
	"context"
	_ "embed"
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
	a := fyneapp.NewWithID("com.klcbs.miniacs")
	iconRes := fyne.NewStaticResource("icon.png", iconPNG)
	a.SetIcon(iconRes)

	cfg := ctrl.Config()
	th := newCompactTheme(cfg.GUI.Theme)
	a.Settings().SetTheme(th)

	w := a.NewWindow("MiniACS — Offline CPE Provisioning & Diagnostic Utility")
	w.SetIcon(iconRes)
	w.SetMaster()

	ww := float32(cfg.GUI.WindowWidth)
	wh := float32(cfg.GUI.WindowHeight)
	if ww < 800 {
		ww = 1200
	}
	if wh < 600 {
		wh = 800
	}
	w.Resize(fyne.NewSize(ww, wh))

	root, stopTicker := BuildMainUI(a, w, ctrl, th)
	w.SetContent(root)

	w.SetCloseIntercept(func() {
		if ctrl.ServicesRunning() {
			dialog.ShowConfirm("Stop Services & Exit",
				"MiniACS services are still running. Stop all services, restore any temporary network changes, and exit?",
				func(ok bool) {
					if !ok {
						return
					}
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
						defer cancel()
						_ = ctrl.StopServices(ctx)
						stopTicker()
						fyne.Do(func() {
							w.Close()
						})
					}()
				}, w)
			return
		}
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
		th = newCompactTheme(ctrl.Config().GUI.Theme)
	}

	bannerBg := canvas.NewRectangle(color.NRGBA{R: 217, G: 119, B: 6, A: 255})
	bannerText := widget.NewLabelWithStyle(
		"PROVISIONING MODE ACTIVE — Explicit device approval will send configuration-changing CWMP RPCs",
		fyne.TextAlignCenter, fyne.TextStyle{Bold: true},
	)
	provBanner := container.NewStack(bannerBg, container.NewPadded(bannerText))
	provBanner.Hide()

	dashTab := newDashboardTab(w, ctrl)
	netTab := newNetworkTab(w, ctrl)
	dhcpTab := newDHCPTab(w, ctrl)
	dnsTab := newDNSTab(w, ctrl)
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
		container.NewTabItem("Devices", devTab.root),
		container.NewTabItem("Provisioning", provTab.root),
		container.NewTabItem("CWMP Inspector", inspTab.root),
		container.NewTabItem("Logs", logsTab.root),
		container.NewTabItem("Settings", setTab.root),
	)
	tabs.SetTabLocation(container.TabLocationLeading)

	pages := []refreshable{dashTab, netTab, dhcpTab, dnsTab, devTab, provTab, inspTab, logsTab, setTab}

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
		startDash := max(0, len(recent)-20)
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
				fyne.Do(func() {
					applySnap(snap)
				})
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

	root := container.NewBorder(provBanner, nil, nil, nil, tabs)
	return root, stop
}
