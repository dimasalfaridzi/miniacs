package gui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
)

type dashboardTab struct {
	root fyne.CanvasObject

	lblInterface *widget.Label
	lblLocalIP   *widget.Label
	lblMode      *widget.Label
	lblDHCP      *widget.Label
	lblDNS       *widget.Label
	lblACS       *widget.Label
	lblUSP       *widget.Label
	lblLeases    *widget.Label
	lblDevices   *widget.Label
	lblSessions  *widget.Label
	lblTasks     *widget.Label

	btnStart    *widget.Button
	btnStop     *widget.Button
	btnMode     *widget.Button
	recentEntry *widget.Entry
}

func newDashboardTab(w fyne.Window, ctrl *app.Controller) *dashboardTab {
	t := &dashboardTab{
		lblInterface: widget.NewLabel("-"),
		lblLocalIP:   widget.NewLabel("-"),
		lblMode:      widget.NewLabel("-"),
		lblDHCP:      widget.NewLabel("-"),
		lblDNS:       widget.NewLabel("-"),
		lblACS:       widget.NewLabel("-"),
		lblUSP:       widget.NewLabel("-"),
		lblLeases:    widget.NewLabel("0"),
		lblDevices:   widget.NewLabel("0"),
		lblSessions:  widget.NewLabel("0"),
		lblTasks:     widget.NewLabel("0"),
		recentEntry:  widget.NewMultiLineEntry(),
	}
	t.recentEntry.Disable()
	t.recentEntry.Wrapping = fyne.TextWrapWord

	t.btnStart = widget.NewButton("Start Services", func() {
		runAsync(w, func() error {
			return ctrl.StartServices(context.Background())
		}, nil)
	})
	t.btnStart.Importance = widget.HighImportance

	t.btnStop = widget.NewButton("Stop Services", func() {
		runAsync(w, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			return ctrl.StopServices(ctx)
		}, nil)
	})

	t.btnMode = widget.NewButton("Switch to Provisioning Mode", func() {
		cur := ctrl.Mode()
		if cur == config.ModeMonitor {
			dialog.ShowConfirm("Enable Provisioning Mode",
				"Monitor mode is read-only. Switching to Provisioning mode allows explicit operator-approved configuration changes (SetParameterValues) to authorized laboratory CPEs.\n\nSwitch to Provisioning mode?",
				func(ok bool) {
					if ok {
						ctrl.SetMode(config.ModeProvisioning)
					}
				}, w)
		} else {
			ctrl.SetMode(config.ModeMonitor)
		}
	})

	controls := toolbar(t.btnStart, t.btnStop, t.btnMode)

	statusCard := wrapCard("Interface & Services", kvGrid([][2]fyne.CanvasObject{
		{widget.NewLabel("Provisioning Interface:"), t.lblInterface},
		{widget.NewLabel("Local IP Address:"), t.lblLocalIP},
		{widget.NewLabel("Operating Mode:"), t.lblMode},
		{widget.NewLabel("DHCP Service:"), t.lblDHCP},
		{widget.NewLabel("DNS Service:"), t.lblDNS},
		{widget.NewLabel("ACS Service:"), t.lblACS},
		{widget.NewLabel("USP (TR-369):"), t.lblUSP},
	}))

	countersCard := wrapCard("Live Telemetry", kvGrid([][2]fyne.CanvasObject{
		{widget.NewLabel("Active DHCP Leases:"), t.lblLeases},
		{widget.NewLabel("Detected CPEs:"), t.lblDevices},
		{widget.NewLabel("Active CWMP Sessions:"), t.lblSessions},
		{widget.NewLabel("Pending Provisioning Tasks:"), t.lblTasks},
	}))

	topGrid := responsiveTwoCol(statusCard, countersCard)
	topArea := container.NewVScroll(container.NewVBox(controls, topGrid))
	eventsCard := wrapCard("Recent Events", t.recentEntry)

	split := container.NewVSplit(topArea, eventsCard)
	split.Offset = 0.56
	t.root = split
	return t
}

func (t *dashboardTab) refresh(snap app.DashboardSnapshot) {
	iface := snap.Config.Network.AdapterName
	if iface == "" {
		iface = "(not selected — open Network tab)"
	}
	t.lblInterface.SetText(iface)
	t.lblLocalIP.SetText(fmt.Sprintf("%s / %s", snap.Config.EffectiveBindIP(), snap.Config.Network.SubnetMask))
	if snap.Mode == config.ModeProvisioning {
		t.lblMode.SetText("Provisioning (Explicit Approval Required)")
		t.btnMode.SetText("Return to Monitor Mode")
	} else {
		t.lblMode.SetText("Monitor (Read-Only)")
		t.btnMode.SetText("Switch to Provisioning Mode")
	}

	t.lblDHCP.SetText(formatSvcStatus(snap.DHCPStatus))
	t.lblDNS.SetText(formatSvcStatus(snap.DNSStatus))
	t.lblACS.SetText(formatSvcStatus(snap.ACSStatus))
	if snap.USPStatus.Running {
		t.lblUSP.SetText(fmt.Sprintf("Running (%d agent(s))", len(snap.USPStatus.Agents)))
	} else {
		t.lblUSP.SetText("Stopped")
	}

	running := snap.DHCPStatus.State == "Running" || snap.DNSStatus.State == "Running" || snap.ACSStatus.State == "Running" || snap.USPStatus.Running
	if running {
		t.btnStart.Disable()
		t.btnStop.Enable()
	} else {
		t.btnStart.Enable()
		t.btnStop.Disable()
	}

	t.lblLeases.SetText(fmt.Sprintf("%d", len(snap.Leases)))
	t.lblDevices.SetText(fmt.Sprintf("%d", len(snap.Devices)))
	t.lblSessions.SetText(fmt.Sprintf("%d", snap.ActiveSessions))

	pending := 0
	for _, tk := range snap.Tasks {
		if tk.Status == "Pending" || tk.Status == "InProgress" {
			pending++
		}
	}
	t.lblTasks.SetText(fmt.Sprintf("%d", pending))

	// Show last 15 log events without causing unnecessary updates if unchanged.
	// Using controller's log manager is lightweight; pull via recent buffer.
}

func (t *dashboardTab) setRecentLines(lines []string) {
	txt := strings.Join(lines, "\n")
	if t.recentEntry.Text != txt {
		t.recentEntry.SetText(txt)
	}
}
