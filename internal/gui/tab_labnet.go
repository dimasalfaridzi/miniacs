package gui

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
)

type labnetTab struct {
	root fyne.CanvasObject
	w    fyne.Window
	ctrl *app.Controller

	chkNTP       *widget.Check
	chkICMP      *widget.Check
	chkProxy     *widget.Check
	chkAutoStart *widget.Check
	ntpPortEntry *widget.Entry
	icmpTargets  *widget.Entry

	btnStart  *widget.Button
	btnStop   *widget.Button
	lblStatus *widget.Label

	rules     []config.ProxyRuleConfig
	ruleSel   int
	ruleTable *widget.Table
}

func newLabNetTab(w fyne.Window, ctrl *app.Controller) *labnetTab {
	cfg := ctrl.Config()
	t := &labnetTab{
		w:            w,
		ctrl:         ctrl,
		ruleSel:      -1,
		ntpPortEntry: widget.NewEntry(),
		icmpTargets:  widget.NewEntry(),
		lblStatus:    widget.NewLabel("NTP: Stopped | ICMP: Stopped | Proxy: Stopped"),
		rules:        append([]config.ProxyRuleConfig(nil), cfg.LabNet.ProxyRules...),
	}
	t.lblStatus.Wrapping = fyne.TextWrapWord

	t.chkNTP = widget.NewCheck("Local NTP Server (UDP)", nil)
	t.chkNTP.SetChecked(cfg.LabNet.NTPEnabled)

	t.chkICMP = widget.NewCheck("Offline ICMP Ping Responder (Npcap)", nil)
	t.chkICMP.SetChecked(cfg.LabNet.ICMPEnabled)

	t.chkProxy = widget.NewCheck("Selective TCP Passthrough Proxy", nil)
	t.chkProxy.SetChecked(cfg.LabNet.ProxyEnabled)

	t.chkAutoStart = widget.NewCheck("Auto-start with Services", nil)
	t.chkAutoStart.SetChecked(cfg.LabNet.AutoStart)

	t.ntpPortEntry.SetText(strconv.Itoa(cfg.LabNet.NTPPort))
	t.icmpTargets.SetText(cfg.LabNet.ICMPTargets)
	t.icmpTargets.SetPlaceHolder("8.8.8.8, 1.1.1.1 (empty = any external IP)")

	saveLabNetCfg := func(notify bool) bool {
		c := ctrl.Config()
		ntpPort, err := strconv.Atoi(strings.TrimSpace(t.ntpPortEntry.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid NTP port: %w", err), w)
			return false
		}
		c.LabNet.NTPEnabled = t.chkNTP.Checked
		c.LabNet.ICMPEnabled = t.chkICMP.Checked
		c.LabNet.ProxyEnabled = t.chkProxy.Checked
		c.LabNet.AutoStart = t.chkAutoStart.Checked
		c.LabNet.NTPPort = ntpPort
		c.LabNet.ICMPTargets = strings.TrimSpace(t.icmpTargets.Text)
		c.LabNet.ProxyRules = append([]config.ProxyRuleConfig(nil), t.rules...)
		if err := ctrl.SaveConfig(c); err != nil {
			dialog.ShowError(err, w)
			return false
		}
		if notify {
			ctrl.Notify("WAN & Proxy configuration saved.")
		}
		return true
	}

	t.btnStart = widget.NewButton("Start WAN & Proxy", func() {
		if !saveLabNetCfg(false) {
			return
		}
		runAsync(w, func() error {
			return ctrl.StartLabNet(context.Background())
		}, nil)
	})
	t.btnStart.Importance = widget.HighImportance

	t.btnStop = widget.NewButton("Stop WAN & Proxy", func() {
		runAsync(w, func() error {
			return ctrl.StopLabNet(context.Background())
		}, nil)
	})
	t.btnStop.Disable()

	btnSave := widget.NewButton("Save Settings", func() {
		saveLabNetCfg(true)
	})

	newListenPort := widget.NewEntry()
	newListenPort.SetPlaceHolder("Listen Port (e.g. 7547 or 8080)")
	newTargetAddr := widget.NewEntry()
	newTargetAddr.SetPlaceHolder("Target host:port (e.g. 198.51.100.10:7547)")

	btnAddRule := widget.NewButton("Add Rule", func() {
		p, err := strconv.Atoi(strings.TrimSpace(newListenPort.Text))
		if err != nil || p < 1 || p > 65535 {
			dialog.ShowError(fmt.Errorf("enter listen port 1..65535"), w)
			return
		}
		tgt := strings.TrimSpace(newTargetAddr.Text)
		if h, ps, splitErr := net.SplitHostPort(tgt); splitErr != nil || strings.TrimSpace(h) == "" || strings.TrimSpace(ps) == "" {
			dialog.ShowError(fmt.Errorf("enter valid target host:port (e.g. 203.0.113.10:7547)"), w)
			return
		}
		t.rules = append(t.rules, config.ProxyRuleConfig{
			ListenPort: p,
			TargetAddr: tgt,
			Enabled:    true,
		})
		t.ruleTable.Refresh()
		newListenPort.SetText("")
		newTargetAddr.SetText("")
		saveLabNetCfg(true)
	})

	btnRemoveRule := widget.NewButton("Remove Selected", func() {
		if t.ruleSel >= 0 && t.ruleSel < len(t.rules) {
			t.rules = append(t.rules[:t.ruleSel], t.rules[t.ruleSel+1:]...)
			t.ruleSel = -1
			t.ruleTable.Refresh()
			saveLabNetCfg(true)
		}
	})

	t.ruleTable = simpleTable([]string{"Enabled", "Listen Port (Isolated)", "Remote Target"}, []float32{75, 160, 260}, func() [][]string {
		rows := make([][]string, len(t.rules))
		for i, r := range t.rules {
			en := "No"
			if r.Enabled {
				en = "Yes"
			}
			rows[i] = []string{en, strconv.Itoa(r.ListenPort), r.TargetAddr}
		}
		return rows
	}, func(row int) { t.ruleSel = row })

	hint := widget.NewLabel("Tip: For ping 8.8.8.8 checks, enable DHCP Option 3 (Advertise Router) and Offline ICMP Responder (requires Npcap + physical Ethernet adapter).")
	hint.Wrapping = fyne.TextWrapWord

	topForm := container.NewVBox(
		toolbar(t.chkNTP, t.chkICMP, t.chkProxy, t.chkAutoStart),
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("NTP Listen Port (UDP):"), t.ntpPortEntry},
			{widget.NewLabel("ICMP Ping Targets:"), t.icmpTargets},
		}),
		toolbar(t.btnStart, t.btnStop, btnSave),
		t.lblStatus,
		hint,
	)

	ruleControls := container.NewVBox(
		container.NewGridWithColumns(2, newListenPort, newTargetAddr),
		toolbar(btnAddRule, btnRemoveRule),
	)
	rulePanel := container.NewBorder(ruleControls, nil, nil, nil, t.ruleTable)

	mainSplit := container.NewVSplit(
		wrapCard("Offline WAN Simulation & Selective TCP Proxy", container.NewVScroll(topForm)),
		wrapCard("Selective TCP Proxy Rules", rulePanel),
	)
	mainSplit.Offset = 0.48
	t.root = mainSplit
	return t
}

func (t *labnetTab) refresh(snap app.DashboardSnapshot) {
	ln := snap.LabNet
	if ln.Running {
		t.btnStart.Disable()
		t.btnStop.Enable()
	} else {
		t.btnStart.Enable()
		t.btnStop.Disable()
	}
	npcapStr := "Not found"
	if ln.NpcapAvailable {
		npcapStr = "Available"
	}
	lastPing := ""
	if ln.ICMPLastTarget != "" {
		lastPing = ", last=" + ln.ICMPLastTarget
	}
	t.lblStatus.SetText(fmt.Sprintf(
		"Npcap: %s | NTP: %s (replies=%d) | ICMP: %s (replies=%d%s) | Proxy: %s (conns=%d)",
		npcapStr, ln.NTPState, ln.NTPReplies, ln.ICMPState, ln.ICMPReplies, lastPing, ln.ProxyState, ln.ProxyConns,
	))
}
