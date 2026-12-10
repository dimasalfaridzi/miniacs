package gui

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/portdetect"
)

type portDetectTab struct {
	root fyne.CanvasObject
	w    fyne.Window
	ctrl *app.Controller

	chkRaw        *widget.Check
	chkOnlySubnet *widget.Check
	chkProbe      *widget.Check
	chkHTTPCheck  *widget.Check
	chkVerbose    *widget.Check
	chkAutoStart  *widget.Check
	probeEntry    *widget.Entry
	rawFilter     *widget.Entry

	btnStart    *widget.Button
	btnStop     *widget.Button
	btnApplyACS *widget.Button
	progressBar *widget.ProgressBar
	lblStatus   *widget.Label

	detections []portdetect.DetectedEntry
	selected   int
	detTable   *widget.Table
	logEntry   *widget.Entry

	suppressVerbose    bool
	suppressOnlySubnet bool
	suppressHTTPCheck  bool
}

func newPortDetectTab(w fyne.Window, ctrl *app.Controller) *portDetectTab {
	cfg := ctrl.Config()
	t := &portDetectTab{
		w:           w,
		ctrl:        ctrl,
		selected:    -1,
		probeEntry:  widget.NewEntry(),
		rawFilter:   widget.NewEntry(),
		progressBar: widget.NewProgressBar(),
		lblStatus:   widget.NewLabel("Raw: Stopped | Probes: Stopped"),
		logEntry:    widget.NewMultiLineEntry(),
	}
	t.lblStatus.Wrapping = fyne.TextWrapWord
	t.logEntry.Disable()
	t.logEntry.Wrapping = fyne.TextWrapWord

	t.chkRaw = widget.NewCheck("Raw Sniffer (All 65,535 TCP/UDP — Admin)", nil)
	t.chkRaw.SetChecked(cfg.PortDetect.EnableRaw)

	t.chkOnlySubnet = widget.NewCheck("Only lab subnet (ignore off-subnet & broadcasts)", func(checked bool) {
		if t.suppressOnlySubnet {
			return
		}
		ctrl.SetPortDetectOnlySubnet(checked)
		c := ctrl.Config()
		c.PortDetect.OnlySubnet = checked
		_ = ctrl.SaveConfig(c)
	})
	t.chkOnlySubnet.SetChecked(cfg.PortDetect.OnlySubnet)

	t.chkProbe = widget.NewCheck("TCP Probe Listeners (HTTP Path / TLS SNI)", nil)
	t.chkProbe.SetChecked(cfg.PortDetect.EnableProbe)

	t.chkHTTPCheck = widget.NewCheck("Reply 200/204 to HTTP GET checks on probes", func(checked bool) {
		if t.suppressHTTPCheck {
			return
		}
		ctrl.SetPortDetectRespondHTTP(checked)
		c := ctrl.Config()
		c.PortDetect.RespondHTTPCheck = checked
		_ = ctrl.SaveConfig(c)
	})
	t.chkHTTPCheck.SetChecked(cfg.PortDetect.RespondHTTPCheck)

	t.chkVerbose = widget.NewCheck("Verbose progress & packet log", func(checked bool) {
		if t.suppressVerbose {
			return
		}
		ctrl.SetPortDetectVerbose(checked)
		c := ctrl.Config()
		c.PortDetect.Verbose = checked
		_ = ctrl.SaveConfig(c)
	})
	t.chkVerbose.SetChecked(cfg.PortDetect.Verbose)

	t.chkAutoStart = widget.NewCheck("Auto-start with MiniACS services", nil)
	t.chkAutoStart.SetChecked(cfg.PortDetect.AutoStart)

	t.probeEntry.SetText(cfg.PortDetect.ProbePorts)
	t.probeEntry.SetPlaceHolder("e.g. 80, 443, 7547, 8000-8099, 8080")

	t.rawFilter.SetText(cfg.PortDetect.RawPortFilter)
	t.rawFilter.SetPlaceHolder("All 1-65535 (or e.g. 7000-9999)")

	savePortDetectCfg := func(notify bool) bool {
		c := ctrl.Config()
		c.PortDetect.EnableRaw = t.chkRaw.Checked
		c.PortDetect.OnlySubnet = t.chkOnlySubnet.Checked
		c.PortDetect.EnableProbe = t.chkProbe.Checked
		c.PortDetect.RespondHTTPCheck = t.chkHTTPCheck.Checked
		c.PortDetect.Verbose = t.chkVerbose.Checked
		c.PortDetect.AutoStart = t.chkAutoStart.Checked
		c.PortDetect.ProbePorts = strings.TrimSpace(t.probeEntry.Text)
		c.PortDetect.RawPortFilter = strings.TrimSpace(t.rawFilter.Text)
		if err := ctrl.SaveConfig(c); err != nil {
			dialog.ShowError(err, w)
			return false
		}
		if notify {
			ctrl.Notify("Port Detector settings saved.")
		}
		return true
	}

	t.btnStart = widget.NewButton("Start Detector", func() {
		if !savePortDetectCfg(false) {
			return
		}
		runAsync(w, func() error {
			return ctrl.StartPortDetector(context.Background())
		}, nil)
	})
	t.btnStart.Importance = widget.HighImportance

	t.btnStop = widget.NewButton("Stop Detector", func() {
		runAsync(w, func() error {
			return ctrl.StopPortDetector(context.Background())
		}, nil)
	})
	t.btnStop.Disable()

	btnSave := widget.NewButton("Save Settings", func() {
		savePortDetectCfg(true)
	})

	btnClear := widget.NewButton("Clear Results", func() {
		t.selected = -1
		t.btnApplyACS.Disable()
		ctrl.ClearPortDetections()
	})

	t.btnApplyACS = widget.NewButton("Use Selected as ACS Port", func() {
		if t.selected < 0 || t.selected >= len(t.detections) {
			return
		}
		sel := t.detections[t.selected]
		msg := fmt.Sprintf("Set MiniACS ACS Listen Port to %d?", sel.Port)
		if strings.HasPrefix(sel.HTTPPath, "/") {
			msg = fmt.Sprintf("Set MiniACS ACS Listen Port to %d and ACS Path to %q?", sel.Port, sel.HTTPPath)
		}
		d := dialog.NewConfirm("Apply Detected ACS Port", msg, func(ok bool) {
			if !ok {
				return
			}
			if err := ctrl.ApplyDetectedACSPort(sel.Port, sel.HTTPPath); err != nil {
				dialog.ShowError(err, w)
			}
		}, w)
		sizedDialog(d, w, 440, 180)
		d.Show()
	})
	t.btnApplyACS.Disable()

	headers := []string{"Last Seen", "Source IP", "Dest IP", "Port", "Proto", "Hits", "Source", "DNS Domain", "Detail"}
	widths := []float32{75, 110, 110, 55, 80, 45, 75, 150, 220}
	t.detTable = simpleTable(headers, widths, func() [][]string {
		rows := make([][]string, len(t.detections))
		for i, d := range t.detections {
			rows[i] = []string{
				d.LastSeen.Format("15:04:05"),
				d.SrcIP,
				d.DstIP,
				strconv.Itoa(int(d.Port)),
				d.Proto,
				strconv.Itoa(d.Hits),
				d.Source,
				d.DNSName,
				d.Detail,
			}
		}
		return rows
	}, func(row int) {
		t.selected = row
		if row >= 0 && row < len(t.detections) {
			t.btnApplyACS.Enable()
		} else {
			t.btnApplyACS.Disable()
		}
	})

	hint := widget.NewLabel("Tip: Enable Catch-all DNS (DNS tab) for unknown domains or DHCP Option 3 for hardcoded IPs. Enable 'Create temporary Windows Firewall rules' (Network tab, Admin) so Probe Listeners accept inbound SYN packets.")
	hint.Wrapping = fyne.TextWrapWord

	topForm := container.NewVBox(
		toolbar(t.chkRaw, t.chkOnlySubnet, t.chkProbe, t.chkHTTPCheck, t.chkVerbose, t.chkAutoStart),
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Probe Ports / Ranges:"), t.probeEntry},
			{widget.NewLabel("Raw Port Filter:"), t.rawFilter},
		}),
		toolbar(t.btnStart, t.btnStop, btnSave, btnClear, t.btnApplyACS),
		t.progressBar,
		t.lblStatus,
		hint,
	)

	bottomSplit := container.NewVSplit(
		wrapCard("Detected Client Ports", t.detTable),
		wrapCard("Verbose Progress & Detection Log", t.logEntry),
	)
	bottomSplit.Offset = 0.62

	mainSplit := container.NewVSplit(
		wrapCard("Port Detection Configuration & Progress", container.NewVScroll(topForm)),
		bottomSplit,
	)
	mainSplit.Offset = 0.44
	t.root = mainSplit
	return t
}

func (t *portDetectTab) refresh(snap app.DashboardSnapshot) {
	p := snap.PortDetectProgress
	if t.chkVerbose.Checked != p.Verbose {
		t.suppressVerbose = true
		t.chkVerbose.SetChecked(p.Verbose)
		t.suppressVerbose = false
	}
	if t.chkOnlySubnet.Checked != p.OnlySubnet {
		t.suppressOnlySubnet = true
		t.chkOnlySubnet.SetChecked(p.OnlySubnet)
		t.suppressOnlySubnet = false
	}
	if t.chkHTTPCheck.Checked != p.RespondHTTPCheck {
		t.suppressHTTPCheck = true
		t.chkHTTPCheck.SetChecked(p.RespondHTTPCheck)
		t.suppressHTTPCheck = false
	}

	if p.Running {
		t.btnStart.Disable()
		t.btnStop.Enable()
	} else {
		t.btnStart.Enable()
		t.btnStop.Disable()
	}

	t.progressBar.SetValue(p.ProbeProgress)
	t.lblStatus.SetText(fmt.Sprintf(
		"Bind: %s | Raw: %s (pkts=%d, matched=%d) | Probes: %s (bound=%d/%d, skip=%d, fail=%d, conns=%d) | Detected: %d",
		p.BindIP, p.RawState, p.RawPacketsTotal, p.RawPacketsMatched,
		p.ProbeState, p.ProbeBound, p.ProbeTotal, p.ProbeSkipped, p.ProbeFailed,
		p.ProbeConnsTotal, p.DetectionsCount,
	))

	t.detections = append([]portdetect.DetectedEntry(nil), snap.PortDetections...)
	if t.selected >= len(t.detections) {
		t.selected = -1
		t.btnApplyACS.Disable()
	}
	t.detTable.Refresh()

	logTxt := strings.Join(snap.PortDetectLogs, "\n")
	if t.logEntry.Text != logTxt {
		t.logEntry.SetText(logTxt)
	}
}
