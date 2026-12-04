package gui

import (
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
)

type settingsTab struct {
	root fyne.CanvasObject

	themeSel      *widget.Select
	scaleSel      *widget.Select
	logLevelSel   *widget.Select
	chkFileLog    *widget.Check
	acsPort       *widget.Entry
	acsPath       *widget.Entry
	sessionSec    *widget.Entry
	maxBodyKB     *widget.Entry
	chkAutoReadMS *widget.Check
	chkAutoSummon *widget.Check
	chkAutoTree   *widget.Check
	defCRUser     *widget.Entry
	defCRPass     *widget.Entry
	chkAllowList  *widget.Check
	allowSerials  *widget.Entry
	queueExpMin   *widget.Entry
	queueRetries  *widget.Entry
}

var uiScaleLabels = []struct {
	label string
	value float64
}{
	{"85% (Compact)", 0.85},
	{"100% (Standard)", 1.0},
	{"115% (Comfortable)", 1.15},
	{"130% (Large)", 1.30},
	{"150% (Extra Large)", 1.50},
}

func scaleLabelForValue(v float64) string {
	v = config.NormalizeUIScale(v)
	best := uiScaleLabels[1].label
	bestDiff := 999.0
	for _, opt := range uiScaleLabels {
		d := v - opt.value
		if d < 0 {
			d = -d
		}
		if d < bestDiff {
			bestDiff = d
			best = opt.label
		}
	}
	return best
}

func scaleValueForLabel(lbl string) float64 {
	for _, opt := range uiScaleLabels {
		if opt.label == lbl {
			return opt.value
		}
	}
	return 1.0
}

func newSettingsTab(a fyne.App, w fyne.Window, ctrl *app.Controller, th *compactTheme) *settingsTab {
	cfg := ctrl.Config()
	scaleOpts := make([]string, len(uiScaleLabels))
	for i, opt := range uiScaleLabels {
		scaleOpts[i] = opt.label
	}
	t := &settingsTab{
		themeSel:      widget.NewSelect([]string{"system", "light", "dark"}, nil),
		scaleSel:      widget.NewSelect(scaleOpts, nil),
		logLevelSel:   widget.NewSelect([]string{"DEBUG", "INFO", "WARN", "ERROR"}, nil),
		chkFileLog:    widget.NewCheck("Write daily redacted log files (%LOCALAPPDATA%\\MiniACS)", nil),
		acsPort:       widget.NewEntry(),
		acsPath:       widget.NewEntry(),
		sessionSec:    widget.NewEntry(),
		maxBodyKB:     widget.NewEntry(),
		chkAutoReadMS: widget.NewCheck("Auto-read ManagementServer params after Inform", nil),
		chkAutoSummon: widget.NewCheck("Auto-Summon CPE when tasks are queued (GenieACS-style)", nil),
		chkAutoTree:   widget.NewCheck("Auto-discover full parameter tree on first Inform/boot", nil),
		defCRUser:     widget.NewEntry(),
		defCRPass:     widget.NewPasswordEntry(),
		chkAllowList:  widget.NewCheck("Enforce CPE serial-number allow-list (HTTP 403)", nil),
		allowSerials:  widget.NewEntry(),
		queueExpMin:   widget.NewEntry(),
		queueRetries:  widget.NewEntry(),
	}

	t.themeSel.SetSelected(cfg.GUI.Theme)
	if t.themeSel.Selected == "" {
		t.themeSel.SetSelected("system")
	}
	t.scaleSel.SetSelected(scaleLabelForValue(cfg.GUI.UIScale))
	t.logLevelSel.SetSelected(cfg.Logging.Level)
	if t.logLevelSel.Selected == "" {
		t.logLevelSel.SetSelected("INFO")
	}
	t.chkFileLog.SetChecked(cfg.Logging.FileLogging)
	t.acsPort.SetText(strconv.Itoa(cfg.ACS.Port))
	t.acsPath.SetText(cfg.ACS.Path)
	t.sessionSec.SetText(strconv.Itoa(cfg.ACS.SessionTimeoutSec))
	t.maxBodyKB.SetText(strconv.FormatInt(cfg.ACS.MaxBodyBytes/1024, 10))
	t.chkAutoReadMS.SetChecked(cfg.ACS.AutoReadManagementServer)
	t.chkAutoSummon.SetChecked(cfg.ACS.AutoSummon)
	t.chkAutoTree.SetChecked(cfg.ACS.AutoDiscoverTree)
	du, dp, _ := cfg.ACS.DefaultConnReq()
	t.defCRUser.SetText(du)
	t.defCRPass.SetText(dp)
	t.defCRUser.SetPlaceHolder("Optional fallback username")
	t.defCRPass.SetPlaceHolder("Optional fallback password (DPAPI encrypted)")

	chkShowCRPass := widget.NewCheck("Show", func(show bool) {
		t.defCRPass.Password = !show
		t.defCRPass.Refresh()
	})

	t.chkAllowList.SetChecked(cfg.ACS.AllowListEnabled)
	t.allowSerials.SetText(strings.Join(cfg.ACS.AllowListSerials, ", "))
	t.queueExpMin.SetText(strconv.Itoa(cfg.Queue.ExpirationMinutes))
	t.queueRetries.SetText(strconv.Itoa(cfg.Queue.MaxRetries))

	btnSave := widget.NewButton("Save All Settings", func() {
		c := ctrl.Config()
		prevScale := config.NormalizeUIScale(c.GUI.UIScale)
		newScale := scaleValueForLabel(t.scaleSel.Selected)

		c.GUI.Theme = t.themeSel.Selected
		c.GUI.UIScale = newScale
		c.Logging.Level = t.logLevelSel.Selected
		c.Logging.FileLogging = t.chkFileLog.Checked

		port, err := strconv.Atoi(strings.TrimSpace(t.acsPort.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid ACS port: %w", err), w)
			return
		}
		sessSec, err := strconv.Atoi(strings.TrimSpace(t.sessionSec.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid session timeout: %w", err), w)
			return
		}
		bodyKB, err := strconv.ParseInt(strings.TrimSpace(t.maxBodyKB.Text), 10, 64)
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid max body KB: %w", err), w)
			return
		}
		qExp, err := strconv.Atoi(strings.TrimSpace(t.queueExpMin.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid queue expiration: %w", err), w)
			return
		}
		qRet, err := strconv.Atoi(strings.TrimSpace(t.queueRetries.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid queue retries: %w", err), w)
			return
		}

		c.ACS.Port = port
		c.ACS.Path = strings.TrimSpace(t.acsPath.Text)
		c.ACS.SessionTimeoutSec = sessSec
		c.ACS.MaxBodyBytes = bodyKB * 1024
		c.ACS.AutoReadManagementServer = t.chkAutoReadMS.Checked
		c.ACS.AutoSummon = t.chkAutoSummon.Checked
		c.ACS.AutoDiscoverTree = t.chkAutoTree.Checked
		if err := c.ACS.SetDefaultConnReq(t.defCRUser.Text, t.defCRPass.Text); err != nil {
			dialog.ShowError(err, w)
			return
		}
		c.ACS.AllowListEnabled = t.chkAllowList.Checked
		var serials []string
		for _, part := range strings.Split(t.allowSerials.Text, ",") {
			if s := strings.TrimSpace(part); s != "" {
				serials = append(serials, s)
			}
		}
		c.ACS.AllowListSerials = serials
		c.Queue.ExpirationMinutes = qExp
		c.Queue.MaxRetries = qRet

		if err := ctrl.SaveConfig(c); err != nil {
			dialog.ShowError(err, w)
			return
		}
		if th != nil && a != nil {
			th.setMode(c.GUI.Theme)
			th.setScale(float32(newScale))
			a.Settings().SetTheme(th)
		}
		if prevScale != newScale {
			ctrl.Notify("Settings saved. UI scale applied (table column widths update fully on restart).")
		} else {
			ctrl.Notify("Settings saved to " + ctrl.ConfigPath())
		}
	})
	btnSave.Importance = widget.HighImportance

	form := container.NewVBox(
		wrapCard("Appearance & Logging", container.NewVBox(
			kvGrid([][2]fyne.CanvasObject{
				{widget.NewLabel("Theme:"), t.themeSel},
				{widget.NewLabel("UI Scale / Density:"), t.scaleSel},
				{widget.NewLabel("Log Level:"), t.logLevelSel},
				{widget.NewLabel("Config File Path:"), newReadOnlyEntry(ctrl.ConfigPath())},
			}),
			t.chkFileLog,
			widget.NewLabel("Tip: For extreme OS HiDPI scaling overrides, launch with env FYNE_SCALE=1.25."),
		)),
		wrapCard("GenieACS-style Behavior & Default Credentials", container.NewVBox(
			t.chkAutoSummon,
			t.chkAutoTree,
			t.chkAutoReadMS,
			kvGrid([][2]fyne.CanvasObject{
				{widget.NewLabel("Default CR Username:"), t.defCRUser},
				{widget.NewLabel("Default CR Password:"), container.NewBorder(nil, nil, nil, chkShowCRPass, t.defCRPass)},
			}),
		)),
		wrapCard("CWMP / ACS Listener & Security", container.NewVBox(
			kvGrid([][2]fyne.CanvasObject{
				{widget.NewLabel("ACS Listen Port:"), t.acsPort},
				{widget.NewLabel("ACS URL Path:"), t.acsPath},
				{widget.NewLabel("Session Timeout (s):"), t.sessionSec},
				{widget.NewLabel("Max HTTP Body (KB):"), t.maxBodyKB},
				{widget.NewLabel("Allowed Serials:"), t.allowSerials},
			}),
			t.chkAllowList,
		)),
		wrapCard("RPC Task Queue", kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Task Expiry (min):"), t.queueExpMin},
			{widget.NewLabel("Max Retries / Task:"), t.queueRetries},
		})),
		toolbar(btnSave),
	)

	t.root = container.NewVScroll(form)
	return t
}

func (t *settingsTab) refresh(app.DashboardSnapshot) {}
