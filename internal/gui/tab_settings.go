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
)

type settingsTab struct {
	root fyne.CanvasObject

	themeSel      *widget.Select
	logLevelSel   *widget.Select
	chkFileLog    *widget.Check
	acsPort       *widget.Entry
	acsPath       *widget.Entry
	sessionSec    *widget.Entry
	maxBodyKB     *widget.Entry
	chkAutoReadMS *widget.Check
	chkAllowList  *widget.Check
	allowSerials  *widget.Entry
	queueExpMin   *widget.Entry
	queueRetries  *widget.Entry
}

func newSettingsTab(a fyne.App, w fyne.Window, ctrl *app.Controller, th *compactTheme) *settingsTab {
	cfg := ctrl.Config()
	t := &settingsTab{
		themeSel:      widget.NewSelect([]string{"system", "light", "dark"}, nil),
		logLevelSel:   widget.NewSelect([]string{"DEBUG", "INFO", "WARN", "ERROR"}, nil),
		chkFileLog:    widget.NewCheck("Write daily redacted log files to %LOCALAPPDATA%\\MiniACS\\logs", nil),
		acsPort:       widget.NewEntry(),
		acsPath:       widget.NewEntry(),
		sessionSec:    widget.NewEntry(),
		maxBodyKB:     widget.NewEntry(),
		chkAutoReadMS: widget.NewCheck("Automatically queue read-only GetParameterValues for ManagementServer after Inform", nil),
		chkAllowList:  widget.NewCheck("Enforce CPE serial-number allow-list (reject unlisted CPEs with HTTP 403)", nil),
		allowSerials:  widget.NewEntry(),
		queueExpMin:   widget.NewEntry(),
		queueRetries:  widget.NewEntry(),
	}

	t.themeSel.SetSelected(cfg.GUI.Theme)
	if t.themeSel.Selected == "" {
		t.themeSel.SetSelected("system")
	}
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
	t.chkAllowList.SetChecked(cfg.ACS.AllowListEnabled)
	t.allowSerials.SetText(strings.Join(cfg.ACS.AllowListSerials, ", "))
	t.queueExpMin.SetText(strconv.Itoa(cfg.Queue.ExpirationMinutes))
	t.queueRetries.SetText(strconv.Itoa(cfg.Queue.MaxRetries))

	btnSave := widget.NewButton("Save All Settings", func() {
		c := ctrl.Config()
		c.GUI.Theme = t.themeSel.Selected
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
			a.Settings().SetTheme(th)
		}
		dialog.ShowInformation("Saved", "Settings persisted to "+ctrl.ConfigPath(), w)
	})
	btnSave.Importance = widget.HighImportance

	form := container.NewVBox(
		wrapCard("Appearance & Logging", container.NewVBox(
			kvGrid([][2]fyne.CanvasObject{
				{widget.NewLabel("Theme:"), t.themeSel},
				{widget.NewLabel("Log Level:"), t.logLevelSel},
				{widget.NewLabel("Config File Path:"), newReadOnlyEntry(ctrl.ConfigPath())},
			}),
			t.chkFileLog,
		)),
		wrapCard("CWMP / ACS Listener & Security", container.NewVBox(
			kvGrid([][2]fyne.CanvasObject{
				{widget.NewLabel("ACS Listen Port:"), t.acsPort},
				{widget.NewLabel("ACS URL Path:"), t.acsPath},
				{widget.NewLabel("Session Timeout (s):"), t.sessionSec},
				{widget.NewLabel("Max HTTP Body (KB):"), t.maxBodyKB},
				{widget.NewLabel("Allowed Serials (comma-separated):"), t.allowSerials},
			}),
			t.chkAutoReadMS,
			t.chkAllowList,
		)),
		wrapCard("RPC Task Queue", kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Default Task Expiration (min):"), t.queueExpMin},
			{widget.NewLabel("Max Retries per Task:"), t.queueRetries},
		})),
		container.NewHBox(btnSave),
	)

	t.root = container.NewVScroll(form)
	return t
}

func (t *settingsTab) refresh(app.DashboardSnapshot) {}
