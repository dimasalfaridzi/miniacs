package gui

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/device"
	"miniacs/internal/provision"
	"miniacs/internal/queue"
)

type provisioningTab struct {
	root fyne.CanvasObject
	w    fyne.Window
	ctrl *app.Controller

	profiles    []config.ProfileConfig
	selectedIdx int
	profileList *widget.List

	profName   *widget.Entry
	acsURL     *widget.Entry
	username   *widget.Entry
	password   *widget.Entry
	chkShowPW  *widget.Check
	chkSetPI   *widget.Check
	chkPIEn    *widget.Check
	piInterval *widget.Entry
	notes      *widget.Entry

	deviceSelect *widget.Select
	devices      []device.Device
	previewRows  []provision.PreviewRow
	previewTable *widget.Table
	btnApprove   *widget.Button
	btnSummon    *widget.Button

	tasks       []queue.Task
	taskSel     int
	taskTable   *widget.Table
	history     []provision.HistoryEntry
	histTable   *widget.Table
	suppressSel bool
}

func newProvisioningTab(w fyne.Window, ctrl *app.Controller) *provisioningTab {
	cfg := ctrl.Config()
	t := &provisioningTab{
		w:           w,
		ctrl:        ctrl,
		profiles:    append([]config.ProfileConfig(nil), cfg.Profiles...),
		selectedIdx: 0,
		taskSel:     -1,
		profName:    widget.NewEntry(),
		acsURL:      widget.NewEntry(),
		username:    widget.NewEntry(),
		password:    widget.NewPasswordEntry(),
		chkSetPI:    widget.NewCheck("Configure Periodic Inform", nil),
		chkPIEn:     widget.NewCheck("PeriodicInformEnable = true", nil),
		piInterval:  widget.NewEntry(),
		notes:       widget.NewMultiLineEntry(),
	}
	t.notes.SetMinRowsVisible(2)
	t.chkShowPW = widget.NewCheck("Show password", func(show bool) {
		t.password.Password = !show
		t.password.Refresh()
	})

	t.profileList = widget.NewList(
		func() int { return len(t.profiles) },
		func() fyne.CanvasObject { return widget.NewLabel("profile") },
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id >= 0 && id < len(t.profiles) {
				obj.(*widget.Label).SetText(t.profiles[id].Name)
			}
		},
	)
	t.profileList.OnSelected = func(id widget.ListItemID) {
		if t.suppressSel || id < 0 || id >= len(t.profiles) {
			return
		}
		t.selectedIdx = id
		t.loadProfileForm(t.profiles[id])
		t.updatePreview()
	}

	btnNewProf := widget.NewButton("New", func() {
		p := config.ProfileConfig{
			ID:                     fmt.Sprintf("profile-%d", len(t.profiles)+1),
			Name:                   fmt.Sprintf("Profile %d", len(t.profiles)+1),
			ACSURL:                 "http://acs.example.local:7547/",
			SetPeriodicInform:      true,
			PeriodicInformEnable:   true,
			PeriodicInformInterval: 300,
		}
		t.profiles = append(t.profiles, p)
		t.selectedIdx = len(t.profiles) - 1
		t.profileList.Refresh()
		t.profileList.Select(t.selectedIdx)
	})
	btnDelProf := widget.NewButton("Delete", func() {
		if len(t.profiles) <= 1 || t.selectedIdx < 0 || t.selectedIdx >= len(t.profiles) {
			return
		}
		t.profiles = append(t.profiles[:t.selectedIdx], t.profiles[t.selectedIdx+1:]...)
		t.selectedIdx = 0
		_ = t.saveProfilesToConfig()
		t.profileList.Refresh()
		t.profileList.Select(0)
	})
	btnSaveProf := widget.NewButton("Save Profile (DPAPI)", func() {
		if t.selectedIdx < 0 || t.selectedIdx >= len(t.profiles) {
			return
		}
		p := t.profiles[t.selectedIdx]
		p.Name = strings.TrimSpace(t.profName.Text)
		p.ACSURL = strings.TrimSpace(t.acsURL.Text)
		p.Username = strings.TrimSpace(t.username.Text)
		p.SetPeriodicInform = t.chkSetPI.Checked
		p.PeriodicInformEnable = t.chkPIEn.Checked
		iv, err := strconv.ParseUint(strings.TrimSpace(t.piInterval.Text), 10, 32)
		if err != nil && p.SetPeriodicInform {
			dialog.ShowError(fmt.Errorf("invalid PeriodicInformInterval: %w", err), w)
			return
		}
		p.PeriodicInformInterval = uint32(iv)
		p.Notes = t.notes.Text
		if err := p.SetPassword(t.password.Text); err != nil {
			dialog.ShowError(err, w)
			return
		}
		t.profiles[t.selectedIdx] = p
		if err := t.saveProfilesToConfig(); err != nil {
			dialog.ShowError(err, w)
			return
		}
		t.profileList.Refresh()
		t.updatePreview()
		dialog.ShowInformation("Saved", "Profile saved with DPAPI-encrypted password.", w)
	})
	btnSaveProf.Importance = widget.HighImportance

	t.deviceSelect = widget.NewSelect(nil, func(string) {
		t.updatePreview()
	})
	t.deviceSelect.PlaceHolder = "Select detected CPE..."

	t.previewTable = simpleTable([]string{"Parameter Path", "Current Value", "Proposed Value", "Writable"}, []float32{270, 160, 170, 95}, func() [][]string {
		rows := make([][]string, len(t.previewRows))
		for i, r := range t.previewRows {
			rows[i] = []string{r.Path, r.CurrentValue, r.NewValue, r.Writable}
		}
		return rows
	}, nil)

	t.btnApprove = widget.NewButton("Approve & Queue Provisioning", func() {
		if ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before approving configuration writes.", w)
			return
		}
		if t.selectedIdx < 0 || t.selectedIdx >= len(t.profiles) {
			return
		}
		devKey := t.deviceSelect.Selected
		if devKey == "" {
			dialog.ShowError(fmt.Errorf("select a target CPE first"), w)
			return
		}
		prof := t.profiles[t.selectedIdx]
		authChk := widget.NewCheck("I confirm this device is authorized equipment under my administration", nil)
		body := container.NewVBox(
			widget.NewLabel(fmt.Sprintf("Target CPE: %s\nProfile: %s\nDestination ACS: %s\n\nApproved RPCs will execute in the next CPE-initiated CWMP session.", devKey, prof.Name, prof.ACSURL)),
			authChk,
		)
		dialog.ShowCustomConfirm("Confirm Approved Provisioning", "Approve & Queue", "Cancel", body, func(ok bool) {
			if !ok {
				return
			}
			if !authChk.Checked {
				dialog.ShowError(fmt.Errorf("explicit authorization confirmation is required"), w)
				return
			}
			if err := ctrl.ApproveProvision(devKey, prof.ID); err != nil {
				dialog.ShowError(err, w)
				return
			}
			dialog.ShowInformation("Queued", "Approved provisioning task queued for "+devKey, w)
		}, w)
	})
	t.btnApprove.Importance = widget.HighImportance

	t.btnSummon = widget.NewButton("Summon CPE", func() {
		devKey := t.deviceSelect.Selected
		if devKey == "" {
			dialog.ShowError(fmt.Errorf("select a target CPE first"), w)
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			res, err := ctrl.TriggerConnectionRequest(ctx, devKey, "", "")
			if err != nil {
				dialog.ShowError(err, w)
				return
			}
			dialog.ShowInformation("Connection Request Sent",
				fmt.Sprintf("Summoned %s (HTTP %d, auth=%s, %s).",
					devKey, res.StatusCode, res.AuthUsed, res.Latency.Round(time.Millisecond)), w)
		}()
	})

	t.taskTable = simpleTable([]string{"Task ID", "Device", "Kind", "Status", "Retries", "Result"}, []float32{85, 130, 110, 80, 55, 220}, func() [][]string {
		rows := make([][]string, len(t.tasks))
		for i, tk := range t.tasks {
			rows[i] = []string{tk.ID, tk.DeviceKey, string(tk.Kind), string(tk.Status), fmt.Sprintf("%d/%d", tk.Retries, tk.MaxRetries), tk.Result}
		}
		return rows
	}, func(row int) { t.taskSel = row })

	btnCancelTask := widget.NewButton("Cancel Selected Pending Task", func() {
		if t.taskSel < 0 || t.taskSel >= len(t.tasks) {
			return
		}
		if err := ctrl.CancelTask(t.tasks[t.taskSel].ID); err != nil {
			dialog.ShowError(err, w)
		}
	})

	t.histTable = simpleTable([]string{"Time", "Device", "Profile", "Outcome", "Detail", "Dest Verified"}, []float32{75, 130, 120, 130, 220, 80}, func() [][]string {
		rows := make([][]string, len(t.history))
		for i, h := range t.history {
			rows[i] = []string{h.Time.Format("15:04:05"), h.DeviceKey, h.ProfileName, string(h.Status), h.Detail, fmt.Sprintf("%v", h.DestinationVerified)}
		}
		return rows
	}, nil)

	if len(t.profiles) > 0 {
		t.loadProfileForm(t.profiles[0])
		t.profileList.Select(0)
	}

	leftPanel := container.NewBorder(
		container.NewHBox(btnNewProf, btnDelProf),
		nil, nil, nil,
		t.profileList,
	)

	editorForm := container.NewVBox(
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Profile Name:"), t.profName},
			{widget.NewLabel("Destination ACS URL:"), t.acsURL},
			{widget.NewLabel("Destination Username:"), t.username},
			{widget.NewLabel("Destination Password:"), container.NewBorder(nil, nil, nil, t.chkShowPW, t.password)},
			{widget.NewLabel("Periodic Inform Interval (s):"), t.piInterval},
		}),
		container.NewHBox(t.chkSetPI, t.chkPIEn),
		widget.NewLabel("Notes:"),
		t.notes,
		container.NewHBox(btnSaveProf),
	)

	previewBox := container.NewBorder(
		container.NewBorder(nil, nil, widget.NewLabel("Target CPE:"), container.NewHBox(t.btnApprove, t.btnSummon), t.deviceSelect),
		nil, nil, nil,
		t.previewTable,
	)

	queueBox := container.NewBorder(nil, container.NewHBox(btnCancelTask), nil, nil, t.taskTable)
	bottomTabs := container.NewAppTabs(
		container.NewTabItem("Pending & Active Tasks", queueBox),
		container.NewTabItem("Session Provisioning History", t.histTable),
	)

	rightTop := container.NewVSplit(wrapCard("Profile Editor", editorForm), wrapCard("Configuration Preview", previewBox))
	rightTop.Offset = 0.55
	rightAll := container.NewVSplit(rightTop, bottomTabs)
	rightAll.Offset = 0.65

	mainSplit := container.NewHSplit(wrapCard("Profiles", leftPanel), rightAll)
	mainSplit.Offset = 0.2
	t.root = mainSplit
	return t
}

func (t *provisioningTab) loadProfileForm(p config.ProfileConfig) {
	t.profName.SetText(p.Name)
	t.acsURL.SetText(p.ACSURL)
	t.username.SetText(p.Username)
	pw, _ := p.GetPassword()
	t.password.SetText(pw)
	t.chkSetPI.SetChecked(p.SetPeriodicInform)
	t.chkPIEn.SetChecked(p.PeriodicInformEnable)
	t.piInterval.SetText(strconv.Itoa(int(p.PeriodicInformInterval)))
	t.notes.SetText(p.Notes)
}

func (t *provisioningTab) saveProfilesToConfig() error {
	c := t.ctrl.Config()
	c.Profiles = append([]config.ProfileConfig(nil), t.profiles...)
	return t.ctrl.SaveConfig(c)
}

func (t *provisioningTab) updatePreview() {
	if t.selectedIdx < 0 || t.selectedIdx >= len(t.profiles) {
		t.previewRows = nil
		t.previewTable.Refresh()
		return
	}
	selKey := t.deviceSelect.Selected
	if selKey == "" {
		t.previewRows = nil
		t.previewTable.Refresh()
		return
	}
	for _, d := range t.devices {
		if d.Key == selKey {
			rows, err := provision.Preview(d, t.profiles[t.selectedIdx])
			if err != nil {
				t.previewRows = []provision.PreviewRow{{Path: "Notice", CurrentValue: err.Error()}}
			} else {
				t.previewRows = rows
			}
			t.previewTable.Refresh()
			return
		}
	}
}

func (t *provisioningTab) refresh(snap app.DashboardSnapshot) {
	t.devices = snap.Devices
	t.tasks = snap.Tasks
	t.history = snap.History

	opts := make([]string, len(snap.Devices))
	for i, d := range snap.Devices {
		opts[i] = d.Key
	}
	t.deviceSelect.Options = opts
	t.deviceSelect.Refresh()
	if t.deviceSelect.Selected == "" && len(opts) > 0 {
		t.deviceSelect.SetSelected(opts[0])
	}

	if snap.Mode == config.ModeProvisioning {
		t.btnApprove.Enable()
	} else {
		t.btnApprove.Disable()
	}

	t.updatePreview()
	t.taskTable.Refresh()
	t.histTable.Refresh()
}
