package gui

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/queue"
)

type devicesTab struct {
	root fyne.CanvasObject
	w    fyne.Window
	ctrl *app.Controller

	devices        []device.Device
	sortCol        int
	sortDesc       bool
	table          *widget.Table
	chkReveal      *widget.Check
	suppressReveal bool
}

func newDevicesTab(w fyne.Window, ctrl *app.Controller) *devicesTab {
	t := &devicesTab{
		w:        w,
		ctrl:     ctrl,
		sortCol:  7, // Last Seen descending by default
		sortDesc: true,
	}

	t.chkReveal = widget.NewCheck("Show Sensitive Values", func(checked bool) {
		if t.suppressReveal {
			return
		}
		ctrl.SetRevealSensitive(checked)
	})
	t.chkReveal.SetChecked(ctrl.RevealSensitive())

	headers := []string{"Manufacturer", "Product Class", "Serial Number", "OUI", "IP Address", "CWMP", "Last Inform Event", "Last Seen", "Provision Status"}
	widths := []float32{110, 110, 120, 65, 110, 55, 145, 95, 160}

	t.table = widget.NewTableWithHeaders(
		func() (int, int) {
			return len(t.devices), len(headers)
		},
		func() fyne.CanvasObject {
			l := widget.NewLabel("cell")
			l.Truncation = fyne.TextTruncateEllipsis
			return l
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			lbl := obj.(*widget.Label)
			if id.Row < 0 || id.Row >= len(t.devices) {
				lbl.SetText("")
				return
			}
			d := t.devices[id.Row]
			switch id.Col {
			case 0:
				lbl.SetText(d.Manufacturer)
			case 1:
				lbl.SetText(d.ProductClass)
			case 2:
				lbl.SetText(d.SerialNumber)
			case 3:
				lbl.SetText(d.OUI)
			case 4:
				lbl.SetText(d.IPAddress)
			case 5:
				lbl.SetText(d.CWMPVersion)
			case 6:
				lbl.SetText(d.LastEventSummary)
			case 7:
				lbl.SetText(d.LastSeen.Format("15:04:05"))
			case 8:
				lbl.SetText(string(d.ProvisionStatus))
			}
		},
	)
	t.table.ShowHeaderColumn = false
	t.table.CreateHeader = func() fyne.CanvasObject {
		return widget.NewButton("Header", nil)
	}
	t.table.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		btn := obj.(*widget.Button)
		if id.Row != -1 || id.Col < 0 || id.Col >= len(headers) {
			btn.SetText("")
			return
		}
		title := headers[id.Col]
		if t.sortCol == id.Col {
			if t.sortDesc {
				title += " v"
			} else {
				title += " ^"
			}
		}
		btn.SetText(title)
		col := id.Col
		btn.OnTapped = func() {
			if t.sortCol == col {
				t.sortDesc = !t.sortDesc
			} else {
				t.sortCol = col
				t.sortDesc = false
			}
			t.sortDevices()
			t.table.Refresh()
		}
	}
	for i, cw := range widths {
		t.table.SetColumnWidth(i, cw)
	}

	t.table.OnSelected = func(id widget.TableCellID) {
		if id.Row >= 0 && id.Row < len(t.devices) {
			t.showDeviceDetail(t.devices[id.Row])
			t.table.UnselectAll()
		}
	}

	hint := widget.NewLabel("Click a column header to sort. Select a row to explore/edit parameters, trigger Connection Request (Summon), or queue read-only RPCs.")
	topBar := container.NewBorder(nil, nil, nil, t.chkReveal, hint)
	t.root = container.NewBorder(topBar, nil, nil, nil, wrapCard("Detected CPE Devices", t.table))
	return t
}

func (t *devicesTab) refresh(snap app.DashboardSnapshot) {
	if t.chkReveal.Checked != snap.RevealSensitive {
		t.suppressReveal = true
		t.chkReveal.SetChecked(snap.RevealSensitive)
		t.suppressReveal = false
	}
	t.devices = append([]device.Device(nil), snap.Devices...)
	t.sortDevices()
	t.table.Refresh()
}

func (t *devicesTab) sortDevices() {
	sort.SliceStable(t.devices, func(i, j int) bool {
		a, b := t.devices[i], t.devices[j]
		var less bool
		switch t.sortCol {
		case 0:
			less = a.Manufacturer < b.Manufacturer
		case 1:
			less = a.ProductClass < b.ProductClass
		case 2:
			less = a.SerialNumber < b.SerialNumber
		case 3:
			less = a.OUI < b.OUI
		case 4:
			less = a.IPAddress < b.IPAddress
		case 5:
			less = a.CWMPVersion < b.CWMPVersion
		case 6:
			less = a.LastEventSummary < b.LastEventSummary
		case 7:
			less = a.LastSeen.Before(b.LastSeen)
		case 8:
			less = string(a.ProvisionStatus) < string(b.ProvisionStatus)
		default:
			less = a.Key < b.Key
		}
		if t.sortDesc {
			return !less
		}
		return less
	})
}

func formatDeviceSummary(d device.Device) string {
	var evLines []string
	for _, ev := range d.LastEvents {
		evLines = append(evLines, fmt.Sprintf("%s (%s)", ev, cwmp.DescribeEventCode(ev)))
	}
	crURL := d.ConnectionRequestURL
	if crURL == "" {
		crURL = "(not reported)"
	}
	return fmt.Sprintf(
		"Device Key: %s\nManufacturer: %s (OUI: %s) | Product Class: %s | Serial: %s\nData Model: %s | CWMP: %s (%s) | IP: %s\nHardware: %s | Software: %s | ProvisioningCode: %s\nConnectionRequestURL: %s\nInform Count: %d | First Seen: %s | Last Seen: %s\nLast Events: %s\nProvisioning Status: %s (%s)",
		d.Key, d.Manufacturer, d.OUI, d.ProductClass, d.SerialNumber,
		d.DataModel, d.CWMPVersion, d.CWMPNamespace, d.IPAddress,
		d.HardwareVersion, d.SoftwareVersion, d.ProvisioningCode, crURL,
		d.InformCount, d.FirstSeen.Format("2006-01-02 15:04:05"), d.LastSeen.Format("2006-01-02 15:04:05"),
		strings.Join(evLines, "; "), d.ProvisionStatus, d.ProvisionNote,
	)
}

func (t *devicesTab) showDeviceDetail(initial device.Device) {
	var stateMu sync.RWMutex
	curDev := initial
	var filteredNames []string
	selectedRow := -1

	infoBox := widget.NewMultiLineEntry()
	infoBox.SetText(formatDeviceSummary(curDev))
	infoBox.Disable()
	infoBox.SetMinRowsVisible(6)

	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder("Filter parameters by name or value...")
	lblCount := widget.NewLabel("")

	pathEntry := widget.NewEntry()
	rootPrefix := curDev.DataModel.RootPrefix()
	if rootPrefix == "" {
		rootPrefix = "Device."
	}
	pathEntry.SetText(rootPrefix)

	editName := widget.NewEntry()
	editName.SetPlaceHolder("Leaf parameter name (click a row above or type full path)")
	editValue := widget.NewEntry()
	editValue.SetPlaceHolder("New value")
	editType := widget.NewSelect([]string{"xsd:string", "xsd:boolean", "xsd:unsignedInt", "xsd:int"}, nil)
	editType.SetSelected("xsd:string")

	rebuildFiltered := func() {
		q := strings.ToLower(strings.TrimSpace(searchEntry.Text))
		reveal := t.ctrl.RevealSensitive()

		stateMu.RLock()
		params := curDev.Params
		stateMu.RUnlock()

		all := make([]string, 0, len(params))
		for k := range params {
			all = append(all, k)
		}
		sort.Strings(all)

		out := make([]string, 0, len(all))
		for _, k := range all {
			if q == "" || strings.Contains(strings.ToLower(k), q) || strings.Contains(strings.ToLower(params[k].DisplayValue(reveal)), q) {
				out = append(out, k)
			}
		}
		stateMu.Lock()
		filteredNames = out
		stateMu.Unlock()
		lblCount.SetText(fmt.Sprintf("%d / %d", len(out), len(all)))
	}
	rebuildFiltered()

	var paramTable *widget.Table
	paramTable = simpleTable([]string{"Parameter Name", "R/W", "Value"}, []float32{370, 45, 340}, func() [][]string {
		reveal := t.ctrl.RevealSensitive()
		stateMu.RLock()
		names := append([]string(nil), filteredNames...)
		params := curDev.Params
		stateMu.RUnlock()

		rows := make([][]string, len(names))
		for i, k := range names {
			e := params[k]
			writ := "?"
			if e.Writable != nil {
				if *e.Writable {
					writ = "W"
				} else {
					writ = "R"
				}
			}
			rows[i] = []string{k, writ, e.DisplayValue(reveal)}
		}
		return rows
	}, func(row int) {
		stateMu.RLock()
		if row < 0 || row >= len(filteredNames) {
			stateMu.RUnlock()
			return
		}
		selectedRow = row
		name := filteredNames[row]
		entry := curDev.Params[name]
		stateMu.RUnlock()

		if strings.HasSuffix(name, ".") {
			pathEntry.SetText(name)
		} else {
			val := entry.DisplayValue(t.ctrl.RevealSensitive())
			editName.SetText(name)
			editValue.SetText(val)
			editType.SetSelected(inferXSDType(name, val))
		}
	})

	searchEntry.OnChanged = func(string) {
		rebuildFiltered()
		paramTable.Refresh()
	}

	chkModalReveal := widget.NewCheck("Show Sensitive Values", func(checked bool) {
		t.ctrl.SetRevealSensitive(checked)
		rebuildFiltered()
		paramTable.Refresh()
	})
	chkModalReveal.SetChecked(t.ctrl.RevealSensitive())

	btnCopyParam := widget.NewButton("Copy Selected Value", func() {
		stateMu.RLock()
		idx := selectedRow
		var name, val string
		if idx >= 0 && idx < len(filteredNames) {
			name = filteredNames[idx]
			val = curDev.Params[name].DisplayValue(t.ctrl.RevealSensitive())
		}
		stateMu.RUnlock()
		if name == "" {
			dialog.ShowInformation("Select Parameter", "Click a parameter row first.", t.w)
			return
		}
		if t.w != nil && t.w.Clipboard() != nil {
			t.w.Clipboard().SetContent(val)
			dialog.ShowInformation("Copied", fmt.Sprintf("Copied value of %s to clipboard.", name), t.w)
		}
	})

	// Tree / Subtree Query controls
	chkNextLevel := widget.NewCheck("NextLevel (1 level only)", nil)
	chkNextLevel.SetChecked(false) // Default unchecked = recursive full subtree (NextLevel=0)

	btnRoot := widget.NewButton("Root", func() {
		stateMu.RLock()
		rp := curDev.DataModel.RootPrefix()
		stateMu.RUnlock()
		if rp == "" {
			rp = "Device."
		}
		pathEntry.SetText(rp)
	})
	btnGPN := widget.NewButton("Discover Tree (GPN)", func() {
		p := strings.TrimSpace(pathEntry.Text)
		if err := t.ctrl.QueueReadOnly(curDev.Key, queue.KindGetParameterNames, p, chkNextLevel.Checked); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		modeDesc := "recursive NextLevel=0"
		if chkNextLevel.Checked {
			modeDesc = "NextLevel=1"
		}
		dialog.ShowInformation("Queued", fmt.Sprintf("GetParameterNames (%s) queued for %q.", modeDesc, p), t.w)
	})
	btnGPV := widget.NewButton("Read Values (GPV)", func() {
		p := strings.TrimSpace(pathEntry.Text)
		if err := t.ctrl.QueueReadOnly(curDev.Key, queue.KindGetParameterValues, p, false); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		dialog.ShowInformation("Queued", fmt.Sprintf("GetParameterValues queued for %q.", p), t.w)
	})
	btnRPC := widget.NewButton("GetRPCMethods", func() {
		if err := t.ctrl.QueueReadOnly(curDev.Key, queue.KindGetRPCMethods, "", false); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		dialog.ShowInformation("Queued", "Read-only GetRPCMethods queued.", t.w)
	})

	var dlg dialog.Dialog
	var crUser *widget.Entry
	var crPass *widget.Entry

	summonAfterQueue := func(summary string) {
		if curDev.ConnectionRequestURL == "" {
			dialog.ShowInformation("Queued", summary+"\n(CPE has no ConnectionRequestURL; it will execute on next Inform.)", t.w)
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			res, sErr := t.ctrl.TriggerConnectionRequest(ctx, curDev.Key, strings.TrimSpace(crUser.Text), crPass.Text)
			if sErr != nil {
				dialog.ShowError(fmt.Errorf("%s\nSummon failed: %w", summary, sErr), t.w)
				return
			}
			dialog.ShowInformation("Queued & Summoned", fmt.Sprintf("%s\nSummoned CPE (HTTP %d, auth=%s).", summary, res.StatusCode, res.AuthUsed), t.w)
		}()
	}

	btnAddObj := widget.NewButton("+ Add Instance", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before creating object instances.", t.w)
			return
		}
		p := strings.TrimSpace(pathEntry.Text)
		if p == "" || !strings.HasSuffix(p, ".") {
			dialog.ShowError(fmt.Errorf("select or enter a parent object path ending with '.' (e.g. Device.Cellular.Interface.1.X_NRCellLocked.)"), t.w)
			return
		}
		summonChk := widget.NewCheck("Summon CPE immediately after queuing", nil)
		summonChk.SetChecked(curDev.ConnectionRequestURL != "")
		body := container.NewVBox(
			widget.NewLabel(fmt.Sprintf("Send TR-069 AddObject on:\n%s\n\nTarget CPE: %s", p, curDev.Key)),
			summonChk,
		)
		dialog.ShowCustomConfirm("Create Object Instance (AddObject)", "Create", "Cancel", body, func(ok bool) {
			if !ok {
				return
			}
			tk, err := t.ctrl.QueueAddObject(curDev.Key, p)
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			if summonChk.Checked {
				summonAfterQueue(fmt.Sprintf("AddObject task %s queued for %s.", tk.ID, p))
			} else {
				dialog.ShowInformation("Queued", fmt.Sprintf("AddObject task %s queued for %s.", tk.ID, p), t.w)
			}
		}, t.w)
	})

	btnDelObj := widget.NewButton("- Delete Instance", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before deleting object instances.", t.w)
			return
		}
		p := strings.TrimSpace(pathEntry.Text)
		if p == "" || !strings.HasSuffix(p, ".") {
			dialog.ShowError(fmt.Errorf("select or enter an instance path ending with '.' (e.g. Device.Cellular.Interface.1.X_NRCellLocked.2.)"), t.w)
			return
		}
		summonChk := widget.NewCheck("Summon CPE immediately after queuing", nil)
		summonChk.SetChecked(curDev.ConnectionRequestURL != "")
		body := container.NewVBox(
			widget.NewLabel(fmt.Sprintf("Send TR-069 DeleteObject on:\n%s\n\nTarget CPE: %s", p, curDev.Key)),
			summonChk,
		)
		dialog.ShowCustomConfirm("Delete Object Instance (DeleteObject)", "Delete", "Cancel", body, func(ok bool) {
			if !ok {
				return
			}
			tk, err := t.ctrl.QueueDeleteObject(curDev.Key, p)
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			if summonChk.Checked {
				summonAfterQueue(fmt.Sprintf("DeleteObject task %s queued for %s.", tk.ID, p))
			} else {
				dialog.ShowInformation("Queued", fmt.Sprintf("DeleteObject task %s queued for %s.", tk.ID, p), t.w)
			}
		}, t.w)
	})

	// Summon (TR-069 Connection Request) controls
	defUser, defPass := curDev.ConnectionRequestCreds()
	crUser = widget.NewEntry()
	crUser.SetPlaceHolder("ConnectionRequestUsername (optional)")
	crUser.SetText(defUser)
	crPass = widget.NewPasswordEntry()
	crPass.SetPlaceHolder("ConnectionRequestPassword (optional)")
	crPass.SetText(defPass)
	chkShowCRPass := widget.NewCheck("Show", func(show bool) {
		crPass.Password = !show
		crPass.Refresh()
	})
	btnSummon := widget.NewButton("Summon CPE", func() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			res, err := t.ctrl.TriggerConnectionRequest(ctx, curDev.Key, strings.TrimSpace(crUser.Text), crPass.Text)
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			dialog.ShowInformation("Connection Request Sent",
				fmt.Sprintf("CPE responded HTTP %d (auth=%s, %s).\nTree/values will refresh automatically as the session completes.",
					res.StatusCode, res.AuthUsed, res.Latency.Round(time.Millisecond)), t.w)
		}()
	})
	btnSummon.Importance = widget.HighImportance
	if curDev.ConnectionRequestURL == "" {
		btnSummon.Disable()
	}

	// Custom SetParameterValues editor
	queueCustomSPV := func(alsoSummon bool) {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before modifying CPE parameters.", t.w)
			return
		}
		name := strings.TrimSpace(editName.Text)
		val := editValue.Text
		typ := editType.Selected
		if typ == "" {
			typ = "xsd:string"
		}
		if name == "" || strings.HasSuffix(name, ".") {
			dialog.ShowError(fmt.Errorf("enter a valid leaf parameter path (not ending with '.')"), t.w)
			return
		}

		warnRO := ""
		stateMu.RLock()
		if e, ok := curDev.Params[name]; ok && e.Writable != nil && !*e.Writable {
			warnRO = "\n\nWARNING: Device reported this parameter as Read-Only (R). The CPE will likely reject this write with CWMP Fault 9008."
		}
		stateMu.RUnlock()

		action := "Queue SetParameterValues"
		if alsoSummon {
			action = "Queue SetParameterValues & Summon CPE"
		}
		dialog.ShowConfirm("Confirm Parameter Write",
			fmt.Sprintf("%s on %s:\n\nPath: %s\nType: %s\nValue: %s%s", action, curDev.Key, name, typ, val, warnRO),
			func(ok bool) {
				if !ok {
					return
				}
				tk, err := t.ctrl.QueueSetParameterValues(curDev.Key, []queue.SetParamItem{{
					Name:  name,
					Value: val,
					Type:  typ,
				}})
				if err != nil {
					dialog.ShowError(err, t.w)
					return
				}
				if alsoSummon {
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
						defer cancel()
						res, sErr := t.ctrl.TriggerConnectionRequest(ctx, curDev.Key, strings.TrimSpace(crUser.Text), crPass.Text)
						if sErr != nil {
							dialog.ShowError(fmt.Errorf("task %s queued, but Summon failed: %w", tk.ID, sErr), t.w)
							return
						}
						dialog.ShowInformation("Queued & Summoned",
							fmt.Sprintf("Task %s queued and CPE summoned (HTTP %d, auth=%s).", tk.ID, res.StatusCode, res.AuthUsed), t.w)
					}()
				} else {
					dialog.ShowInformation("Queued", fmt.Sprintf("SetParameterValues task %s queued for next CPE session.", tk.ID), t.w)
				}
			}, t.w)
	}

	btnQueueSPV := widget.NewButton("Queue SetParameterValues", func() { queueCustomSPV(false) })
	btnQueueSummonSPV := widget.NewButton("Queue & Summon", func() { queueCustomSPV(true) })
	btnQueueSummonSPV.Importance = widget.HighImportance
	if curDev.ConnectionRequestURL == "" {
		btnQueueSummonSPV.Disable()
	}

	btnReboot := widget.NewButton("Reboot", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before rebooting a CPE.", t.w)
			return
		}
		summonChk := widget.NewCheck("Summon CPE immediately", nil)
		summonChk.SetChecked(curDev.ConnectionRequestURL != "")
		body := container.NewVBox(
			widget.NewLabel("Send TR-069 Reboot to "+curDev.Key+"?"),
			summonChk,
		)
		dialog.ShowCustomConfirm("Confirm CPE Reboot", "Reboot", "Cancel", body, func(ok bool) {
			if !ok {
				return
			}
			tk, err := t.ctrl.QueueReboot(curDev.Key)
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			if summonChk.Checked {
				summonAfterQueue("Reboot task " + tk.ID + " queued.")
			} else {
				dialog.ShowInformation("Queued", "Reboot task "+tk.ID+" queued.", t.w)
			}
		}, t.w)
	})

	btnFactoryReset := widget.NewButton("Factory Reset", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before sending FactoryReset.", t.w)
			return
		}
		confirmChk := widget.NewCheck("I confirm factory resetting this authorized lab CPE", nil)
		summonChk := widget.NewCheck("Summon CPE immediately", nil)
		summonChk.SetChecked(curDev.ConnectionRequestURL != "")
		body := container.NewVBox(
			widget.NewLabel("WARNING: FactoryReset erases configuration on "+curDev.Key+"."),
			confirmChk,
			summonChk,
		)
		dialog.ShowCustomConfirm("Confirm Factory Reset", "Factory Reset", "Cancel", body, func(ok bool) {
			if !ok {
				return
			}
			if !confirmChk.Checked {
				dialog.ShowError(fmt.Errorf("confirmation checkbox required for FactoryReset"), t.w)
				return
			}
			tk, err := t.ctrl.QueueFactoryReset(curDev.Key)
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			if summonChk.Checked {
				summonAfterQueue("FactoryReset task " + tk.ID + " queued.")
			} else {
				dialog.ShowInformation("Queued", "FactoryReset task "+tk.ID+" queued.", t.w)
			}
		}, t.w)
	})

	btnPushFile := widget.NewButton("Push File (Download)", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before pushing files.", t.w)
			return
		}
		if !t.ctrl.ServicesRunning() {
			dialog.ShowError(fmt.Errorf("start MiniACS services on Dashboard first so the isolated HTTP file server is active"), t.w)
			return
		}
		fileTypeSel := widget.NewSelect([]string{
			"1 Firmware Upgrade Image",
			"2 Web Content",
			"3 Vendor Configuration File",
		}, nil)
		fileTypeSel.SetSelected("1 Firmware Upgrade Image")
		filePathEntry := widget.NewEntry()
		filePathEntry.SetPlaceHolder("Select local file...")
		targetNameEntry := widget.NewEntry()
		targetNameEntry.SetPlaceHolder("Optional TargetFileName")
		btnBrowse := widget.NewButton("Browse...", func() {
			dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
				if err != nil {
					dialog.ShowError(err, t.w)
					return
				}
				if rc == nil {
					return
				}
				_ = rc.Close()
				filePathEntry.SetText(rc.URI().Path())
			}, t.w)
		})
		summonChk := widget.NewCheck("Summon CPE immediately", nil)
		summonChk.SetChecked(curDev.ConnectionRequestURL != "")

		formBody := container.NewVBox(
			widget.NewLabel("Stage file on MiniACS's isolated CWMP HTTP server and send TR-069 Download:"),
			fileTypeSel,
			container.NewBorder(nil, nil, nil, btnBrowse, filePathEntry),
			targetNameEntry,
			summonChk,
		)
		d := dialog.NewCustomConfirm("Push File (TR-069 Download)", "Queue Download", "Cancel", formBody, func(ok bool) {
			if !ok {
				return
			}
			tk, err := t.ctrl.QueueDownload(curDev.Key, fileTypeSel.Selected, strings.TrimSpace(filePathEntry.Text), strings.TrimSpace(targetNameEntry.Text))
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			if summonChk.Checked {
				summonAfterQueue("Download task " + tk.ID + " queued.")
			} else {
				dialog.ShowInformation("Queued", "Download task "+tk.ID+" queued.", t.w)
			}
		}, t.w)
		d.Resize(fyne.NewSize(520, 260))
		d.Show()
	})

	btnExportParams := widget.NewButton("Export Params (JSON)", func() {
		dialog.ShowFileSave(func(uc fyne.URIWriteCloser, err error) {
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			if uc == nil {
				return
			}
			defer uc.Close()
			reveal := t.ctrl.RevealSensitive()
			stateMu.RLock()
			exportMap := make(map[string]map[string]any, len(curDev.Params))
			for k, v := range curDev.Params {
				var writ any
				if v.Writable != nil {
					writ = *v.Writable
				}
				exportMap[k] = map[string]any{
					"value":    v.DisplayValue(reveal),
					"writable": writ,
				}
			}
			stateMu.RUnlock()
			raw, mErr := json.MarshalIndent(exportMap, "", "  ")
			if mErr != nil {
				dialog.ShowError(mErr, t.w)
				return
			}
			if _, wErr := uc.Write(raw); wErr != nil {
				dialog.ShowError(wErr, t.w)
			}
		}, t.w)
	})

	btnDeleteDevice := widget.NewButton("Delete Device", func() {
		dialog.ShowConfirm("Remove Device",
			"Remove "+curDev.Key+" from the in-memory device registry and cancel its pending tasks?",
			func(ok bool) {
				if !ok {
					return
				}
				if err := t.ctrl.DeleteDevice(curDev.Key); err != nil {
					dialog.ShowError(err, t.w)
					return
				}
				if dlg != nil {
					dlg.Hide()
				}
			}, t.w)
	})

	summonBar := container.NewGridWithColumns(3, crUser, container.NewBorder(nil, nil, nil, chkShowCRPass, crPass), btnSummon)
	rpcBar := container.NewVBox(
		container.NewBorder(nil, nil, widget.NewLabel("Path:"), container.NewHBox(btnRoot, chkNextLevel), pathEntry),
		container.NewHBox(btnGPN, btnGPV, btnRPC, widget.NewSeparator(), btnAddObj, btnDelObj),
	)
	editBar := container.NewVBox(
		container.NewGridWithColumns(2, editName, container.NewBorder(nil, nil, nil, editType, editValue)),
		container.NewHBox(btnQueueSPV, btnQueueSummonSPV),
	)
	actionsBar := container.NewHBox(btnReboot, btnFactoryReset, btnPushFile, widget.NewSeparator(), btnExportParams, btnDeleteDevice)

	paramToolbar := container.NewBorder(
		nil, nil,
		container.NewHBox(makeSectionHeader("Parameter Tree"), lblCount),
		container.NewHBox(chkModalReveal, btnCopyParam),
		searchEntry,
	)
	paramPanel := container.NewBorder(paramToolbar, nil, nil, nil, paramTable)
	bottom := container.NewVBox(
		wrapCard("Query Tree & Object Instances", rpcBar),
		wrapCard("Edit Parameter (Provisioning Mode Only)", editBar),
		wrapCard("Summon & Device Actions", container.NewVBox(summonBar, actionsBar)),
	)

	content := container.NewBorder(infoBox, bottom, nil, nil, paramPanel)
	dlg = dialog.NewCustom("Device Explorer — "+curDev.Key, "Close", content, t.w)
	dlg.Resize(fyne.NewSize(980, 770))

	// Live-refresh parameter cache and device info while modal is open.
	doneCh := make(chan struct{})
	dlg.SetOnClosed(func() {
		select {
		case <-doneCh:
		default:
			close(doneCh)
		}
	})
	go func() {
		tk := time.NewTicker(500 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-tk.C:
				updated, ok := t.ctrl.Registry().Get(initial.Key)
				if !ok {
					continue
				}
				stateMu.Lock()
				curDev = updated
				stateMu.Unlock()
				infoBox.SetText(formatDeviceSummary(updated))
				rebuildFiltered()
				paramTable.Refresh()
			}
		}
	}()

	dlg.Show()
}

func inferXSDType(name, val string) string {
	lowName := strings.ToLower(name)
	lowVal := strings.ToLower(strings.TrimSpace(val))
	if strings.HasSuffix(lowName, "enable") || lowVal == "true" || lowVal == "false" {
		return "xsd:boolean"
	}
	if _, err := strconv.ParseUint(strings.TrimSpace(val), 10, 32); err == nil {
		if strings.Contains(lowName, "interval") || strings.Contains(lowName, "port") || strings.Contains(lowName, "mtu") || strings.Contains(lowName, "count") {
			return "xsd:unsignedInt"
		}
	}
	return "xsd:string"
}
