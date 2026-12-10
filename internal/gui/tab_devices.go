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
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/queue"
	"miniacs/internal/security"
)

type devicesTab struct {
	root fyne.CanvasObject
	w    fyne.Window
	ctrl *app.Controller

	stack    *fyne.Container
	listView fyne.CanvasObject
	wsView   fyne.CanvasObject

	// Device list state
	devices        []device.Device
	sortCol        int
	sortDesc       bool
	table          *widget.Table
	chkReveal      *widget.Check
	suppressReveal bool

	// Inline GenieACS-style Device Workspace state
	wsMu            sync.RWMutex
	activeKey       string
	curDev          device.Device
	filteredNames   []string
	wsSelectedRow   int
	wsTasks         []queue.Task
	wsTaskSel       int
	lastParamCount  int
	lastMaxUpdate   time.Time
	lastQuery       string
	lastRevealState bool

	// Workspace widgets
	wsLblKey          *widget.Label
	wsLblOnline       *widget.Label
	wsLblLastInform   *widget.Label
	wsLblPending      *widget.Label
	wsLblIdentity     *widget.Label
	wsBtnHeaderSummon *widget.Button
	wsBtnTR469Check   *widget.Button

	wsSearchEntry   *widget.Entry
	wsLblParamCount *widget.Label
	wsChkReveal     *widget.Check
	wsPathEntry     *widget.Entry
	wsChkNextLevel  *widget.Check
	wsParamTable    *widget.Table

	wsCRCard          *widget.Card
	wsCRURL           *widget.Entry
	wsCRUser          *widget.Entry
	wsCRPass          *widget.Entry
	wsLblCredSource   *widget.Label
	wsBtnSummonAction *widget.Button

	wsUSPCard        *widget.Card
	wsUSPEID         *widget.Entry
	wsUSPMTP         *widget.Entry
	wsUSPVer         *widget.Entry
	wsUSPCmdSel      *widget.Select
	wsUSPCmdEntry    *widget.Entry
	wsUSPArgsEntry   *widget.Entry
	wsBtnTR469Action *widget.Button

	wsTaskTable     *widget.Table
	wsBtnRetryTask  *widget.Button
	wsBtnCancelTask *widget.Button
	wsOverviewEntry *widget.Entry
}

func newDevicesTab(w fyne.Window, ctrl *app.Controller) *devicesTab {
	t := &devicesTab{
		w:             w,
		ctrl:          ctrl,
		sortCol:       8, // Last Seen descending by default
		sortDesc:      true,
		wsSelectedRow: -1,
		wsTaskSel:     -1,
	}

	t.chkReveal = widget.NewCheck("Show Sensitive Values", func(checked bool) {
		if t.suppressReveal {
			return
		}
		ctrl.SetRevealSensitive(checked)
	})
	t.chkReveal.SetChecked(ctrl.RevealSensitive())

	headers := []string{"Proto", "Manufacturer", "Product Class", "Serial / EID", "OUI", "IP Address", "Version", "Last Event", "Last Seen", "Provision Status"}
	widths := []float32{80, 105, 105, 135, 65, 105, 55, 140, 85, 150}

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
			proto := d.Protocol
			if proto == "" {
				proto = device.ProtoCWMP
			}
			ver := d.CWMPVersion
			if proto != device.ProtoCWMP && d.USPVersion != "" {
				ver = d.USPVersion
			}
			idCol := d.SerialNumber
			if idCol == "" && d.EndpointID != "" {
				idCol = d.EndpointID
			}
			switch id.Col {
			case 0:
				lbl.SetText(proto)
			case 1:
				lbl.SetText(d.Manufacturer)
			case 2:
				lbl.SetText(d.ProductClass)
			case 3:
				lbl.SetText(idCol)
			case 4:
				lbl.SetText(d.OUI)
			case 5:
				lbl.SetText(d.IPAddress)
			case 6:
				lbl.SetText(ver)
			case 7:
				lbl.SetText(d.LastEventSummary)
			case 8:
				lbl.SetText(d.LastSeen.Format("15:04:05"))
			case 9:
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
		t.table.SetColumnWidth(i, sc(cw))
	}

	t.table.OnSelected = func(id widget.TableCellID) {
		if id.Row >= 0 && id.Row < len(t.devices) {
			dev := t.devices[id.Row]
			t.table.UnselectAll()
			t.openDevice(dev)
		}
	}

	hint := widget.NewLabel("Click a column header to sort. Select a row to open the GenieACS-style Device Workspace.")
	hint.Wrapping = fyne.TextWrapWord
	topBar := container.NewBorder(nil, nil, nil, t.chkReveal, hint)
	t.listView = container.NewBorder(topBar, nil, nil, nil, wrapCard("Detected CPE Devices", t.table))

	t.wsView = t.buildWorkspaceView()
	t.wsView.Hide()

	t.stack = container.NewStack(t.listView, t.wsView)
	t.root = t.stack
	return t
}

func (t *devicesTab) buildWorkspaceView() fyne.CanvasObject {
	btnBack := widget.NewButtonWithIcon("Devices", theme.NavigateBackIcon(), func() {
		t.closeWorkspace()
	})
	t.wsLblKey = widget.NewLabelWithStyle("-", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	t.wsLblOnline = widget.NewLabel("-")
	t.wsLblLastInform = widget.NewLabel("-")
	t.wsLblPending = widget.NewLabel("Pending: 0")
	t.wsBtnHeaderSummon = widget.NewButton("Summon CPE", func() {
		t.summonActiveDevice(t.wsCRUser.Text, t.wsCRPass.Text)
	})
	t.wsBtnHeaderSummon.Importance = widget.HighImportance

	t.wsBtnTR469Check = widget.NewButton("TR-469 Check", func() {
		t.runTR469QuickCheck()
	})
	t.wsBtnTR469Check.Hide()

	t.wsLblIdentity = widget.NewLabel("-")
	t.wsLblIdentity.Wrapping = fyne.TextWrapWord

	headerBar := container.NewVBox(
		toolbar(btnBack, t.wsLblKey, t.wsLblOnline, t.wsLblLastInform, t.wsLblPending, t.wsBtnHeaderSummon, t.wsBtnTR469Check),
		t.wsLblIdentity,
		widget.NewSeparator(),
	)

	// --- Tab 1: Parameters ---
	t.wsSearchEntry = widget.NewEntry()
	t.wsSearchEntry.SetPlaceHolder("Filter parameters by name or value...")
	t.wsSearchEntry.OnChanged = func(string) {
		t.rebuildFilteredParams()
		t.wsParamTable.Refresh()
	}
	t.wsLblParamCount = widget.NewLabel("0 / 0")
	t.wsChkReveal = widget.NewCheck("Show Secrets", func(checked bool) {
		if t.suppressReveal {
			return
		}
		t.ctrl.SetRevealSensitive(checked)
		t.rebuildFilteredParams()
		t.wsParamTable.Refresh()
	})
	t.wsChkReveal.SetChecked(t.ctrl.RevealSensitive())

	btnRefreshAll := widget.NewButtonWithIcon("Refresh All", theme.ViewRefreshIcon(), func() {
		t.wsMu.RLock()
		key := t.activeKey
		rp := t.curDev.DataModel.RootPrefix()
		t.wsMu.RUnlock()
		if key == "" {
			return
		}
		if rp == "" {
			rp = "Device."
		}
		t.refreshPath(key, rp)
	})

	btnCopyParam := widget.NewButton("Copy Value", func() {
		t.wsMu.RLock()
		idx := t.wsSelectedRow
		var name, val string
		if idx >= 0 && idx < len(t.filteredNames) {
			name = t.filteredNames[idx]
			val = t.curDev.Params[name].DisplayValue(t.ctrl.RevealSensitive())
		}
		t.wsMu.RUnlock()
		if name == "" {
			t.ctrl.Notify("Select a parameter row first to copy its value.")
			return
		}
		if t.w != nil && t.w.Clipboard() != nil {
			t.w.Clipboard().SetContent(val)
			t.ctrl.Notify("Copied value of " + name + " to clipboard.")
		}
	})

	t.wsPathEntry = widget.NewEntry()
	t.wsPathEntry.SetPlaceHolder("Device. or InternetGatewayDevice.")
	t.wsChkNextLevel = widget.NewCheck("NextLevel (1 level only)", nil)

	btnRoot := widget.NewButton("Root", func() {
		t.wsMu.RLock()
		rp := t.curDev.DataModel.RootPrefix()
		t.wsMu.RUnlock()
		if rp == "" {
			rp = "Device."
		}
		t.wsPathEntry.SetText(rp)
	})
	btnGPN := widget.NewButton("Discover Tree (GPN)", func() {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		p := strings.TrimSpace(t.wsPathEntry.Text)
		if err := t.ctrl.QueueReadOnly(key, queue.KindGetParameterNames, p, t.wsChkNextLevel.Checked); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
	})
	btnGPV := widget.NewButton("Read Values (GPV)", func() {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		p := strings.TrimSpace(t.wsPathEntry.Text)
		if err := t.ctrl.QueueReadOnly(key, queue.KindGetParameterValues, p, false); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
	})
	btnRPC := widget.NewButton("GetRPCMethods", func() {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		if err := t.ctrl.QueueReadOnly(key, queue.KindGetRPCMethods, "", false); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
	})
	btnAddObj := widget.NewButton("+ Add Instance", func() {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		t.confirmAddObject(key, strings.TrimSpace(t.wsPathEntry.Text))
	})
	btnDelObj := widget.NewButton("- Delete Instance", func() {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		t.confirmDeleteObject(key, strings.TrimSpace(t.wsPathEntry.Text))
	})

	advBody := container.NewVBox(
		container.NewBorder(nil, nil, widget.NewLabel("Path:"), toolbar(btnRoot, t.wsChkNextLevel), t.wsPathEntry),
		toolbar(btnGPN, btnGPV, btnRPC, btnAddObj, btnDelObj),
	)
	advAcc := widget.NewAccordion(widget.NewAccordionItem("Advanced CWMP Query & Object Instance Path", advBody))

	paramHeaders := []string{"Parameter Name", "Value", "Type", "R/W", "Actions"}
	paramWidths := []float32{275, 195, 90, 42, 130}
	t.wsParamTable = widget.NewTableWithHeaders(
		func() (int, int) {
			t.wsMu.RLock()
			n := len(t.filteredNames)
			t.wsMu.RUnlock()
			return n, len(paramHeaders)
		},
		func() fyne.CanvasObject {
			lbl := widget.NewLabel("sample")
			lbl.Truncation = fyne.TextTruncateEllipsis
			btnRef := widget.NewButtonWithIcon("", theme.ViewRefreshIcon(), nil)
			btnRef.Importance = widget.LowImportance
			btnEdit := widget.NewButtonWithIcon("", theme.DocumentCreateIcon(), nil)
			btnEdit.Importance = widget.LowImportance
			btnAdd := widget.NewButtonWithIcon("", theme.ContentAddIcon(), nil)
			btnAdd.Importance = widget.LowImportance
			btnDel := widget.NewButtonWithIcon("", theme.ContentRemoveIcon(), nil)
			btnDel.Importance = widget.LowImportance
			actBox := container.NewHBox(btnRef, btnEdit, btnAdd, btnDel)
			actBox.Hide()
			return container.NewStack(lbl, actBox)
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			st := obj.(*fyne.Container)
			lbl := st.Objects[0].(*widget.Label)
			actBox := st.Objects[1].(*fyne.Container)

			reveal := t.ctrl.RevealSensitive()
			t.wsMu.RLock()
			key := t.activeKey
			if id.Row < 0 || id.Row >= len(t.filteredNames) {
				t.wsMu.RUnlock()
				actBox.Hide()
				lbl.Show()
				lbl.SetText("")
				return
			}
			name := t.filteredNames[id.Row]
			e := t.curDev.Params[name]
			t.wsMu.RUnlock()

			if id.Col < 4 {
				actBox.Hide()
				lbl.Show()
				switch id.Col {
				case 0:
					lbl.SetText(name)
				case 1:
					lbl.SetText(e.DisplayValue(reveal))
				case 2:
					lbl.SetText(e.Type)
				case 3:
					writ := "?"
					if e.Writable != nil {
						if *e.Writable {
							writ = "W"
						} else {
							writ = "R"
						}
					}
					lbl.SetText(writ)
				}
				return
			}

			// Actions column
			lbl.Hide()
			actBox.Show()
			btnRef := actBox.Objects[0].(*widget.Button)
			btnEdit := actBox.Objects[1].(*widget.Button)
			btnAdd := actBox.Objects[2].(*widget.Button)
			btnDel := actBox.Objects[3].(*widget.Button)

			paramName := name
			paramEntry := e
			devKey := key

			btnRef.Show()
			btnRef.OnTapped = func() {
				t.refreshPath(devKey, paramName)
			}

			if strings.HasSuffix(paramName, ".") {
				btnEdit.Hide()
				btnAdd.Show()
				btnAdd.OnTapped = func() {
					t.confirmAddObject(devKey, paramName)
				}
				if isInstancePath(paramName) {
					btnDel.Show()
					btnDel.OnTapped = func() {
						t.confirmDeleteObject(devKey, paramName)
					}
				} else {
					btnDel.Hide()
				}
			} else {
				btnAdd.Hide()
				btnDel.Hide()
				if paramEntry.Writable == nil || *paramEntry.Writable {
					btnEdit.Show()
					btnEdit.OnTapped = func() {
						t.openEditParamDialog(devKey, paramName, paramEntry)
					}
				} else {
					btnEdit.Hide()
				}
			}
		},
	)
	t.wsParamTable.ShowHeaderColumn = false
	t.wsParamTable.CreateHeader = func() fyne.CanvasObject {
		return widget.NewLabelWithStyle("hdr", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	}
	t.wsParamTable.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		lbl := obj.(*widget.Label)
		if id.Row == -1 && id.Col >= 0 && id.Col < len(paramHeaders) {
			lbl.SetText(paramHeaders[id.Col])
		} else {
			lbl.SetText("")
		}
	}
	for i, w := range paramWidths {
		t.wsParamTable.SetColumnWidth(i, sc(w))
	}
	t.wsParamTable.OnSelected = func(id widget.TableCellID) {
		t.wsMu.Lock()
		if id.Row >= 0 && id.Row < len(t.filteredNames) {
			t.wsSelectedRow = id.Row
			name := t.filteredNames[id.Row]
			t.wsMu.Unlock()
			if strings.HasSuffix(name, ".") {
				t.wsPathEntry.SetText(name)
			}
			return
		}
		t.wsMu.Unlock()
	}

	searchRow := container.NewVBox(
		t.wsSearchEntry,
		toolbar(t.wsLblParamCount, t.wsChkReveal, btnRefreshAll, btnCopyParam),
		advAcc,
	)
	paramsTabContent := container.NewBorder(searchRow, nil, nil, nil, t.wsParamTable)

	// --- Tab 2: Connection & Actions ---
	t.wsCRURL = newReadOnlyEntry("")
	t.wsCRUser = widget.NewEntry()
	t.wsCRUser.SetPlaceHolder("ConnectionRequestUsername")
	t.wsCRPass = widget.NewPasswordEntry()
	t.wsCRPass.SetPlaceHolder("ConnectionRequestPassword")
	t.wsLblCredSource = widget.NewLabel("Active credential source: none")
	t.wsLblCredSource.Wrapping = fyne.TextWrapWord

	updateCredSource := func(string) {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		if key == "" {
			return
		}
		_, _, src := t.ctrl.ResolveConnReqCreds(key, t.wsCRUser.Text, t.wsCRPass.Text)
		t.wsLblCredSource.SetText("Active credential source: " + src)
	}
	t.wsCRUser.OnChanged = updateCredSource
	t.wsCRPass.OnChanged = updateCredSource

	chkShowCRPass := widget.NewCheck("Show", func(show bool) {
		t.wsCRPass.Password = !show
		t.wsCRPass.Refresh()
	})

	btnSaveCreds := widget.NewButton("Save Creds Locally", func() {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		if err := t.ctrl.SaveDeviceConnReqCreds(key, t.wsCRUser.Text, t.wsCRPass.Text); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		updateCredSource("")
	})

	btnPushCreds := widget.NewButton("Push Creds to CPE (SPV)", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before pushing Connection Request credentials to the CPE.", t.w)
			return
		}
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		u := strings.TrimSpace(t.wsCRUser.Text)
		p := t.wsCRPass.Text
		d := dialog.NewConfirm("Push Connection Request Credentials",
			fmt.Sprintf("Set ManagementServer.ConnectionRequestUsername (%q) & Password on %s and save locally via DPAPI?", u, key),
			func(ok bool) {
				if !ok {
					return
				}
				if _, err := t.ctrl.PushConnReqCreds(key, u, p); err != nil {
					dialog.ShowError(err, t.w)
					return
				}
				updateCredSource("")
			}, t.w)
		sizedDialog(d, t.w, 460, 200)
		d.Show()
	})
	btnPushCreds.Importance = widget.HighImportance

	t.wsBtnSummonAction = widget.NewButton("Summon CPE Now", func() {
		t.summonActiveDevice(t.wsCRUser.Text, t.wsCRPass.Text)
	})
	t.wsBtnSummonAction.Importance = widget.HighImportance

	crNote := widget.NewLabel("Note: TR-069 CPEs return an empty ConnectionRequestPassword on read (write-only). Push known credentials to the CPE (Provisioning mode) or save the CPE's existing credentials locally.")
	crNote.Wrapping = fyne.TextWrapWord

	crCard := wrapCard("Connection Request (Summon)", container.NewVBox(
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("ConnectionRequestURL:"), t.wsCRURL},
			{widget.NewLabel("Username:"), t.wsCRUser},
			{widget.NewLabel("Password:"), container.NewBorder(nil, nil, nil, chkShowCRPass, t.wsCRPass)},
		}),
		t.wsLblCredSource,
		crNote,
		toolbar(btnSaveCreds, btnPushCreds, t.wsBtnSummonAction),
	))
	t.wsCRCard = crCard

	t.wsUSPEID = newReadOnlyEntry("-")
	t.wsUSPMTP = newReadOnlyEntry("-")
	t.wsUSPVer = newReadOnlyEntry("-")
	t.wsUSPCmdEntry = widget.NewEntry()
	t.wsUSPCmdEntry.SetPlaceHolder("Device.Reboot() or Device.DeviceInfo.X_PingTest()")
	t.wsUSPCmdSel = widget.NewSelect([]string{"Device.Reboot()", "Device.FactoryReset()"}, func(sel string) {
		if sel != "" {
			t.wsUSPCmdEntry.SetText(sel)
		}
	})
	t.wsUSPArgsEntry = widget.NewEntry()
	t.wsUSPArgsEntry.SetPlaceHolder(`Optional args: key=val, k2=v2 OR {"Host":"8.8.8.8"}`)

	btnRunOperate := widget.NewButton("Run USP Operate", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before running USP Operate commands.", t.w)
			return
		}
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		cmd := strings.TrimSpace(t.wsUSPCmdEntry.Text)
		if cmd == "" {
			dialog.ShowError(fmt.Errorf("enter a USP Operate command path (for example Device.Reboot())"), t.w)
			return
		}
		args, err := parseOperateArgs(t.wsUSPArgsEntry.Text)
		if err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		d := dialog.NewConfirm("Confirm USP Operate",
			fmt.Sprintf("Send TR-369 Operate %q to %s?", cmd, key),
			func(ok bool) {
				if !ok {
					return
				}
				go func() {
					res, err := t.ctrl.ExecuteUSPOperate(context.Background(), key, cmd, args)
					if err != nil {
						dialog.ShowError(err, t.w)
						return
					}
					msg := fmt.Sprintf("Command: %s\nCommandKey: %s", res.Command, res.CommandKey)
					if res.AsyncPath != "" {
						msg += "\nAsync Request Path: " + res.AsyncPath
					}
					if len(res.OutputArgs) > 0 {
						rawOut, _ := json.MarshalIndent(res.OutputArgs, "", "  ")
						msg += "\nOutput Args:\n" + string(rawOut)
					}
					dialog.ShowInformation("USP Operate Completed", msg, t.w)
				}()
			}, t.w)
		sizedDialog(d, t.w, 460, 200)
		d.Show()
	})
	btnRunOperate.Importance = widget.HighImportance

	t.wsBtnTR469Action = widget.NewButton("Run TR-469 Quick Check", func() {
		t.runTR469QuickCheck()
	})

	t.wsUSPCard = wrapCard("USP (TR-369) Session, Operate & TR-469 Check", container.NewVBox(
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Agent EndpointID:"), t.wsUSPEID},
			{widget.NewLabel("Active MTP / Target:"), t.wsUSPMTP},
			{widget.NewLabel("USP Protocol Version:"), t.wsUSPVer},
			{widget.NewLabel("Discovered Commands:"), t.wsUSPCmdSel},
			{widget.NewLabel("Command Path:"), t.wsUSPCmdEntry},
			{widget.NewLabel("Input Arguments:"), t.wsUSPArgsEntry},
		}),
		toolbar(btnRunOperate, t.wsBtnTR469Action),
	))
	t.wsUSPCard.Hide()

	btnReboot := widget.NewButton("Reboot", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before rebooting a CPE.", t.w)
			return
		}
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		d := dialog.NewConfirm("Confirm CPE Reboot", "Send TR-069 Reboot to "+key+"?", func(ok bool) {
			if !ok {
				return
			}
			if _, err := t.ctrl.QueueReboot(key); err != nil {
				dialog.ShowError(err, t.w)
			}
		}, t.w)
		sizedDialog(d, t.w, 420, 180)
		d.Show()
	})

	btnFactoryReset := widget.NewButton("Factory Reset", func() {
		if t.ctrl.Mode() != config.ModeProvisioning {
			dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before sending FactoryReset.", t.w)
			return
		}
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		confirmChk := widget.NewCheck("I confirm factory resetting this authorized lab CPE", nil)
		body := container.NewVBox(
			widget.NewLabel("WARNING: FactoryReset erases configuration on "+key+"."),
			confirmChk,
		)
		d := dialog.NewCustomConfirm("Confirm Factory Reset", "Factory Reset", "Cancel", body, func(ok bool) {
			if !ok {
				return
			}
			if !confirmChk.Checked {
				dialog.ShowError(fmt.Errorf("confirmation checkbox required for FactoryReset"), t.w)
				return
			}
			if _, err := t.ctrl.QueueFactoryReset(key); err != nil {
				dialog.ShowError(err, t.w)
			}
		}, t.w)
		sizedDialog(d, t.w, 460, 200)
		d.Show()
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
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()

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
		formBody := container.NewVBox(
			widget.NewLabel("Stage file on MiniACS's isolated CWMP HTTP server and send TR-069 Download:"),
			fileTypeSel,
			container.NewBorder(nil, nil, nil, btnBrowse, filePathEntry),
			targetNameEntry,
		)
		d := dialog.NewCustomConfirm("Push File (TR-069 Download)", "Queue Download", "Cancel", formBody, func(ok bool) {
			if !ok {
				return
			}
			if _, err := t.ctrl.QueueDownload(key, fileTypeSel.Selected, strings.TrimSpace(filePathEntry.Text), strings.TrimSpace(targetNameEntry.Text)); err != nil {
				dialog.ShowError(err, t.w)
			}
		}, t.w)
		sizedDialog(d, t.w, 500, 260)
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
			t.wsMu.RLock()
			exportMap := make(map[string]map[string]any, len(t.curDev.Params))
			for k, v := range t.curDev.Params {
				var writ any
				if v.Writable != nil {
					writ = *v.Writable
				}
				exportMap[k] = map[string]any{
					"value":    v.DisplayValue(reveal),
					"type":     v.Type,
					"writable": writ,
				}
			}
			key := t.curDev.Key
			t.wsMu.RUnlock()
			raw, mErr := json.MarshalIndent(exportMap, "", "  ")
			if mErr != nil {
				dialog.ShowError(mErr, t.w)
				return
			}
			if _, wErr := uc.Write(raw); wErr != nil {
				dialog.ShowError(wErr, t.w)
				return
			}
			t.ctrl.Notify("Exported parameters for " + key)
		}, t.w)
	})

	btnDeleteDevice := widget.NewButton("Delete Device", func() {
		t.wsMu.RLock()
		key := t.activeKey
		t.wsMu.RUnlock()
		d := dialog.NewConfirm("Remove Device",
			"Remove "+key+" from the in-memory device registry and cancel its pending tasks?",
			func(ok bool) {
				if !ok {
					return
				}
				if err := t.ctrl.DeleteDevice(key); err != nil {
					dialog.ShowError(err, t.w)
					return
				}
				t.closeWorkspace()
				t.ctrl.Notify("Removed device " + key)
			}, t.w)
		sizedDialog(d, t.w, 440, 180)
		d.Show()
	})

	actionsCard := wrapCard("Device Lifecycle & File Push", toolbar(btnReboot, btnFactoryReset, btnPushFile, btnExportParams, btnDeleteDevice))
	connTabContent := container.NewVScroll(container.NewVBox(crCard, t.wsUSPCard, actionsCard))

	// --- Tab 3: Tasks & Faults ---
	t.wsTaskTable = simpleTable([]string{"Task ID", "Kind", "Status", "Retries", "Result"}, []float32{90, 130, 110, 55, 260}, func() [][]string {
		t.wsMu.RLock()
		tasks := append([]queue.Task(nil), t.wsTasks...)
		t.wsMu.RUnlock()
		rows := make([][]string, len(tasks))
		for i, tk := range tasks {
			st := string(tk.Status)
			if tk.Status == queue.StatusFailed || tk.Status == queue.StatusExpired {
				st = "! " + st
			}
			rows[i] = []string{tk.ID, string(tk.Kind), st, fmt.Sprintf("%d/%d", tk.Retries, tk.MaxRetries), tk.Result}
		}
		return rows
	}, func(row int) {
		t.wsMu.Lock()
		t.wsTaskSel = row
		t.wsMu.Unlock()
		t.updateTaskButtons()
	})

	t.wsBtnRetryTask = widget.NewButton("Retry Selected", func() {
		t.wsMu.RLock()
		idx := t.wsTaskSel
		var id string
		if idx >= 0 && idx < len(t.wsTasks) {
			id = t.wsTasks[idx].ID
		}
		t.wsMu.RUnlock()
		if id == "" {
			return
		}
		if _, err := t.ctrl.RetryTask(id); err != nil {
			dialog.ShowError(err, t.w)
		}
	})
	t.wsBtnRetryTask.Disable()

	t.wsBtnCancelTask = widget.NewButton("Cancel Selected", func() {
		t.wsMu.RLock()
		idx := t.wsTaskSel
		var id string
		if idx >= 0 && idx < len(t.wsTasks) {
			id = t.wsTasks[idx].ID
		}
		t.wsMu.RUnlock()
		if id == "" {
			return
		}
		if err := t.ctrl.CancelTask(id); err != nil {
			dialog.ShowError(err, t.w)
		}
	})
	t.wsBtnCancelTask.Disable()

	tasksTabContent := container.NewBorder(nil, toolbar(t.wsBtnRetryTask, t.wsBtnCancelTask), nil, nil, t.wsTaskTable)

	// --- Tab 4: Overview ---
	t.wsOverviewEntry = widget.NewMultiLineEntry()
	t.wsOverviewEntry.Disable()
	t.wsOverviewEntry.Wrapping = fyne.TextWrapWord
	overviewTabContent := container.NewVScroll(t.wsOverviewEntry)

	wsTabs := container.NewAppTabs(
		container.NewTabItem("Parameters", paramsTabContent),
		container.NewTabItem("Connection & Actions", connTabContent),
		container.NewTabItem("Tasks & Faults", tasksTabContent),
		container.NewTabItem("Overview", overviewTabContent),
	)

	return container.NewBorder(headerBar, nil, nil, nil, wsTabs)
}

func (t *devicesTab) openDevice(dev device.Device) {
	t.wsMu.Lock()
	t.activeKey = dev.Key
	t.curDev = dev
	t.wsSelectedRow = -1
	t.wsTaskSel = -1
	t.lastParamCount = -1 // force param rebuild
	t.wsMu.Unlock()

	rootPrefix := dev.DataModel.RootPrefix()
	if rootPrefix == "" {
		rootPrefix = "Device."
	}
	t.wsPathEntry.SetText(rootPrefix)
	t.wsSearchEntry.SetText("")

	cfg := t.ctrl.Config()
	if su, sp, ok := cfg.ACS.DeviceConnReq(dev.Key); ok && (su != "" || sp != "") {
		t.wsCRUser.SetText(su)
		t.wsCRPass.SetText(sp)
	} else {
		cu, cp := dev.ConnectionRequestCreds()
		t.wsCRUser.SetText(cu)
		t.wsCRPass.SetText(cp)
	}

	t.syncWorkspace(dev, t.ctrl.DeviceTasks(dev.Key), t.ctrl.RevealSensitive())

	t.listView.Hide()
	t.wsView.Show()
	t.stack.Refresh()
}

func (t *devicesTab) closeWorkspace() {
	t.wsMu.Lock()
	t.activeKey = ""
	t.wsSelectedRow = -1
	t.wsTaskSel = -1
	t.wsMu.Unlock()

	t.wsView.Hide()
	t.listView.Show()
	t.stack.Refresh()
}

func (t *devicesTab) syncWorkspace(dev device.Device, tasks []queue.Task, reveal bool) {
	pending := 0
	for _, tk := range tasks {
		if tk.Status == queue.StatusPending || tk.Status == queue.StatusInProgress {
			pending++
		}
	}

	var maxU time.Time
	for _, e := range dev.Params {
		if e.Updated.After(maxU) {
			maxU = e.Updated
		}
	}
	q := strings.ToLower(strings.TrimSpace(t.wsSearchEntry.Text))

	t.wsMu.Lock()
	t.curDev = dev
	t.wsTasks = tasks
	needRebuild := len(dev.Params) != t.lastParamCount ||
		!maxU.Equal(t.lastMaxUpdate) ||
		q != t.lastQuery ||
		reveal != t.lastRevealState
	t.lastParamCount = len(dev.Params)
	t.lastMaxUpdate = maxU
	t.lastQuery = q
	t.lastRevealState = reveal
	t.wsMu.Unlock()

	// Update GenieACS-style header
	t.wsLblKey.SetText(dev.Key)
	isUSP := dev.Protocol != "" && dev.Protocol != device.ProtoCWMP
	if isUSP {
		if dev.Online {
			t.wsLblOnline.SetText("● Online (" + dev.Protocol + ")")
		} else {
			t.wsLblOnline.SetText("○ Disconnected (" + dev.Protocol + ")")
		}
		t.wsLblLastInform.SetText("Last activity: " + dev.LastSeen.Format("2006-01-02 15:04:05"))
		t.wsBtnHeaderSummon.Hide()
		t.wsBtnTR469Check.Show()
		t.wsCRCard.Hide()
		t.wsUSPCard.Show()
		t.wsUSPEID.SetText(dev.EndpointID)
		t.wsUSPMTP.SetText(dev.Protocol + " | " + dev.MTPDetails)
		t.wsUSPVer.SetText(dev.USPVersion)
		opts := append([]string(nil), dev.SupportedCommands...)
		if len(opts) == 0 {
			opts = []string{"Device.Reboot()", "Device.FactoryReset()"}
		}
		t.wsUSPCmdSel.Options = opts
		t.wsUSPCmdSel.Refresh()
	} else {
		since := time.Since(dev.LastSeen)
		if since <= 5*time.Minute {
			t.wsLblOnline.SetText("● Online now")
		} else {
			t.wsLblOnline.SetText(fmt.Sprintf("○ Last inform %d min ago", int(since.Minutes())))
		}
		t.wsLblLastInform.SetText("Last inform: " + dev.LastSeen.Format("2006-01-02 15:04:05"))
		t.wsBtnHeaderSummon.Show()
		t.wsBtnTR469Check.Hide()
		t.wsUSPCard.Hide()
		t.wsCRCard.Show()
		if dev.ConnectionRequestURL == "" {
			t.wsBtnHeaderSummon.Disable()
			t.wsBtnSummonAction.Disable()
		} else {
			t.wsBtnHeaderSummon.Enable()
			t.wsBtnSummonAction.Enable()
		}
	}
	t.wsLblPending.SetText(fmt.Sprintf("Pending: %d", pending))

	t.wsLblIdentity.SetText(fmt.Sprintf(
		"%s | %s | OUI %s | SN %s | %s | IP %s | %s",
		dev.Manufacturer, dev.ProductClass, dev.OUI, dev.SerialNumber,
		dev.DataModel, dev.IPAddress, dev.ProvisionStatus,
	))

	if t.wsChkReveal.Checked != reveal {
		t.suppressReveal = true
		t.wsChkReveal.SetChecked(reveal)
		t.suppressReveal = false
	}

	crURL := dev.ConnectionRequestURL
	if crURL == "" {
		crURL = "(not reported)"
	}
	if t.wsCRURL.Text != crURL {
		t.wsCRURL.SetText(crURL)
	}
	_, _, src := t.ctrl.ResolveConnReqCreds(dev.Key, t.wsCRUser.Text, t.wsCRPass.Text)
	t.wsLblCredSource.SetText("Active credential source: " + src)

	if sum := formatDeviceSummary(dev); t.wsOverviewEntry.Text != sum {
		t.wsOverviewEntry.SetText(sum)
	}

	if needRebuild {
		t.rebuildFilteredParams()
		t.wsParamTable.Refresh()
	}
	t.wsTaskTable.Refresh()
	t.updateTaskButtons()
}

func (t *devicesTab) updateTaskButtons() {
	t.wsMu.RLock()
	idx := t.wsTaskSel
	var st queue.TaskStatus
	valid := idx >= 0 && idx < len(t.wsTasks)
	if valid {
		st = t.wsTasks[idx].Status
	}
	t.wsMu.RUnlock()

	if !valid {
		t.wsBtnRetryTask.Disable()
		t.wsBtnCancelTask.Disable()
		return
	}
	if st == queue.StatusFailed || st == queue.StatusExpired || st == queue.StatusCancelled {
		t.wsBtnRetryTask.Enable()
	} else {
		t.wsBtnRetryTask.Disable()
	}
	if st == queue.StatusPending {
		t.wsBtnCancelTask.Enable()
	} else {
		t.wsBtnCancelTask.Disable()
	}
}

func (t *devicesTab) rebuildFilteredParams() {
	q := strings.ToLower(strings.TrimSpace(t.wsSearchEntry.Text))
	reveal := t.ctrl.RevealSensitive()

	t.wsMu.RLock()
	params := t.curDev.Params
	t.wsMu.RUnlock()

	all := make([]string, 0, len(params))
	for k := range params {
		all = append(all, k)
	}
	sort.Strings(all)

	out := make([]string, 0, len(all))
	for _, k := range all {
		e := params[k]
		if q == "" || strings.Contains(strings.ToLower(k), q) || strings.Contains(strings.ToLower(e.DisplayValue(reveal)), q) {
			out = append(out, k)
		}
	}

	t.wsMu.Lock()
	t.filteredNames = out
	if t.wsSelectedRow >= len(out) {
		t.wsSelectedRow = -1
	}
	t.wsMu.Unlock()
	t.wsLblParamCount.SetText(fmt.Sprintf("%d / %d", len(out), len(all)))
}

func (t *devicesTab) runTR469QuickCheck() {
	t.wsMu.RLock()
	key := t.activeKey
	t.wsMu.RUnlock()
	if key == "" {
		return
	}
	t.ctrl.Notify("Running TR-469 Quick Check on " + key + "...")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		rep, err := t.ctrl.RunTR469Check(ctx, key)
		if err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("EndpointID: %s (%s)\n", rep.EndpointID, rep.Protocol))
		sb.WriteString(fmt.Sprintf("Summary: %d PASS, %d FAIL, %d SKIP (elapsed %s)\n\n",
			rep.Passed, rep.Failed, rep.Skipped, rep.FinishedAt.Sub(rep.StartedAt).Round(time.Millisecond)))
		for _, it := range rep.Items {
			sb.WriteString(fmt.Sprintf("[%s] %s — %s (%s)\n    %s\n\n",
				it.Status, it.ID, it.Name, it.Duration.Round(time.Millisecond), it.Detail))
		}
		out := widget.NewMultiLineEntry()
		out.SetText(sb.String())
		out.Disable()
		out.Wrapping = fyne.TextWrapWord
		d := dialog.NewCustom("TR-469 Quick Check Report", "Close", container.NewVScroll(out), t.w)
		sizedDialog(d, t.w, 640, 440)
		d.Show()
	}()
}

func parseOperateArgs(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]string
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			return nil, fmt.Errorf("invalid JSON args: %w", err)
		}
		return m, nil
	}
	out := make(map[string]string)
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid key=value argument %q", tok)
		}
		out[strings.TrimSpace(tok[:eq])] = strings.TrimSpace(tok[eq+1:])
	}
	return out, nil
}

func (t *devicesTab) summonActiveDevice(user, pass string) {
	t.wsMu.RLock()
	key := t.activeKey
	t.wsMu.RUnlock()
	if key == "" {
		return
	}
	t.ctrl.Notify("Summoning " + key + "...")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		res, err := t.ctrl.TriggerConnectionRequest(ctx, key, strings.TrimSpace(user), pass)
		if err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		t.ctrl.Notify(fmt.Sprintf("Summoned %s (HTTP %d, auth=%s, %s)",
			key, res.StatusCode, res.AuthUsed, res.Latency.Round(time.Millisecond)))
	}()
}

func (t *devicesTab) refreshPath(devKey, path string) {
	if err := t.ctrl.RefreshPath(devKey, path); err != nil {
		dialog.ShowError(err, t.w)
	}
}

func (t *devicesTab) confirmAddObject(devKey, p string) {
	if t.ctrl.Mode() != config.ModeProvisioning {
		dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before creating object instances.", t.w)
		return
	}
	if p == "" || !strings.HasSuffix(p, ".") {
		dialog.ShowError(fmt.Errorf("select or enter a parent object path ending with '.' (e.g. Device.Cellular.Interface.1.X_NRCellLocked.)"), t.w)
		return
	}
	d := dialog.NewConfirm("Create Object Instance (AddObject)",
		fmt.Sprintf("Send TR-069 AddObject on:\n%s\n\nTarget CPE: %s", p, devKey),
		func(ok bool) {
			if !ok {
				return
			}
			if _, err := t.ctrl.QueueAddObject(devKey, p); err != nil {
				dialog.ShowError(err, t.w)
			}
		}, t.w)
	sizedDialog(d, t.w, 460, 200)
	d.Show()
}

func (t *devicesTab) confirmDeleteObject(devKey, p string) {
	if t.ctrl.Mode() != config.ModeProvisioning {
		dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before deleting object instances.", t.w)
		return
	}
	if p == "" || !strings.HasSuffix(p, ".") {
		dialog.ShowError(fmt.Errorf("select or enter an instance path ending with '.' (e.g. Device.Cellular.Interface.1.X_NRCellLocked.2.)"), t.w)
		return
	}
	d := dialog.NewConfirm("Delete Object Instance (DeleteObject)",
		fmt.Sprintf("Send TR-069 DeleteObject on:\n%s\n\nTarget CPE: %s", p, devKey),
		func(ok bool) {
			if !ok {
				return
			}
			if _, err := t.ctrl.QueueDeleteObject(devKey, p); err != nil {
				dialog.ShowError(err, t.w)
			}
		}, t.w)
	sizedDialog(d, t.w, 460, 200)
	d.Show()
}

func (t *devicesTab) openEditParamDialog(devKey, name string, entry device.ParamEntry) {
	if t.ctrl.Mode() != config.ModeProvisioning {
		dialog.ShowInformation("Monitor Mode Active", "Switch to Provisioning mode on the Dashboard before modifying CPE parameters.", t.w)
		return
	}
	isSens := security.IsSensitiveKey(name)
	initialVal := entry.DisplayValue(t.ctrl.RevealSensitive())
	if isSens && initialVal == device.WriteOnlyPlaceholder {
		initialVal = ""
	}
	if isSens && !t.ctrl.RevealSensitive() {
		initialVal = entry.RawValue
	}

	var valWidget fyne.CanvasObject
	valEntry := widget.NewEntry()
	if isSens {
		valEntry = widget.NewPasswordEntry()
	}
	valEntry.SetText(initialVal)
	valEntry.SetPlaceHolder("New value")
	if isSens {
		chkShow := widget.NewCheck("Show", func(show bool) {
			valEntry.Password = !show
			valEntry.Refresh()
		})
		valWidget = container.NewBorder(nil, nil, nil, chkShow, valEntry)
	} else {
		valWidget = valEntry
	}

	typ := entry.Type
	if typ == "" {
		typ = inferXSDType(name, initialVal)
	}
	typeSel := widget.NewSelect([]string{"xsd:string", "xsd:boolean", "xsd:unsignedInt", "xsd:int"}, nil)
	typeSel.SetSelected(typ)
	if typeSel.Selected == "" {
		typeSel.SetSelected("xsd:string")
	}

	pathLbl := widget.NewLabel(name)
	pathLbl.Wrapping = fyne.TextWrapWord

	items := []fyne.CanvasObject{
		pathLbl,
		valWidget,
		typeSel,
	}
	if entry.Writable != nil && !*entry.Writable {
		warnLbl := widget.NewLabel("WARNING: CPE reported this parameter as Read-Only (R). Write will likely return CWMP Fault 9008.")
		warnLbl.Wrapping = fyne.TextWrapWord
		items = append(items, warnLbl)
	}

	body := container.NewVBox(items...)
	d := dialog.NewCustomConfirm("Edit Parameter (SetParameterValues)", "Save", "Cancel", body, func(ok bool) {
		if !ok {
			return
		}
		if _, err := t.ctrl.QueueSetParameterValues(devKey, []queue.SetParamItem{{
			Name:  name,
			Value: valEntry.Text,
			Type:  typeSel.Selected,
		}}); err != nil {
			dialog.ShowError(err, t.w)
		}
	}, t.w)
	sizedDialog(d, t.w, 440, 230)
	d.Show()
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

	t.wsMu.RLock()
	active := t.activeKey
	t.wsMu.RUnlock()
	if active == "" {
		return
	}

	for _, d := range snap.Devices {
		if d.Key == active {
			var devTasks []queue.Task
			for _, tk := range snap.Tasks {
				if tk.DeviceKey == active {
					devTasks = append(devTasks, tk)
				}
			}
			t.syncWorkspace(d, devTasks, snap.RevealSensitive)
			return
		}
	}

	// Device disappeared from registry.
	t.closeWorkspace()
	t.ctrl.Notify("Device " + active + " is no longer in registry.")
}

func (t *devicesTab) sortDevices() {
	sort.SliceStable(t.devices, func(i, j int) bool {
		a, b := t.devices[i], t.devices[j]
		var less bool
		switch t.sortCol {
		case 0:
			less = a.Protocol < b.Protocol
		case 1:
			less = a.Manufacturer < b.Manufacturer
		case 2:
			less = a.ProductClass < b.ProductClass
		case 3:
			less = a.SerialNumber < b.SerialNumber
		case 4:
			less = a.OUI < b.OUI
		case 5:
			less = a.IPAddress < b.IPAddress
		case 6:
			less = a.CWMPVersion < b.CWMPVersion
		case 7:
			less = a.LastEventSummary < b.LastEventSummary
		case 8:
			less = a.LastSeen.Before(b.LastSeen)
		case 9:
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
	proto := d.Protocol
	if proto == "" {
		proto = device.ProtoCWMP
	}
	if proto != device.ProtoCWMP {
		return fmt.Sprintf(
			"Device Key / EndpointID: %s\nProtocol: %s (USP %s) | Online: %v | MTP: %s\nManufacturer: %s (OUI: %s) | Product Class: %s | Serial: %s\nData Model: %s | IP: %s\nHardware: %s | Software: %s\nSupported Commands: %s\nFirst Seen: %s | Last Activity: %s | Events: %s\nProvisioning Status: %s (%s)",
			d.Key, proto, d.USPVersion, d.Online, d.MTPDetails,
			d.Manufacturer, d.OUI, d.ProductClass, d.SerialNumber,
			d.DataModel, d.IPAddress,
			d.HardwareVersion, d.SoftwareVersion,
			strings.Join(d.SupportedCommands, ", "),
			d.FirstSeen.Format("2006-01-02 15:04:05"), d.LastSeen.Format("2006-01-02 15:04:05"),
			d.LastEventSummary, d.ProvisionStatus, d.ProvisionNote,
		)
	}
	var evLines []string
	for _, ev := range d.LastEvents {
		evLines = append(evLines, fmt.Sprintf("%s (%s)", ev, cwmp.DescribeEventCode(ev)))
	}
	crURL := d.ConnectionRequestURL
	if crURL == "" {
		crURL = "(not reported)"
	}
	return fmt.Sprintf(
		"Device Key: %s\nProtocol: CWMP | Manufacturer: %s (OUI: %s) | Product Class: %s | Serial: %s\nData Model: %s | CWMP: %s (%s) | IP: %s\nHardware: %s | Software: %s | ProvisioningCode: %s\nConnectionRequestURL: %s\nInform Count: %d | First Seen: %s | Last Seen: %s\nLast Events: %s\nProvisioning Status: %s (%s)",
		d.Key, d.Manufacturer, d.OUI, d.ProductClass, d.SerialNumber,
		d.DataModel, d.CWMPVersion, d.CWMPNamespace, d.IPAddress,
		d.HardwareVersion, d.SoftwareVersion, d.ProvisioningCode, crURL,
		d.InformCount, d.FirstSeen.Format("2006-01-02 15:04:05"), d.LastSeen.Format("2006-01-02 15:04:05"),
		strings.Join(evLines, "; "), d.ProvisionStatus, d.ProvisionNote,
	)
}

func isInstancePath(p string) bool {
	if !strings.HasSuffix(p, ".") {
		return false
	}
	trimmed := strings.TrimSuffix(p, ".")
	idx := strings.LastIndexByte(trimmed, '.')
	if idx < 0 || idx+1 >= len(trimmed) {
		return false
	}
	seg := trimmed[idx+1:]
	for i := 0; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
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
