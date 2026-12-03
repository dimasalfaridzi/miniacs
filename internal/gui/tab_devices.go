package gui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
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

	hint := widget.NewLabel("Click a column header to sort. Select a row to inspect parameters, trigger Connection Request (Summon), or queue read-only RPCs.")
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

func (t *devicesTab) showDeviceDetail(d device.Device) {
	var evLines []string
	for _, ev := range d.LastEvents {
		evLines = append(evLines, fmt.Sprintf("%s (%s)", ev, cwmp.DescribeEventCode(ev)))
	}
	crURL := d.ConnectionRequestURL
	if crURL == "" {
		crURL = "(not reported)"
	}
	infoText := fmt.Sprintf(
		"Device Key: %s\nManufacturer: %s (OUI: %s)\nProduct Class: %s | Serial: %s\nData Model: %s | CWMP: %s (%s)\nIP Address: %s\nHardware: %s | Software: %s\nConnectionRequestURL: %s\nProvisioningCode: %s\nInform Count: %d | First Seen: %s | Last Seen: %s\nLast Events: %s\nProvisioning Status: %s (%s)",
		d.Key, d.Manufacturer, d.OUI, d.ProductClass, d.SerialNumber,
		d.DataModel, d.CWMPVersion, d.CWMPNamespace, d.IPAddress,
		d.HardwareVersion, d.SoftwareVersion, crURL, d.ProvisioningCode,
		d.InformCount, d.FirstSeen.Format("2006-01-02 15:04:05"), d.LastSeen.Format("2006-01-02 15:04:05"),
		strings.Join(evLines, "; "), d.ProvisionStatus, d.ProvisionNote,
	)

	infoBox := widget.NewMultiLineEntry()
	infoBox.SetText(infoText)
	infoBox.Disable()
	infoBox.SetMinRowsVisible(7)

	paramNames := make([]string, 0, len(d.Params))
	for k := range d.Params {
		paramNames = append(paramNames, k)
	}
	sort.Strings(paramNames)

	selectedRow := -1
	var paramTable *widget.Table
	paramTable = simpleTable([]string{"Parameter Name", "R/W", "Value"}, []float32{360, 45, 320}, func() [][]string {
		reveal := t.ctrl.RevealSensitive()
		rows := make([][]string, len(paramNames))
		for i, k := range paramNames {
			e := d.Params[k]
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
		selectedRow = row
	})

	chkModalReveal := widget.NewCheck("Show Sensitive Values", func(checked bool) {
		t.ctrl.SetRevealSensitive(checked)
		paramTable.Refresh()
	})
	chkModalReveal.SetChecked(t.ctrl.RevealSensitive())

	btnCopyParam := widget.NewButton("Copy Selected Value", func() {
		if selectedRow < 0 || selectedRow >= len(paramNames) {
			dialog.ShowInformation("Select Parameter", "Click a parameter row first.", t.w)
			return
		}
		name := paramNames[selectedRow]
		val := d.Params[name].DisplayValue(t.ctrl.RevealSensitive())
		if t.w != nil && t.w.Clipboard() != nil {
			t.w.Clipboard().SetContent(val)
			dialog.ShowInformation("Copied", fmt.Sprintf("Copied value of %s to clipboard.", name), t.w)
		}
	})

	// Summon (TR-069 Connection Request) controls
	defUser, defPass := d.ConnectionRequestCreds()
	crUser := widget.NewEntry()
	crUser.SetPlaceHolder("ConnectionRequestUsername (optional)")
	crUser.SetText(defUser)
	crPass := widget.NewPasswordEntry()
	crPass.SetPlaceHolder("ConnectionRequestPassword (optional)")
	crPass.SetText(defPass)
	chkShowCRPass := widget.NewCheck("Show", func(show bool) {
		crPass.Password = !show
		crPass.Refresh()
	})
	btnSummon := widget.NewButton("Summon CPE (Connection Request)", func() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			res, err := t.ctrl.TriggerConnectionRequest(ctx, d.Key, strings.TrimSpace(crUser.Text), crPass.Text)
			if err != nil {
				dialog.ShowError(err, t.w)
				return
			}
			dialog.ShowInformation("Connection Request Sent",
				fmt.Sprintf("CPE responded HTTP %d (auth=%s, %s).\nWatch Devices / CWMP Inspector for the CPE's 6 CONNECTION REQUEST Inform.",
					res.StatusCode, res.AuthUsed, res.Latency.Round(time.Millisecond)), t.w)
		}()
	})
	btnSummon.Importance = widget.HighImportance
	if d.ConnectionRequestURL == "" {
		btnSummon.Disable()
	}

	summonBar := container.NewVBox(
		container.NewGridWithColumns(3, crUser, container.NewBorder(nil, nil, nil, chkShowCRPass, crPass), btnSummon),
	)

	pathEntry := widget.NewEntry()
	rootPrefix := d.DataModel.RootPrefix()
	if rootPrefix == "" {
		rootPrefix = "Device."
	}
	pathEntry.SetText(rootPrefix + "ManagementServer.")

	btnGPV := widget.NewButton("Queue GetParameterValues", func() {
		if err := t.ctrl.QueueReadOnly(d.Key, queue.KindGetParameterValues, strings.TrimSpace(pathEntry.Text), false); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		dialog.ShowInformation("Queued", "Read-only GetParameterValues queued for next CPE session.", t.w)
	})
	btnGPN := widget.NewButton("Queue GetParameterNames", func() {
		if err := t.ctrl.QueueReadOnly(d.Key, queue.KindGetParameterNames, strings.TrimSpace(pathEntry.Text), true); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		dialog.ShowInformation("Queued", "Read-only GetParameterNames queued for next CPE session.", t.w)
	})
	btnRPC := widget.NewButton("Queue GetRPCMethods", func() {
		if err := t.ctrl.QueueReadOnly(d.Key, queue.KindGetRPCMethods, "", false); err != nil {
			dialog.ShowError(err, t.w)
			return
		}
		dialog.ShowInformation("Queued", "Read-only GetRPCMethods queued for next CPE session.", t.w)
	})

	rpcBar := container.NewBorder(nil, nil, widget.NewLabel("Path:"), container.NewHBox(btnGPV, btnGPN, btnRPC), pathEntry)
	paramHeader := container.NewHBox(makeSectionHeader("Cached Parameters"), widget.NewSeparator(), chkModalReveal, btnCopyParam)
	paramPanel := container.NewBorder(paramHeader, nil, nil, nil, paramTable)
	bottom := container.NewVBox(wrapCard("Summon (TR-069 Connection Request)", summonBar), rpcBar)

	content := container.NewBorder(infoBox, bottom, nil, nil, paramPanel)
	dlg := dialog.NewCustom("Device Details — "+d.Key, "Close", content, t.w)
	dlg.Resize(fyne.NewSize(880, 640))
	dlg.Show()
}
