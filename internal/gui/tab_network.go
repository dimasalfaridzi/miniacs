package gui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/network"
	"miniacs/internal/security"
)

type networkTab struct {
	root fyne.CanvasObject
	ctrl *app.Controller

	adapters     []network.Adapter
	selectedIdx  int
	adapterTable *widget.Table
	detailText   *widget.Label

	ipEntry        *widget.Entry
	maskEntry      *widget.Entry
	chkConfigNIC   *widget.Check
	chkFirewall    *widget.Check
	lblIsolation   *widget.Label
	lblAdmin       *widget.Label
	btnElevate     *widget.Button
	btnRestore     *widget.Button
	suppressChecks bool
}

func newNetworkTab(w fyne.Window, ctrl *app.Controller) *networkTab {
	cfg := ctrl.Config()
	t := &networkTab{
		ctrl:         ctrl,
		selectedIdx:  -1,
		detailText:   widget.NewLabel("Select a network adapter to view details."),
		ipEntry:      widget.NewEntry(),
		maskEntry:    widget.NewEntry(),
		lblIsolation: widget.NewLabel("-"),
		lblAdmin:     widget.NewLabel("-"),
	}
	t.detailText.Wrapping = fyne.TextWrapWord
	t.lblIsolation.Wrapping = fyne.TextWrapWord
	t.ipEntry.SetText(cfg.Network.LocalIP)
	t.maskEntry.SetText(cfg.Network.SubnetMask)

	t.chkConfigNIC = widget.NewCheck("Configure static IPv4 on adapter when services start (requires Admin)", func(checked bool) {
		if t.suppressChecks {
			return
		}
		if checked {
			dialog.ShowConfirm("Confirm Adapter Modification",
				"When services start, MiniACS will assign the configured static IPv4 address (with no default gateway) to ONLY the selected provisioning adapter, and save recovery data to restore it on stop.\n\nEnable automatic adapter configuration?",
				func(ok bool) {
					if !ok {
						t.suppressChecks = true
						t.chkConfigNIC.SetChecked(false)
						t.suppressChecks = false
					}
				}, w)
		}
	})
	t.chkConfigNIC.SetChecked(cfg.Network.ConfigureAdapter)

	t.chkFirewall = widget.NewCheck("Create temporary Windows Firewall rules for isolated subnet (requires Admin)", func(checked bool) {
		if t.suppressChecks {
			return
		}
		if checked {
			dialog.ShowConfirm("Confirm Temporary Firewall Rules",
				"MiniACS will create narrowly scoped inbound firewall rules (MiniACS-Temp-*) bound only to the selected provisioning IP/subnet and delete them when services stop.\n\nEnable temporary firewall rules?",
				func(ok bool) {
					if !ok {
						t.suppressChecks = true
						t.chkFirewall.SetChecked(false)
						t.suppressChecks = false
					}
				}, w)
		}
	})
	t.chkFirewall.SetChecked(cfg.Network.CreateFirewallRules)

	headers := []string{"Adapter Name", "Type", "Status", "IPv4 Addresses", "MAC"}
	widths := []float32{180, 75, 70, 175, 130}
	t.adapterTable = simpleTable(headers, widths, func() [][]string {
		rows := make([][]string, len(t.adapters))
		for i, a := range t.adapters {
			st := "Down"
			if a.OperUp {
				st = "Up"
			}
			rows[i] = []string{
				a.Name,
				a.TypeLabel(),
				st,
				strings.Join(a.IPv4Strings(), ", "),
				a.MAC,
			}
		}
		return rows
	}, func(row int) {
		if row < 0 || row >= len(t.adapters) {
			return
		}
		t.selectedIdx = row
		a := t.adapters[row]
		t.detailText.SetText(fmt.Sprintf(
			"Name: %s\nDescription: %s\nGUID: %s\nMAC: %s\nDHCP Enabled: %v | OperUp: %v | Virtual: %v\nIPv4: %s\nGateways: %s",
			a.Name, a.Description, a.GUID, a.MAC, a.DHCPEnabled, a.OperUp, a.IsVirtual,
			joinNonEmpty(", ", a.IPv4Strings()...), joinNonEmpty(", ", a.GatewayStrings()...),
		))
	})

	btnRefresh := widget.NewButton("Refresh Adapters", func() {
		runAsync(w, ctrl.RefreshAdapters, nil)
	})

	btnSelectApply := widget.NewButton("Save Network Settings", func() {
		c := ctrl.Config()
		if t.selectedIdx >= 0 && t.selectedIdx < len(t.adapters) {
			a := t.adapters[t.selectedIdx]
			c.Network.AdapterName = a.Name
			c.Network.AdapterGUID = a.GUID
		}
		c.Network.LocalIP = strings.TrimSpace(t.ipEntry.Text)
		c.Network.SubnetMask = strings.TrimSpace(t.maskEntry.Text)
		c.Network.ConfigureAdapter = t.chkConfigNIC.Checked
		c.Network.CreateFirewallRules = t.chkFirewall.Checked
		if err := ctrl.SaveConfig(c); err != nil {
			dialog.ShowError(err, w)
			return
		}
		dialog.ShowInformation("Saved", "Network provisioning configuration saved.", w)
	})
	btnSelectApply.Importance = widget.HighImportance

	t.btnElevate = widget.NewButton("Restart as Administrator", func() {
		if err := security.RelaunchElevated(); err != nil {
			dialog.ShowError(err, w)
			return
		}
		fyne.CurrentApp().Quit()
	})

	t.btnRestore = widget.NewButton("Restore Original Configuration", func() {
		dialog.ShowConfirm("Restore Network Configuration",
			"Restore the adapter configuration from recovery.json and remove temporary MiniACS firewall rules?",
			func(ok bool) {
				if ok {
					runAsync(w, ctrl.RestoreNetwork, func(err error) {
						if err == nil {
							dialog.ShowInformation("Restored", "Original network configuration restored.", w)
						}
					})
				}
			}, w)
	})
	t.btnRestore.Disable()

	form := container.NewVBox(
		makeSectionHeader("Provisioning Subnet & Isolation"),
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Static Local IPv4:"), t.ipEntry},
			{widget.NewLabel("Subnet Mask:"), t.maskEntry},
			{widget.NewLabel("Administrator Status:"), t.lblAdmin},
			{widget.NewLabel("Isolation Check:"), t.lblIsolation},
		}),
		t.chkConfigNIC,
		t.chkFirewall,
		container.NewHBox(btnRefresh, btnSelectApply, t.btnElevate, t.btnRestore),
	)

	detailCard := wrapCard("Selected Adapter Details", t.detailText)
	bottom := container.NewVBox(detailCard, form)

	t.root = container.NewBorder(nil, bottom, nil, nil, wrapCard("Available Network Adapters", t.adapterTable))
	return t
}

func (t *networkTab) refresh(snap app.DashboardSnapshot) {
	t.adapters = snap.Adapters
	t.adapterTable.Refresh()

	if snap.Elevated {
		t.lblAdmin.SetText("Elevated (Administrator)")
		t.btnElevate.Disable()
	} else {
		t.lblAdmin.SetText("Standard User (Admin required for NIC/Firewall modification)")
		t.btnElevate.Enable()
	}

	if snap.PendingRecovery != nil {
		t.btnRestore.Enable()
	} else {
		t.btnRestore.Disable()
	}

	if snap.Isolation.OK {
		msg := "OK — Isolated provisioning interface verified"
		if len(snap.Isolation.Warnings) > 0 {
			msg += "\nWarnings: " + strings.Join(snap.Isolation.Warnings, "; ")
		}
		t.lblIsolation.SetText(msg)
	} else {
		t.lblIsolation.SetText("Blocked: " + strings.Join(snap.Isolation.Errors, "; "))
	}
}
