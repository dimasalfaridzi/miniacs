package gui

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/dhcp"
	"miniacs/internal/dns"
)

type dhcpTab struct {
	root fyne.CanvasObject
	ctrl *app.Controller

	chkEnabled   *widget.Check
	poolStart    *widget.Entry
	poolEnd      *widget.Entry
	leaseSec     *widget.Entry
	domain       *widget.Entry
	chkRouter    *widget.Check
	chkOpt43     *widget.Check
	chkOpt43All  *widget.Check
	chkOpt125    *widget.Check
	chkOpt125All *widget.Check
	uspMTPSel    *widget.Select
	uspProvEntry *widget.Entry
	chkDirBcast  *widget.Check
	leases       []dhcp.Lease
	leaseTable   *widget.Table
	dhcpLogEntry *widget.Entry
}

func newDHCPTab(w fyne.Window, ctrl *app.Controller) *dhcpTab {
	cfg := ctrl.Config()
	t := &dhcpTab{
		ctrl:         ctrl,
		chkEnabled:   widget.NewCheck("Enable isolated DHCPv4 server", nil),
		poolStart:    widget.NewEntry(),
		poolEnd:      widget.NewEntry(),
		leaseSec:     widget.NewEntry(),
		domain:       widget.NewEntry(),
		chkRouter:    widget.NewCheck("Advertise MiniACS IP as default router (Opt 3)", nil),
		chkOpt43:     widget.NewCheck("Advertise ACS URL via Option 43 (Opt 60 match)", nil),
		chkOpt43All:  widget.NewCheck("Always send Option 43 regardless of Option 60", nil),
		chkOpt125:    widget.NewCheck("Advertise USP (TR-369) Controller via Option 125 (Enterprise 3561)", nil),
		chkOpt125All: widget.NewCheck("Always send Option 125 regardless of Option 124", nil),
		uspMTPSel:    widget.NewSelect([]string{"ws", "mqtt", "stomp"}, nil),
		uspProvEntry: widget.NewEntry(),
		chkDirBcast:  widget.NewCheck("Use subnet directed broadcast (instead of 255.255.255.255)", nil),
		dhcpLogEntry: widget.NewMultiLineEntry(),
	}
	t.dhcpLogEntry.Disable()

	t.chkEnabled.SetChecked(cfg.DHCP.Enabled)
	t.poolStart.SetText(cfg.DHCP.PoolStart)
	t.poolEnd.SetText(cfg.DHCP.PoolEnd)
	t.leaseSec.SetText(strconv.Itoa(cfg.DHCP.LeaseSeconds))
	t.domain.SetText(cfg.DHCP.DomainName)
	t.chkRouter.SetChecked(cfg.DHCP.AdvertiseRouter)
	t.chkOpt43.SetChecked(cfg.DHCP.ACSDiscovery)
	t.chkOpt43All.SetChecked(cfg.DHCP.ACSDiscoveryAlways)
	t.chkOpt125.SetChecked(cfg.DHCP.USPDiscovery)
	t.chkOpt125All.SetChecked(cfg.DHCP.USPDiscoveryAlways)
	mtp := strings.ToLower(strings.TrimSpace(cfg.DHCP.USPDiscoveryMTP))
	if mtp != "mqtt" && mtp != "stomp" {
		mtp = "ws"
	}
	t.uspMTPSel.SetSelected(mtp)
	t.uspProvEntry.SetText(cfg.DHCP.USPProvisioningCode)
	t.uspProvEntry.SetPlaceHolder("Optional Sub-option 26 ProvisioningCode")
	t.chkDirBcast.SetChecked(cfg.DHCP.UseDirectedBcast)

	btnSave := widget.NewButton("Save DHCP Settings", func() {
		c := ctrl.Config()
		c.DHCP.Enabled = t.chkEnabled.Checked
		c.DHCP.PoolStart = strings.TrimSpace(t.poolStart.Text)
		c.DHCP.PoolEnd = strings.TrimSpace(t.poolEnd.Text)
		ls, err := strconv.Atoi(strings.TrimSpace(t.leaseSec.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid lease seconds: %w", err), w)
			return
		}
		c.DHCP.LeaseSeconds = ls
		c.DHCP.DomainName = strings.TrimSpace(t.domain.Text)
		c.DHCP.AdvertiseRouter = t.chkRouter.Checked
		c.DHCP.ACSDiscovery = t.chkOpt43.Checked
		c.DHCP.ACSDiscoveryAlways = t.chkOpt43All.Checked
		c.DHCP.USPDiscovery = t.chkOpt125.Checked
		c.DHCP.USPDiscoveryAlways = t.chkOpt125All.Checked
		c.DHCP.USPDiscoveryMTP = t.uspMTPSel.Selected
		c.DHCP.USPProvisioningCode = strings.TrimSpace(t.uspProvEntry.Text)
		c.DHCP.UseDirectedBcast = t.chkDirBcast.Checked
		if err := ctrl.SaveConfig(c); err != nil {
			dialog.ShowError(err, w)
			return
		}
		ctrl.Notify("DHCP settings saved.")
	})
	btnSave.Importance = widget.HighImportance

	headers := []string{"IP Address", "MAC Address", "State", "Hostname", "Vendor Class", "Client ID", "Expires"}
	widths := []float32{115, 130, 75, 130, 150, 130, 110}
	t.leaseTable = simpleTable(headers, widths, func() [][]string {
		rows := make([][]string, len(t.leases))
		for i, l := range t.leases {
			rows[i] = []string{
				l.IP.String(), l.MAC, string(l.State), l.Hostname, l.VendorClass, l.ClientID,
				l.Expires.Format("15:04:05"),
			}
		}
		return rows
	}, nil)

	cfgBox := container.NewVBox(
		t.chkEnabled,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Pool Start IPv4:"), t.poolStart},
			{widget.NewLabel("Pool End IPv4:"), t.poolEnd},
			{widget.NewLabel("Lease Duration (s):"), t.leaseSec},
			{widget.NewLabel("Domain Name:"), t.domain},
		}),
		t.chkRouter,
		t.chkOpt43,
		t.chkOpt43All,
		t.chkOpt125,
		t.chkOpt125All,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("USP Option 125 MTP:"), t.uspMTPSel},
			{widget.NewLabel("USP Prov. Code (Sub-opt 26):"), t.uspProvEntry},
		}),
		t.chkDirBcast,
		toolbar(btnSave),
	)

	split := container.NewVSplit(
		wrapCard("Active DHCP Leases", t.leaseTable),
		wrapCard("DHCP Event Log", t.dhcpLogEntry),
	)
	split.Offset = 0.65

	mainSplit := container.NewVSplit(wrapCard("DHCP Configuration", container.NewVScroll(cfgBox)), split)
	mainSplit.Offset = 0.42
	t.root = mainSplit
	return t
}

func (t *dhcpTab) refresh(snap app.DashboardSnapshot) {
	t.leases = snap.Leases
	t.leaseTable.Refresh()
}

func (t *dhcpTab) setDHCPLogs(lines []string) {
	txt := strings.Join(lines, "\n")
	if t.dhcpLogEntry.Text != txt {
		t.dhcpLogEntry.SetText(txt)
	}
}

type dnsTab struct {
	root fyne.CanvasObject
	ctrl *app.Controller

	chkEnabled    *widget.Check
	portEntry     *widget.Entry
	acsHost       *widget.Entry
	ttlEntry      *widget.Entry
	chkDiag       *widget.Check
	chkRefuse     *widget.Check
	chkCatchAll   *widget.Check
	chkForward    *widget.Check
	chkUSPDNSSD   *widget.Check
	upstreamEntry *widget.Entry

	records    []config.DNSRecord
	recTable   *widget.Table
	recSel     int
	queries    []dns.QueryLogEntry
	queryTable *widget.Table
}

func newDNSTab(w fyne.Window, ctrl *app.Controller) *dnsTab {
	cfg := ctrl.Config()
	t := &dnsTab{
		ctrl:          ctrl,
		chkEnabled:    widget.NewCheck("Enable local DNS responder (no external forwarding)", nil),
		portEntry:     widget.NewEntry(),
		acsHost:       widget.NewEntry(),
		ttlEntry:      widget.NewEntry(),
		chkDiag:       widget.NewCheck("Log all DNS queries (diagnostic mode)", nil),
		chkRefuse:     widget.NewCheck("Return REFUSED instead of NXDOMAIN for unknown hosts", nil),
		chkCatchAll:   widget.NewCheck("Catch-all DNS: resolve unknown A queries to MiniACS IP", nil),
		chkForward:    widget.NewCheck("Forward unknown queries to upstream DNS (opt-in)", nil),
		chkUSPDNSSD:   widget.NewCheck("Serve USP DNS-SD records (_usp-ctr-ws/mqtt/stomp._tcp)", nil),
		upstreamEntry: widget.NewEntry(),
		records:       append([]config.DNSRecord(nil), cfg.DNS.Records...),
		recSel:        -1,
	}
	t.chkEnabled.SetChecked(cfg.DNS.Enabled)
	t.portEntry.SetText(strconv.Itoa(cfg.DNS.Port))
	t.acsHost.SetText(cfg.DNS.ACSHostname)
	t.ttlEntry.SetText(strconv.Itoa(int(cfg.DNS.DefaultTTL)))
	t.chkDiag.SetChecked(cfg.DNS.DiagnosticMode)
	t.chkRefuse.SetChecked(cfg.DNS.RefuseUnknown)
	t.chkCatchAll.SetChecked(cfg.DNS.CatchAll)
	t.chkForward.SetChecked(cfg.DNS.ForwardEnabled)
	t.chkUSPDNSSD.SetChecked(cfg.DNS.USPDNSSDEnabled)
	t.upstreamEntry.SetText(cfg.DNS.UpstreamServer)
	t.upstreamEntry.SetPlaceHolder("1.1.1.1:53")

	saveCfg := func() {
		c := ctrl.Config()
		c.DNS.Enabled = t.chkEnabled.Checked
		p, err := strconv.Atoi(strings.TrimSpace(t.portEntry.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid DNS port: %w", err), w)
			return
		}
		ttl, err := strconv.ParseUint(strings.TrimSpace(t.ttlEntry.Text), 10, 32)
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid TTL: %w", err), w)
			return
		}
		c.DNS.Port = p
		c.DNS.ACSHostname = strings.TrimSpace(t.acsHost.Text)
		c.DNS.DefaultTTL = uint32(ttl)
		c.DNS.DiagnosticMode = t.chkDiag.Checked
		c.DNS.RefuseUnknown = t.chkRefuse.Checked
		c.DNS.CatchAll = t.chkCatchAll.Checked
		c.DNS.ForwardEnabled = t.chkForward.Checked
		c.DNS.USPDNSSDEnabled = t.chkUSPDNSSD.Checked
		c.DNS.UpstreamServer = strings.TrimSpace(t.upstreamEntry.Text)
		c.DNS.Records = append([]config.DNSRecord(nil), t.records...)
		if err := ctrl.SaveConfig(c); err != nil {
			dialog.ShowError(err, w)
			return
		}
		ctrl.Notify("DNS configuration saved.")
	}

	btnSave := widget.NewButton("Save DNS Settings", saveCfg)
	btnSave.Importance = widget.HighImportance

	newHost := widget.NewEntry()
	newHost.SetPlaceHolder("cpe-test.miniacs.lab")
	newIP := widget.NewEntry()
	newIP.SetPlaceHolder("192.168.77.1")
	newTTL := widget.NewEntry()
	newTTL.SetText("60")

	btnAddRec := widget.NewButton("Add Record", func() {
		h := strings.TrimSpace(newHost.Text)
		ipStr := strings.TrimSpace(newIP.Text)
		if _, err := netip.ParseAddr(ipStr); err != nil || h == "" {
			dialog.ShowError(fmt.Errorf("enter valid hostname and IPv4 address"), w)
			return
		}
		ttlVal, _ := strconv.ParseUint(strings.TrimSpace(newTTL.Text), 10, 32)
		if ttlVal == 0 {
			ttlVal = 60
		}
		t.records = append(t.records, config.DNSRecord{Hostname: h, IP: ipStr, TTL: uint32(ttlVal)})
		t.recTable.Refresh()
		newHost.SetText("")
		saveCfg()
	})
	btnDelRec := widget.NewButton("Remove Selected", func() {
		if t.recSel >= 0 && t.recSel < len(t.records) {
			t.records = append(t.records[:t.recSel], t.records[t.recSel+1:]...)
			t.recSel = -1
			t.recTable.Refresh()
			saveCfg()
		}
	})

	t.recTable = simpleTable([]string{"Hostname", "IPv4", "TTL"}, []float32{220, 120, 60}, func() [][]string {
		rows := make([][]string, len(t.records))
		for i, r := range t.records {
			rows[i] = []string{r.Hostname, r.IP, strconv.Itoa(int(r.TTL))}
		}
		return rows
	}, func(row int) { t.recSel = row })

	t.queryTable = simpleTable([]string{"Time", "Source IP", "Hostname", "Type", "Status", "Answer"}, []float32{85, 135, 210, 60, 90, 120}, func() [][]string {
		rows := make([][]string, len(t.queries))
		// Show newest queries first
		for i := range t.queries {
			q := t.queries[len(t.queries)-1-i]
			rows[i] = []string{q.Time.Format("15:04:05"), q.Source, q.Name, q.QType, q.RCode, q.Answer}
		}
		return rows
	}, nil)

	topBox := container.NewVBox(
		t.chkEnabled,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Listen Port (UDP+TCP):"), t.portEntry},
			{widget.NewLabel("Primary ACS Hostname:"), t.acsHost},
			{widget.NewLabel("Default TTL (s):"), t.ttlEntry},
			{widget.NewLabel("Upstream DNS (opt-in):"), t.upstreamEntry},
		}),
		t.chkDiag,
		t.chkRefuse,
		t.chkCatchAll,
		t.chkForward,
		t.chkUSPDNSSD,
		toolbar(btnSave),
	)

	recInputs := container.NewGridWithColumns(3, newHost, newIP, newTTL)
	recControls := container.NewVBox(recInputs, toolbar(btnAddRec, btnDelRec))
	recPanel := container.NewBorder(recControls, nil, nil, nil, t.recTable)

	split := container.NewVSplit(
		wrapCard("Custom Local A Records", recPanel),
		wrapCard("DNS Query Log", t.queryTable),
	)
	split.Offset = 0.42

	mainSplit := container.NewVSplit(wrapCard("DNS Configuration", container.NewVScroll(topBox)), split)
	mainSplit.Offset = 0.40
	t.root = mainSplit
	return t
}

func (t *dnsTab) refresh(snap app.DashboardSnapshot) {
	t.queries = snap.DNSQueries
	t.queryTable.Refresh()
}
