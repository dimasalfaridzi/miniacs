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
	"miniacs/internal/usp"
)

type uspTab struct {
	root fyne.CanvasObject
	ctrl *app.Controller

	lblStatus  *widget.Label
	lblURLs    *widget.Label
	lblTLSInfo *widget.Label
	btnStart   *widget.Button
	btnStop    *widget.Button

	chkEnabled      *widget.Check
	chkAutoDiscover *widget.Check
	eidEntry        *widget.Entry

	chkWSEnabled *widget.Check
	wsPortEntry  *widget.Entry
	wsPathEntry  *widget.Entry
	wsUserEntry  *widget.Entry
	wsPassEntry  *widget.Entry

	chkMQTTEnabled     *widget.Check
	mqttPortEntry      *widget.Entry
	chkMQTTExternal    *widget.Check
	mqttExtAddrEntry   *widget.Entry
	mqttCtrlTopicEntry *widget.Entry
	mqttAgentPrefEntry *widget.Entry
	mqttUserEntry      *widget.Entry
	mqttPassEntry      *widget.Entry

	chkSTOMPEnabled     *widget.Check
	stompPortEntry      *widget.Entry
	stompCtrlDestEntry  *widget.Entry
	stompAgentPrefEntry *widget.Entry
	stompUserEntry      *widget.Entry
	stompPassEntry      *widget.Entry

	chkTLSEnabled *widget.Check
	tlsModeSel    *widget.Select
	tlsCertEntry  *widget.Entry
	tlsKeyEntry   *widget.Entry
	tlsCAEntry    *widget.Entry
	chkMTLS       *widget.Check

	agents     []usp.AgentSession
	agentTable *widget.Table
}

func newUSPTab(w fyne.Window, ctrl *app.Controller) *uspTab {
	cfg := ctrl.Config()
	wsPass, _ := cfg.USP.WSAuthPass()
	mqttPass, _ := cfg.USP.MQTTAuthPass()
	stompPass, _ := cfg.USP.STOMPAuthPass()

	t := &uspTab{
		ctrl:       ctrl,
		lblStatus:  widget.NewLabel("Stopped"),
		lblURLs:    widget.NewLabel("-"),
		lblTLSInfo: widget.NewLabel("TLS disabled"),

		chkEnabled:      widget.NewCheck("Enable USP (TR-369) Controller during Start Services", nil),
		chkAutoDiscover: widget.NewCheck("Auto-discover TR-181 tree (GetSupportedDM + Get) on Agent connect", nil),
		eidEntry:        widget.NewEntry(),

		chkWSEnabled: widget.NewCheck("Enable WebSocket MTP (v1.usp / v1.usp.bbf.org)", nil),
		wsPortEntry:  widget.NewEntry(),
		wsPathEntry:  widget.NewEntry(),
		wsUserEntry:  widget.NewEntry(),
		wsPassEntry:  widget.NewPasswordEntry(),

		chkMQTTEnabled:     widget.NewCheck("Enable MQTT MTP (Built-in MQTT 3.1.1 & 5.0 broker / External)", nil),
		mqttPortEntry:      widget.NewEntry(),
		chkMQTTExternal:    widget.NewCheck("Connect to external MQTT broker instead of built-in broker", nil),
		mqttExtAddrEntry:   widget.NewEntry(),
		mqttCtrlTopicEntry: widget.NewEntry(),
		mqttAgentPrefEntry: widget.NewEntry(),
		mqttUserEntry:      widget.NewEntry(),
		mqttPassEntry:      widget.NewPasswordEntry(),

		chkSTOMPEnabled:     widget.NewCheck("Enable STOMP 1.2 MTP", nil),
		stompPortEntry:      widget.NewEntry(),
		stompCtrlDestEntry:  widget.NewEntry(),
		stompAgentPrefEntry: widget.NewEntry(),
		stompUserEntry:      widget.NewEntry(),
		stompPassEntry:      widget.NewPasswordEntry(),

		chkTLSEnabled: widget.NewCheck("Enable TLS (wss://, mqtts://, stomp+tls) for USP listeners", nil),
		tlsModeSel:    widget.NewSelect([]string{"auto", "custom"}, nil),
		tlsCertEntry:  widget.NewEntry(),
		tlsKeyEntry:   widget.NewEntry(),
		tlsCAEntry:    widget.NewEntry(),
		chkMTLS:       widget.NewCheck("Require client certificate (mutual TLS / mTLS)", nil),
	}
	t.lblStatus.Wrapping = fyne.TextWrapWord
	t.lblURLs.Wrapping = fyne.TextWrapWord
	t.lblTLSInfo.Wrapping = fyne.TextWrapWord

	t.chkEnabled.SetChecked(cfg.USP.Enabled)
	t.chkAutoDiscover.SetChecked(cfg.USP.AutoDiscoverOnConnect)
	t.eidEntry.SetText(cfg.USP.ControllerEndpointID)

	t.chkWSEnabled.SetChecked(cfg.USP.WSEnabled)
	t.wsPortEntry.SetText(strconv.Itoa(cfg.USP.WSPort))
	t.wsPathEntry.SetText(cfg.USP.WSPath)
	t.wsUserEntry.SetText(cfg.USP.WSAuthUser)
	t.wsPassEntry.SetText(wsPass)

	t.chkMQTTEnabled.SetChecked(cfg.USP.MQTTEnabled)
	t.mqttPortEntry.SetText(strconv.Itoa(cfg.USP.MQTTPort))
	t.chkMQTTExternal.SetChecked(cfg.USP.MQTTUseExternal)
	t.mqttExtAddrEntry.SetText(cfg.USP.MQTTExternalAddr)
	t.mqttExtAddrEntry.SetPlaceHolder("192.168.77.50:1883")
	t.mqttCtrlTopicEntry.SetText(cfg.USP.MQTTControllerTopic)
	t.mqttAgentPrefEntry.SetText(cfg.USP.MQTTAgentTopicPrefix)
	t.mqttUserEntry.SetText(cfg.USP.MQTTAuthUser)
	t.mqttPassEntry.SetText(mqttPass)

	t.chkSTOMPEnabled.SetChecked(cfg.USP.STOMPEnabled)
	t.stompPortEntry.SetText(strconv.Itoa(cfg.USP.STOMPPort))
	t.stompCtrlDestEntry.SetText(cfg.USP.STOMPControllerDest)
	t.stompAgentPrefEntry.SetText(cfg.USP.STOMPAgentDestPrefix)
	t.stompUserEntry.SetText(cfg.USP.STOMPAuthUser)
	t.stompPassEntry.SetText(stompPass)

	t.chkTLSEnabled.SetChecked(cfg.USP.TLSEnabled)
	mode := cfg.USP.TLSMode
	if mode != "custom" {
		mode = "auto"
	}
	t.tlsModeSel.SetSelected(mode)
	t.tlsCertEntry.SetText(cfg.USP.TLSCertPath)
	t.tlsCertEntry.SetPlaceHolder("Path to server certificate PEM (custom mode)")
	t.tlsKeyEntry.SetText(cfg.USP.TLSKeyPath)
	t.tlsKeyEntry.SetPlaceHolder("Path to private key PEM (optional if combined in cert)")
	t.tlsCAEntry.SetText(cfg.USP.TLSCAPath)
	t.tlsCAEntry.SetPlaceHolder("Optional CA bundle PEM for client verification")
	t.chkMTLS.SetChecked(cfg.USP.TLSRequireClientCert)

	saveCfg := func() bool {
		wsPort, err := strconv.Atoi(strings.TrimSpace(t.wsPortEntry.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid WebSocket port: %w", err), w)
			return false
		}
		mqttPort, err := strconv.Atoi(strings.TrimSpace(t.mqttPortEntry.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid MQTT port: %w", err), w)
			return false
		}
		stompPort, err := strconv.Atoi(strings.TrimSpace(t.stompPortEntry.Text))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid STOMP port: %w", err), w)
			return false
		}
		c := ctrl.Config()
		c.USP.Enabled = t.chkEnabled.Checked
		c.USP.AutoDiscoverOnConnect = t.chkAutoDiscover.Checked
		c.USP.ControllerEndpointID = strings.TrimSpace(t.eidEntry.Text)

		c.USP.WSEnabled = t.chkWSEnabled.Checked
		c.USP.WSPort = wsPort
		c.USP.WSPath = strings.TrimSpace(t.wsPathEntry.Text)
		c.USP.WSAuthUser = strings.TrimSpace(t.wsUserEntry.Text)
		if err := c.USP.SetWSAuthPass(t.wsPassEntry.Text); err != nil {
			dialog.ShowError(err, w)
			return false
		}

		c.USP.MQTTEnabled = t.chkMQTTEnabled.Checked
		c.USP.MQTTPort = mqttPort
		c.USP.MQTTUseExternal = t.chkMQTTExternal.Checked
		c.USP.MQTTExternalAddr = strings.TrimSpace(t.mqttExtAddrEntry.Text)
		c.USP.MQTTControllerTopic = strings.TrimSpace(t.mqttCtrlTopicEntry.Text)
		c.USP.MQTTAgentTopicPrefix = strings.TrimSpace(t.mqttAgentPrefEntry.Text)
		c.USP.MQTTAuthUser = strings.TrimSpace(t.mqttUserEntry.Text)
		if err := c.USP.SetMQTTAuthPass(t.mqttPassEntry.Text); err != nil {
			dialog.ShowError(err, w)
			return false
		}

		c.USP.STOMPEnabled = t.chkSTOMPEnabled.Checked
		c.USP.STOMPPort = stompPort
		c.USP.STOMPControllerDest = strings.TrimSpace(t.stompCtrlDestEntry.Text)
		c.USP.STOMPAgentDestPrefix = strings.TrimSpace(t.stompAgentPrefEntry.Text)
		c.USP.STOMPAuthUser = strings.TrimSpace(t.stompUserEntry.Text)
		if err := c.USP.SetSTOMPAuthPass(t.stompPassEntry.Text); err != nil {
			dialog.ShowError(err, w)
			return false
		}

		c.USP.TLSEnabled = t.chkTLSEnabled.Checked
		c.USP.TLSMode = t.tlsModeSel.Selected
		if c.USP.TLSMode == "" {
			c.USP.TLSMode = "auto"
		}
		c.USP.TLSCertPath = strings.TrimSpace(t.tlsCertEntry.Text)
		c.USP.TLSKeyPath = strings.TrimSpace(t.tlsKeyEntry.Text)
		c.USP.TLSCAPath = strings.TrimSpace(t.tlsCAEntry.Text)
		c.USP.TLSRequireClientCert = t.chkMTLS.Checked

		if err := ctrl.SaveConfig(c); err != nil {
			dialog.ShowError(err, w)
			return false
		}
		ctrl.Notify("USP (TR-369) configuration saved.")
		return true
	}

	t.btnStart = widget.NewButton("Start USP Controller", func() {
		if !saveCfg() {
			return
		}
		runAsync(w, func() error {
			return ctrl.StartUSP(context.Background())
		}, nil)
	})
	t.btnStart.Importance = widget.HighImportance

	t.btnStop = widget.NewButton("Stop USP Controller", func() {
		runAsync(w, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return ctrl.StopUSP(ctx)
		}, nil)
	})
	t.btnStop.Disable()

	btnSave := widget.NewButton("Save USP Settings", func() {
		_ = saveCfg()
	})

	browseEntry := func(title string, target *widget.Entry) *widget.Button {
		return widget.NewButton("Browse...", func() {
			dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
				if err != nil {
					dialog.ShowError(err, w)
					return
				}
				if rc == nil {
					return
				}
				_ = rc.Close()
				target.SetText(rc.URI().Path())
			}, w)
		})
	}

	btnExportCA := widget.NewButton("Export Lab CA / Cert (.pem)", func() {
		dialog.ShowFileSave(func(uc fyne.URIWriteCloser, err error) {
			if err != nil {
				dialog.ShowError(err, w)
				return
			}
			if uc == nil {
				return
			}
			path := uc.URI().Path()
			_ = uc.Close()
			if err := ctrl.ExportUSPLabCA(path); err != nil {
				dialog.ShowError(err, w)
				return
			}
			ctrl.Notify("Exported USP CA / certificate to " + path)
		}, w)
	})

	t.agentTable = simpleTable([]string{"Endpoint ID", "MTP", "Remote Addr", "USP", "Last Activity"}, []float32{210, 85, 145, 55, 95}, func() [][]string {
		rows := make([][]string, len(t.agents))
		for i, ag := range t.agents {
			rows[i] = []string{
				ag.EndpointID,
				ag.Protocol,
				ag.RemoteAddr,
				ag.USPVersion,
				ag.LastActivity.Format("15:04:05"),
			}
		}
		return rows
	}, nil)

	statusCard := wrapCard("USP Controller Status & Discovery URLs", container.NewVBox(
		toolbar(t.btnStart, t.btnStop, btnSave, btnExportCA),
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Controller State:"), t.lblStatus},
			{widget.NewLabel("Advertised URLs:"), t.lblURLs},
			{widget.NewLabel("TLS Certificate:"), t.lblTLSInfo},
		}),
	))

	cfgForm := container.NewVBox(
		t.chkEnabled,
		t.chkAutoDiscover,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Controller Endpoint ID:"), t.eidEntry},
		}),
		widget.NewSeparator(),
		t.chkWSEnabled,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("WebSocket Port:"), t.wsPortEntry},
			{widget.NewLabel("WebSocket Path:"), t.wsPathEntry},
			{widget.NewLabel("WS Basic User (opt):"), t.wsUserEntry},
			{widget.NewLabel("WS Basic Pass (DPAPI):"), t.wsPassEntry},
		}),
		widget.NewSeparator(),
		t.chkMQTTEnabled,
		t.chkMQTTExternal,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("Built-in MQTT Port:"), t.mqttPortEntry},
			{widget.NewLabel("External Broker (host:port):"), t.mqttExtAddrEntry},
			{widget.NewLabel("Controller Topic:"), t.mqttCtrlTopicEntry},
			{widget.NewLabel("Agent Topic Prefix:"), t.mqttAgentPrefEntry},
			{widget.NewLabel("MQTT User (opt):"), t.mqttUserEntry},
			{widget.NewLabel("MQTT Pass (DPAPI):"), t.mqttPassEntry},
		}),
		widget.NewSeparator(),
		t.chkSTOMPEnabled,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("STOMP 1.2 Port:"), t.stompPortEntry},
			{widget.NewLabel("Controller Destination:"), t.stompCtrlDestEntry},
			{widget.NewLabel("Agent Dest Prefix:"), t.stompAgentPrefEntry},
			{widget.NewLabel("STOMP Login (opt):"), t.stompUserEntry},
			{widget.NewLabel("STOMP Passcode (DPAPI):"), t.stompPassEntry},
		}),
		widget.NewSeparator(),
		t.chkTLSEnabled,
		t.chkMTLS,
		kvGrid([][2]fyne.CanvasObject{
			{widget.NewLabel("TLS Certificate Mode:"), t.tlsModeSel},
			{widget.NewLabel("Custom Cert (.pem/.crt):"), container.NewBorder(nil, nil, nil, browseEntry("Select Certificate", t.tlsCertEntry), t.tlsCertEntry)},
			{widget.NewLabel("Custom Key (.pem/.key):"), container.NewBorder(nil, nil, nil, browseEntry("Select Private Key", t.tlsKeyEntry), t.tlsKeyEntry)},
			{widget.NewLabel("Custom CA Bundle (.pem):"), container.NewBorder(nil, nil, nil, browseEntry("Select CA Bundle", t.tlsCAEntry), t.tlsCAEntry)},
		}),
	)

	topArea := container.NewVScroll(container.NewVBox(statusCard, wrapCard("USP (TR-369) MTP & TLS Configuration", cfgForm)))
	split := container.NewVSplit(topArea, wrapCard("Connected USP Agents", t.agentTable))
	split.Offset = 0.68
	t.root = split
	return t
}

func (t *uspTab) refresh(snap app.DashboardSnapshot) {
	st := snap.USPStatus
	if st.Running {
		t.btnStart.Disable()
		t.btnStop.Enable()
		var parts []string
		if st.WSAddr != "" {
			parts = append(parts, "WS "+st.WSAddr)
		}
		if st.MQTTAddr != "" {
			parts = append(parts, "MQTT "+st.MQTTAddr)
		}
		if st.STOMPAddr != "" {
			parts = append(parts, "STOMP "+st.STOMPAddr)
		}
		t.lblStatus.SetText(fmt.Sprintf("Running (%s) — %d connected agent(s)", strings.Join(parts, " | "), len(st.Agents)))
	} else {
		t.btnStart.Enable()
		t.btnStop.Disable()
		if st.LastError != "" {
			t.lblStatus.SetText("Stopped (" + st.LastError + ")")
		} else {
			t.lblStatus.SetText("Stopped")
		}
	}

	var urls []string
	if snap.Config.USP.WSEnabled {
		urls = append(urls, snap.Config.USPControllerURL("ws"))
	}
	if snap.Config.USP.MQTTEnabled {
		urls = append(urls, snap.Config.USPControllerURL("mqtt"))
	}
	if snap.Config.USP.STOMPEnabled {
		urls = append(urls, snap.Config.USPControllerURL("stomp"))
	}
	t.lblURLs.SetText(strings.Join(urls, "  |  "))

	if snap.Config.USP.TLSEnabled {
		if st.TLSInfo.Fingerprint != "" {
			t.lblTLSInfo.SetText(fmt.Sprintf("%s mode | %s | SHA256 %s | %s",
				st.TLSInfo.Mode, st.TLSInfo.Subject, st.TLSInfo.Fingerprint, strings.Join(st.TLSInfo.SANs, ", ")))
		} else {
			t.lblTLSInfo.SetText(fmt.Sprintf("Enabled (%s mode — initializes on start)", snap.Config.USP.TLSMode))
		}
	} else {
		t.lblTLSInfo.SetText("Disabled (plaintext lab mode)")
	}

	t.agents = st.Agents
	t.agentTable.Refresh()
}
