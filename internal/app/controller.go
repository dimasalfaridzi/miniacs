package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"miniacs/internal/config"
	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/dhcp"
	"miniacs/internal/dns"
	"miniacs/internal/labnet"
	"miniacs/internal/logging"
	"miniacs/internal/network"
	"miniacs/internal/portdetect"
	"miniacs/internal/provision"
	"miniacs/internal/queue"
	"miniacs/internal/security"
	"miniacs/internal/usp"
)

// LabNetStatus summarizes offline WAN simulation (NTP, Npcap ICMP ping responder) and TCP proxy status.
type LabNetStatus struct {
	Running          bool
	NpcapAvailable   bool
	NTPState         string
	NTPReplies       uint64
	ICMPState        string
	ICMPReplies      uint64
	ICMPLastTarget   string
	ProxyState       string
	ProxyRulesActive int
	ProxyConns       uint64
}

// DashboardSnapshot holds thread-safe state snapshots rendered by the GUI ticker.
type DashboardSnapshot struct {
	Mode               config.OperatingMode
	RevealSensitive    bool
	Elevated           bool
	Config             config.Config
	Adapters           []network.Adapter
	Isolation          network.IsolationReport
	DHCPStatus         dhcp.StatusSnapshot
	DNSStatus          dhcp.StatusSnapshot
	ACSStatus          dhcp.StatusSnapshot
	USPStatus          usp.StatusSnapshot
	PortDetectProgress portdetect.ProgressSnapshot
	PortDetections     []portdetect.DetectedEntry
	PortDetectLogs     []string
	LabNet             LabNetStatus
	ActiveSessions     int
	Leases             []dhcp.Lease
	DNSQueries         []dns.QueryLogEntry
	Devices            []device.Device
	Tasks              []queue.Task
	History            []provision.HistoryEntry
	Inspector          []cwmp.InspectorEntry
	PendingRecovery    *network.RecoveryState
	Notice             string
	NoticeTime         time.Time
}

// Controller orchestrates MiniACS configuration, isolated network services, CWMP sessions,
// device registry, task queue, and approved provisioning.
type Controller struct {
	mu              sync.RWMutex
	cfgPath         string
	cfg             config.Config
	mode            config.OperatingMode
	revealSensitive bool
	notice          string
	noticeTime      time.Time
	lastSummon      map[string]time.Time
	logMgr          *logging.Manager
	appLog          *logging.Logger
	netLog          *logging.Logger
	dhcpLog         *logging.Logger
	dnsLog          *logging.Logger
	httpLog         *logging.Logger
	cwmpLog         *logging.Logger
	sessLog         *logging.Logger
	provLog         *logging.Logger
	queueLog        *logging.Logger
	secLog          *logging.Logger
	detectLog       *logging.Logger
	labnetLog       *logging.Logger
	uspLog          *logging.Logger
	configurator    *network.Configurator
	adapters        []network.Adapter
	registry        *device.Registry
	queue           *queue.Queue
	inspector       *cwmp.Inspector
	fileStore       *cwmp.FileStore
	history         *provision.HistoryStore
	sessions        *cwmp.SessionManager

	dhcpSvc            *dhcp.Service
	dnsSvc             *dns.Service
	acsSvc             *cwmp.Server
	uspSvc             *usp.Controller
	uspFWActive        bool
	portSvc            *portdetect.Service
	portFirewallActive bool
	ntpSvc             *labnet.NTPServer
	icmpSvc            *labnet.ICMPResponder
	proxySvc           *labnet.TCPProxy
	labnetFWActive     bool
}

// NewController initializes the application controller with loaded config and services.
func NewController(cfgPath string, cfg config.Config, logMgr *logging.Manager) *Controller {
	c := &Controller{
		cfgPath:      cfgPath,
		cfg:          cfg.Clone(),
		mode:         config.ModeMonitor,
		lastSummon:   make(map[string]time.Time),
		logMgr:       logMgr,
		appLog:       logMgr.For(logging.ModAPP),
		netLog:       logMgr.For(logging.ModNETWORK),
		dhcpLog:      logMgr.For(logging.ModDHCP),
		dnsLog:       logMgr.For(logging.ModDNS),
		httpLog:      logMgr.For(logging.ModHTTP),
		cwmpLog:      logMgr.For(logging.ModCWMP),
		sessLog:      logMgr.For(logging.ModSESSION),
		provLog:      logMgr.For(logging.ModPROVISION),
		queueLog:     logMgr.For(logging.ModQUEUE),
		secLog:       logMgr.For(logging.ModSECURITY),
		detectLog:    logMgr.For(logging.ModDETECT),
		labnetLog:    logMgr.For(logging.ModLABNET),
		uspLog:       logMgr.For(logging.ModUSP),
		configurator: network.NewConfigurator(),
		registry:     device.NewRegistry(),
		queue:        queue.NewQueue(),
		inspector:    cwmp.NewInspector(2000),
		fileStore:    cwmp.NewFileStore(),
		history:      provision.NewHistoryStore(),
	}

	c.sessions = cwmp.NewSessionManager(cwmp.SessionOptions{
		Registry:       c.registry,
		Queue:          c.queue,
		Inspector:      c.inspector,
		GetMode:        c.Mode,
		GetACSConfig:   func() config.ACSConfig { return c.Config().ACS },
		GetQueueConfig: func() config.QueueConfig { return c.Config().Queue },
		SessionLog:     c.sessLog,
		CWMPLog:        c.cwmpLog,
		SecurityLog:    c.secLog,
		JobFactory: func(task *queue.Task, dev device.Device) cwmp.ActiveJob {
			if task.Kind == queue.KindProvisionProfile {
				return provision.NewJob(task, dev, c.provLog, c.history)
			}
			return nil
		},
	})

	_ = c.RefreshAdapters()
	c.appLog.Info("MiniACS initialized", "mode", string(c.mode), "elevated", security.IsElevated())
	return c
}

// Config returns a copy of the active configuration.
func (c *Controller) Config() config.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.Clone()
}

// Notify records a human-readable status message and timestamp for the GUI status bar.
func (c *Controller) Notify(msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	c.mu.Lock()
	c.notice = msg
	c.noticeTime = time.Now()
	c.mu.Unlock()
}

// ConfigPath returns the JSON config file path.
func (c *Controller) ConfigPath() string {
	return c.cfgPath
}

// LogManager returns the centralized logging manager.
func (c *Controller) LogManager() *logging.Manager {
	return c.logMgr
}

// Registry returns the device registry.
func (c *Controller) Registry() *device.Registry {
	return c.registry
}

// Inspector returns the sanitized SOAP inspector store.
func (c *Controller) Inspector() *cwmp.Inspector {
	return c.inspector
}

// Mode returns the current operating mode (Monitor or Provisioning).
func (c *Controller) Mode() config.OperatingMode {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.mode
}

// SetMode switches between Monitor and Provisioning mode explicitly.
func (c *Controller) SetMode(m config.OperatingMode) {
	c.mu.Lock()
	prev := c.mode
	c.mode = m
	c.mu.Unlock()
	if prev != m {
		c.appLog.Warn("Operating mode changed", "from", string(prev), "to", string(m))
	}
}

// RevealSensitive reports whether sensitive cached values and inspector XML are shown unmasked in the UI.
func (c *Controller) RevealSensitive() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.revealSensitive
}

// SetRevealSensitive toggles in-memory display of sensitive values in Devices and CWMP Inspector.
// Structured logs and persisted config files remain redacted/encrypted regardless of this toggle.
func (c *Controller) SetRevealSensitive(reveal bool) {
	c.mu.Lock()
	prev := c.revealSensitive
	c.revealSensitive = reveal
	c.mu.Unlock()
	if prev != reveal {
		c.secLog.Warn("Sensitive value visibility toggled", "reveal", reveal)
	}
}

// ResolveConnReqCreds selects Connection Request credentials according to priority:
// explicit input -> saved per-device -> cached CPE parameters -> default lab credentials -> none.
func (c *Controller) ResolveConnReqCreds(deviceKey, user, pass string) (u, p, source string) {
	u = strings.TrimSpace(user)
	if u != "" || pass != "" {
		return u, pass, "manual"
	}
	cfg := c.Config()
	if su, sp, ok := cfg.ACS.DeviceConnReq(deviceKey); ok && (su != "" || sp != "") {
		return su, sp, "saved-device"
	}
	if dev, ok := c.registry.Get(deviceKey); ok {
		cu, cp := dev.ConnectionRequestCreds()
		if cu != "" || cp != "" {
			return cu, cp, "cpe-cached"
		}
	}
	if du, dp, err := cfg.ACS.DefaultConnReq(); err == nil && (du != "" || dp != "") {
		return du, dp, "default-lab"
	}
	return "", "", "none"
}

// SaveDeviceConnReqCreds persists per-device Connection Request credentials using DPAPI.
// Allowed in Monitor mode so operators can store known CPE credentials for read-only Summon.
func (c *Controller) SaveDeviceConnReqCreds(deviceKey, user, pass string) error {
	if _, ok := c.registry.Get(deviceKey); !ok {
		return fmt.Errorf("device %q not found", deviceKey)
	}
	cfg := c.Config()
	if err := cfg.ACS.SetDeviceConnReq(deviceKey, user, pass); err != nil {
		return err
	}
	if err := c.SaveConfig(cfg); err != nil {
		return err
	}
	c.Notify(fmt.Sprintf("Saved Connection Request credentials for %s", deviceKey))
	return nil
}

// PushConnReqCreds queues a SetParameterValues RPC setting ConnectionRequestUsername and
// ConnectionRequestPassword on the CPE, persists those credentials locally via DPAPI, and auto-summons.
func (c *Controller) PushConnReqCreds(deviceKey, user, pass string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("pushing Connection Request credentials is blocked in Monitor mode; switch to Provisioning mode first")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	root := dev.DataModel.RootPrefix()
	if root == "" {
		root = "Device."
	}
	user = strings.TrimSpace(user)
	if pass != "" {
		security.RegisterSecret(pass)
	}
	params := []queue.SetParamItem{
		{Name: root + "ManagementServer.ConnectionRequestUsername", Value: user, Type: "xsd:string"},
		{Name: root + "ManagementServer.ConnectionRequestPassword", Value: pass, Type: "xsd:string"},
	}

	cfg := c.Config()
	now := time.Now()
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey:  deviceKey,
		Kind:       queue.KindSetParameterValues,
		ReadOnly:   false,
		Approved:   true,
		SetParams:  params,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeDedupKey(deviceKey, queue.KindSetParameterValues, fmt.Sprintf("connreq|%d", now.UnixNano())),
	}, now)
	if err != nil {
		return queue.Task{}, err
	}
	if err := cfg.ACS.SetDeviceConnReq(deviceKey, user, pass); err != nil {
		return t, err
	}
	if err := c.SaveConfig(cfg); err != nil {
		return t, err
	}
	c.queueLog.Info("ConnectionRequest credentials SPV queued and saved locally", "task", t.ID, "device", deviceKey)
	c.autoSummon(deviceKey, "ConnectionRequest credentials")
	return t, nil
}

// TriggerConnectionRequest sends an isolated HTTP Connection Request ("Summon") to deviceKey's
// ConnectionRequestURL. Empty username/password resolve from saved, cached, or default credentials.
func (c *Controller) TriggerConnectionRequest(ctx context.Context, deviceKey, username, password string) (*cwmp.ConnReqResult, error) {
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return nil, fmt.Errorf("device %q not found", deviceKey)
	}
	if strings.TrimSpace(dev.ConnectionRequestURL) == "" {
		return nil, fmt.Errorf("device %s has not reported a ConnectionRequestURL", deviceKey)
	}

	resolvedUser, resolvedPass, source := c.ResolveConnReqCreds(deviceKey, username, password)

	cfg := c.Config()
	var allowed netip.Prefix
	if cfg.Network.AdapterName == config.LoopbackAdapterName {
		allowed = netip.MustParsePrefix("127.0.0.0/8")
	} else {
		bindIP, err := netip.ParseAddr(cfg.EffectiveBindIP())
		if err != nil {
			return nil, fmt.Errorf("invalid local IP: %w", err)
		}
		plen, ok := config.ParseSubnetMask(cfg.Network.SubnetMask)
		if !ok {
			return nil, fmt.Errorf("invalid subnet mask %q", cfg.Network.SubnetMask)
		}
		allowed = netip.PrefixFrom(bindIP, plen).Masked()
	}

	res, err := cwmp.TriggerConnectionRequest(ctx, cwmp.ConnReqOptions{
		URL:           dev.ConnectionRequestURL,
		Username:      resolvedUser,
		Password:      resolvedPass,
		AllowedSubnet: allowed,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		c.cwmpLog.Warn("Connection Request failed", "device", deviceKey, "url", dev.ConnectionRequestURL, "cred_source", source, "error", err)
		return res, err
	}
	c.cwmpLog.Info("Connection Request triggered", "device", deviceKey, "url", dev.ConnectionRequestURL, "cred_source", source, "status", res.StatusCode, "auth", res.AuthUsed)
	return res, nil
}

func (c *Controller) autoSummon(deviceKey, what string) {
	cfg := c.Config()
	if !cfg.ACS.AutoSummon {
		c.Notify(fmt.Sprintf("Queued %s for %s", what, deviceKey))
		return
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok || strings.TrimSpace(dev.ConnectionRequestURL) == "" {
		c.Notify(fmt.Sprintf("Queued %s for %s (no ConnectionRequestURL; runs on next Inform)", what, deviceKey))
		return
	}
	now := time.Now()
	c.mu.Lock()
	if prev, ok := c.lastSummon[deviceKey]; ok && now.Sub(prev) < 3*time.Second {
		c.mu.Unlock()
		c.Notify(fmt.Sprintf("Queued %s for %s", what, deviceKey))
		return
	}
	c.lastSummon[deviceKey] = now
	c.mu.Unlock()

	c.Notify(fmt.Sprintf("Queued %s for %s — summoning CPE...", what, deviceKey))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		res, err := c.TriggerConnectionRequest(ctx, deviceKey, "", "")
		if err != nil {
			c.Notify(fmt.Sprintf("Summon failed for %s (%v) — %s will run on next Inform", deviceKey, err, what))
			return
		}
		c.Notify(fmt.Sprintf("Summoned %s for %s: HTTP %d (%s)", deviceKey, what, res.StatusCode, res.AuthUsed))
	}()
}

// RefreshAdapters re-enumerates Windows network adapters plus the synthetic loopback option.
func (c *Controller) RefreshAdapters() error {
	list, err := c.configurator.Enumerate()
	if err != nil {
		c.netLog.Error("Failed to enumerate network adapters", "error", err)
		return err
	}
	list = append(list, network.LoopbackTestAdapter())
	c.mu.Lock()
	c.adapters = list
	c.mu.Unlock()
	return nil
}

// SaveConfig validates, persists atomically, and updates live logging/DNS settings.
func (c *Controller) SaveConfig(cfg config.Config) error {
	return c.applyConfig(cfg, true)
}

// ApplyRuntimeConfig validates and applies configuration overrides in memory without writing config.json.
func (c *Controller) ApplyRuntimeConfig(cfg config.Config) error {
	return c.applyConfig(cfg, false)
}

func (c *Controller) applyConfig(cfg config.Config, persist bool) error {
	cfg.GUI.UIScale = config.NormalizeUIScale(cfg.GUI.UIScale)
	if err := cfg.Validate(); err != nil {
		return err
	}
	if persist && c.cfgPath != "" {
		if err := config.Save(c.cfgPath, cfg); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.cfg = cfg.Clone()
	dnsSvc := c.dnsSvc
	c.mu.Unlock()

	c.logMgr.SetLevel(logging.ParseLevel(cfg.Logging.Level))
	c.logMgr.SetFileLogging(cfg.Logging.FileLogging, cfg.Logging.LogDir)

	if dnsSvc != nil {
		dnsSvc.SetCatchAll(cfg.DNS.CatchAll)
		dnsSvc.SetForwarding(cfg.DNS.ForwardEnabled, cfg.DNS.UpstreamServer)
		if acsIP, err := netip.ParseAddr(cfg.EffectiveBindIP()); err == nil {
			dnsSvc.UpdateRecords(cfg.DNS.ACSHostname, acsIP, cfg.DNS.DefaultTTL, toDNSRecords(cfg.DNS.Records))
			sd := buildUSPDNSSDConfig(cfg, acsIP, c.activeUSP() != nil)
			dnsSvc.UpdateUSPDNSSD(sd)
		}
	}
	if persist {
		c.appLog.Info("Configuration saved")
	} else {
		c.appLog.Info("Runtime configuration applied (not persisted)")
	}
	return nil
}

// CheckIsolation evaluates the current network adapter and IP configuration.
func (c *Controller) CheckIsolation() network.IsolationReport {
	c.mu.RLock()
	cfg := c.cfg
	adapters := append([]network.Adapter(nil), c.adapters...)
	c.mu.RUnlock()
	requireIP := !cfg.Network.ConfigureAdapter
	return network.CheckIsolation(adapters, cfg.Network.AdapterName, cfg.Network.LocalIP, cfg.Network.SubnetMask, cfg.DHCP.Enabled, requireIP)
}

// StartServices validates configuration, enforces isolation, optionally configures the NIC/firewall,
// and starts ACS, DNS, and DHCP services with automatic rollback on failure.
func (c *Controller) StartServices(ctx context.Context) error {
	if c.ServicesRunning() {
		return errors.New("services are already running")
	}
	cfg := c.Config()
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("configuration invalid: %w", err)
	}
	if err := c.RefreshAdapters(); err != nil {
		return err
	}

	c.mu.RLock()
	adapters := append([]network.Adapter(nil), c.adapters...)
	c.mu.RUnlock()

	isLoopback := cfg.Network.AdapterName == config.LoopbackAdapterName
	var selected network.Adapter
	found := false
	for _, a := range adapters {
		if a.Name == cfg.Network.AdapterName {
			selected = a
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("selected adapter %q not found", cfg.Network.AdapterName)
	}

	// Pre-apply isolation check (allow missing IP if ConfigureAdapter is enabled).
	preRep := network.CheckIsolation(adapters, cfg.Network.AdapterName, cfg.Network.LocalIP, cfg.Network.SubnetMask, cfg.DHCP.Enabled, !cfg.Network.ConfigureAdapter)
	if !preRep.OK {
		return errors.New(strings.Join(preRep.Errors, "; "))
	}

	configuredNIC := false
	addedFirewall := false
	rollback := func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c.stopNetworkServicesLocked(stopCtx)
		if (configuredNIC || addedFirewall) && c.configurator.IsElevated() {
			_ = c.configurator.Restore()
		}
	}

	if !isLoopback && cfg.Network.ConfigureAdapter {
		c.netLog.Info("Configuring isolated static IPv4 on adapter", "adapter", selected.Name, "ip", cfg.Network.LocalIP)
		if err := c.configurator.Apply(selected, cfg.Network.LocalIP, cfg.Network.SubnetMask); err != nil {
			return err
		}
		configuredNIC = true
		_ = c.RefreshAdapters()
		c.mu.RLock()
		adapters = append([]network.Adapter(nil), c.adapters...)
		c.mu.RUnlock()
	}

	// Strict post-apply isolation check (IP must now be present on NIC).
	postRep := network.CheckIsolation(adapters, cfg.Network.AdapterName, cfg.Network.LocalIP, cfg.Network.SubnetMask, cfg.DHCP.Enabled, true)
	if !postRep.OK {
		rollback()
		return errors.New(strings.Join(postRep.Errors, "; "))
	}
	for _, w := range postRep.Warnings {
		c.netLog.Warn(w)
	}
	c.netLog.Info("Provisioning interface selected", "adapter", cfg.Network.AdapterName, "bind_ip", cfg.EffectiveBindIP())

	if !isLoopback && cfg.Network.CreateFirewallRules {
		if err := c.configurator.AddFirewallRules(cfg.Network.LocalIP, cfg.Network.SubnetMask, cfg.DHCP.Enabled, cfg.DNS.Enabled, cfg.DNS.Port, cfg.ACS.Enabled, cfg.ACS.Port); err != nil {
			rollback()
			return err
		}
		addedFirewall = true
		c.netLog.Info("Created temporary MiniACS Windows Firewall rules")
	}

	bindIP, err := netip.ParseAddr(cfg.EffectiveBindIP())
	if err != nil {
		rollback()
		return err
	}
	plen, _ := config.ParseSubnetMask(cfg.Network.SubnetMask)
	subnetPrefix := netip.PrefixFrom(bindIP, plen).Masked()

	var acsSvc *cwmp.Server
	var dnsSvc *dns.Service
	var dhcpSvc *dhcp.Service

	if cfg.ACS.Enabled {
		acsSvc = cwmp.NewServer(cwmp.ServerOptions{
			BindIP:         bindIP,
			Port:           cfg.ACS.Port,
			Path:           cfg.ACS.Path,
			MaxBodyBytes:   cfg.ACS.MaxBodyBytes,
			SessionTimeout: time.Duration(cfg.ACS.SessionTimeoutSec) * time.Second,
			SessionManager: c.sessions,
			FileStore:      c.fileStore,
			HTTPLog:        c.httpLog,
			CWMPLog:        c.cwmpLog,
		})
		if err := acsSvc.Start(ctx); err != nil {
			rollback()
			return fmt.Errorf("start ACS service: %w", err)
		}
	}

	if cfg.DNS.Enabled {
		sd := buildUSPDNSSDConfig(cfg, bindIP, cfg.USP.Enabled)
		dnsSvc = dns.NewService(dns.Options{
			BindIP:         bindIP,
			Port:           cfg.DNS.Port,
			ACSHostname:    cfg.DNS.ACSHostname,
			ACSIP:          bindIP,
			DefaultTTL:     cfg.DNS.DefaultTTL,
			Records:        toDNSRecords(cfg.DNS.Records),
			DiagnosticMode: cfg.DNS.DiagnosticMode,
			RefuseUnknown:  cfg.DNS.RefuseUnknown,
			CatchAll:       cfg.DNS.CatchAll,
			ForwardEnabled: cfg.DNS.ForwardEnabled,
			UpstreamServer: cfg.DNS.UpstreamServer,
			USPDNSSD:       &sd,
			Logger:         c.dnsLog,
		})
		if err := dnsSvc.Start(ctx); err != nil {
			if acsSvc != nil {
				_ = acsSvc.Stop(context.Background())
			}
			rollback()
			return fmt.Errorf("start DNS service: %w", err)
		}
	}

	if cfg.DHCP.Enabled && !isLoopback {
		poolStart, _ := netip.ParseAddr(cfg.DHCP.PoolStart)
		poolEnd, _ := netip.ParseAddr(cfg.DHCP.PoolEnd)
		dhcpSvc = dhcp.NewService(dhcp.Options{
			InterfaceName: cfg.Network.AdapterName,
			BindIP:        bindIP,
			Port:          67,
			PoolStart:     poolStart,
			PoolEnd:       poolEnd,
			HandlerConfig: dhcp.HandlerConfig{
				ServerIP:             bindIP,
				SubnetPrefix:         subnetPrefix,
				SubnetMask:           net.CIDRMask(plen, 32),
				LeaseDuration:        time.Duration(cfg.DHCP.LeaseSeconds) * time.Second,
				DomainName:           cfg.DHCP.DomainName,
				AdvertiseRouter:      cfg.DHCP.AdvertiseRouter,
				ACSDiscovery:         cfg.DHCP.ACSDiscovery,
				ACSDiscoveryAlways:   cfg.DHCP.ACSDiscoveryAlways,
				ACSURL:               cfg.ACSURL(),
				UseDirectedBroadcast: cfg.DHCP.UseDirectedBcast,
				USPDiscovery:         cfg.DHCP.USPDiscovery,
				USPDiscoveryAlways:   cfg.DHCP.USPDiscoveryAlways,
				USPControllerURL:     cfg.USPControllerURL(cfg.DHCP.USPDiscoveryMTP),
				USPControllerEID:     cfg.USP.ControllerEndpointID,
				USPProvisioningCode:  cfg.DHCP.USPProvisioningCode,
			},
			Logger: c.dhcpLog,
		})
		if err := dhcpSvc.Start(ctx); err != nil {
			if dnsSvc != nil {
				_ = dnsSvc.Stop(context.Background())
			}
			if acsSvc != nil {
				_ = acsSvc.Stop(context.Background())
			}
			rollback()
			return fmt.Errorf("start DHCP service: %w", err)
		}
	}

	c.mu.Lock()
	c.acsSvc = acsSvc
	c.dnsSvc = dnsSvc
	c.dhcpSvc = dhcpSvc
	c.mu.Unlock()

	if cfg.USP.Enabled {
		if err := c.StartUSP(ctx); err != nil {
			rollback()
			return fmt.Errorf("start USP controller: %w", err)
		}
	}

	if cfg.PortDetect.AutoStart {
		if err := c.StartPortDetector(ctx); err != nil {
			c.detectLog.Warn("Port detector auto-start failed", "error", err)
		}
	}
	if cfg.LabNet.AutoStart {
		if err := c.StartLabNet(ctx); err != nil {
			c.labnetLog.Warn("WAN & Proxy auto-start failed", "error", err)
		}
	}
	return nil
}

// StopServices gracefully stops DHCP, DNS, and ACS and restores any temporary adapter/firewall changes.
func (c *Controller) StopServices(ctx context.Context) error {
	c.mu.Lock()
	c.stopNetworkServicesLocked(ctx)
	c.mu.Unlock()

	rec, err := c.configurator.PendingRecovery()
	if err == nil && rec != nil {
		if err := c.configurator.Restore(); err != nil {
			c.netLog.Warn("Failed to restore adapter/firewall automatically", "error", err)
			return err
		}
		c.netLog.Info("Original network configuration and firewall rules restored")
		_ = c.RefreshAdapters()
	}
	return nil
}

func (c *Controller) stopNetworkServicesLocked(ctx context.Context) {
	if c.portSvc != nil {
		_ = c.portSvc.Stop(ctx)
	}
	if c.portFirewallActive {
		_ = c.configurator.RemovePortDetectFirewallRule()
		c.portFirewallActive = false
	}
	if c.ntpSvc != nil {
		_ = c.ntpSvc.Stop(ctx)
	}
	if c.icmpSvc != nil {
		_ = c.icmpSvc.Stop(ctx)
	}
	if c.proxySvc != nil {
		_ = c.proxySvc.Stop(ctx)
	}
	if c.labnetFWActive {
		_ = c.configurator.RemoveLabNetFirewallRules()
		c.labnetFWActive = false
	}
	if c.uspSvc != nil {
		_ = c.uspSvc.Stop(ctx)
		c.uspSvc = nil
	}
	if c.uspFWActive {
		_ = c.configurator.RemoveUSPFirewallRules()
		c.uspFWActive = false
	}
	if c.dhcpSvc != nil {
		_ = c.dhcpSvc.Stop(ctx)
		c.dhcpSvc = nil
	}
	if c.dnsSvc != nil {
		_ = c.dnsSvc.Stop(ctx)
		c.dnsSvc = nil
	}
	if c.acsSvc != nil {
		_ = c.acsSvc.Stop(ctx)
		c.acsSvc = nil
	}
}

// StartPortDetector starts the passive raw socket sniffer and/or TCP port-range probes
// bound strictly to MiniACS's effective bind IP.
func (c *Controller) StartPortDetector(ctx context.Context) error {
	c.mu.RLock()
	existing := c.portSvc
	c.mu.RUnlock()
	if existing != nil && existing.Progress().Running {
		return errors.New("port detector is already running")
	}

	cfg := c.Config()
	bindIP, err := netip.ParseAddr(cfg.EffectiveBindIP())
	if err != nil || !bindIP.Is4() {
		return fmt.Errorf("invalid bind IP %q for port detector", cfg.EffectiveBindIP())
	}

	skipProbe := make(map[uint16]bool)
	c.mu.RLock()
	uspSvcCur := c.uspSvc
	c.mu.RUnlock()
	if cfg.ACS.Enabled && cfg.ACS.Port > 0 && cfg.ACS.Port <= 65535 {
		skipProbe[uint16(cfg.ACS.Port)] = true
	}
	if cfg.DNS.Enabled && cfg.DNS.Port > 0 && cfg.DNS.Port <= 65535 {
		skipProbe[uint16(cfg.DNS.Port)] = true
	}
	if uspSvcCur != nil && uspSvcCur.Status().Running {
		if cfg.USP.WSEnabled && cfg.USP.WSPort > 0 && cfg.USP.WSPort <= 65535 {
			skipProbe[uint16(cfg.USP.WSPort)] = true
		}
		if cfg.USP.MQTTEnabled && !cfg.USP.MQTTUseExternal && cfg.USP.MQTTPort > 0 && cfg.USP.MQTTPort <= 65535 {
			skipProbe[uint16(cfg.USP.MQTTPort)] = true
		}
		if cfg.USP.STOMPEnabled && cfg.USP.STOMPPort > 0 && cfg.USP.STOMPPort <= 65535 {
			skipProbe[uint16(cfg.USP.STOMPPort)] = true
		}
	}
	ignoreRaw := map[uint16]bool{67: true, 68: true}
	if cfg.DNS.Enabled && cfg.DNS.Port > 0 && cfg.DNS.Port <= 65535 {
		ignoreRaw[uint16(cfg.DNS.Port)] = true
	}

	var subnetPrefix netip.Prefix
	if cfg.Network.AdapterName == config.LoopbackAdapterName {
		subnetPrefix = netip.MustParsePrefix("127.0.0.0/8")
	} else if plen, ok := config.ParseSubnetMask(cfg.Network.SubnetMask); ok {
		subnetPrefix = netip.PrefixFrom(bindIP, plen).Masked()
	}

	svc := portdetect.NewService(portdetect.Options{
		BindIP:           bindIP,
		SubnetPrefix:     subnetPrefix,
		OnlySubnet:       cfg.PortDetect.OnlySubnet,
		SkipProbePorts:   skipProbe,
		IgnoreRawPorts:   ignoreRaw,
		EnableRaw:        cfg.PortDetect.EnableRaw,
		RawPortFilter:    cfg.PortDetect.RawPortFilter,
		EnableProbe:      cfg.PortDetect.EnableProbe,
		ProbePortSpec:    cfg.PortDetect.ProbePorts,
		RespondHTTPCheck: cfg.PortDetect.RespondHTTPCheck,
		Verbose:          cfg.PortDetect.Verbose,
		LookupRecentDNS: func(srcIP string, window time.Duration) string {
			c.mu.RLock()
			d := c.dnsSvc
			c.mu.RUnlock()
			if d == nil {
				return ""
			}
			queries := d.QueryLog()
			cutoff := time.Now().Add(-window)
			for i := len(queries) - 1; i >= 0; i-- {
				q := queries[i]
				if q.Time.Before(cutoff) {
					break
				}
				qHost := q.Source
				if h, _, splitErr := net.SplitHostPort(qHost); splitErr == nil {
					qHost = h
				}
				if qHost == srcIP && q.Name != "" {
					return q.Name
				}
			}
			return ""
		},
		Logger: c.detectLog,
	})

	fwAdded := false
	if cfg.Network.AdapterName != config.LoopbackAdapterName && cfg.Network.CreateFirewallRules && c.configurator.IsElevated() && cfg.PortDetect.EnableProbe {
		if parsedPorts, pErr := portdetect.ParsePortSpec(cfg.PortDetect.ProbePorts); pErr == nil && len(parsedPorts) > 0 {
			var fwPorts []uint16
			for _, p := range parsedPorts {
				if !skipProbe[p] {
					fwPorts = append(fwPorts, p)
				}
			}
			if compactSpec := portdetect.FormatPortSpec(fwPorts); compactSpec != "" {
				if fwErr := c.configurator.AddPortDetectFirewallRule(cfg.Network.LocalIP, cfg.Network.SubnetMask, compactSpec); fwErr != nil {
					c.detectLog.Warn("Failed to create temporary PortDetect firewall rule", "error", fwErr)
				} else {
					fwAdded = true
					c.detectLog.Info("Created temporary PortDetect firewall rule", "ports", compactSpec)
				}
			}
		}
	}

	if err := svc.Start(ctx); err != nil {
		if fwAdded {
			_ = c.configurator.RemovePortDetectFirewallRule()
		}
		return err
	}
	c.mu.Lock()
	c.portSvc = svc
	c.portFirewallActive = fwAdded
	c.mu.Unlock()

	p := svc.Progress()
	c.Notify(fmt.Sprintf("Port Detector started on %s (Raw: %s | Probes: %d ports)", bindIP, p.RawState, p.ProbeTotal))
	return nil
}

// StopPortDetector stops active port detection while retaining captured entries in memory.
func (c *Controller) StopPortDetector(ctx context.Context) error {
	c.mu.Lock()
	svc := c.portSvc
	fwActive := c.portFirewallActive
	c.portFirewallActive = false
	c.mu.Unlock()
	if svc == nil {
		if fwActive {
			_ = c.configurator.RemovePortDetectFirewallRule()
		}
		return nil
	}
	err := svc.Stop(ctx)
	if fwActive {
		_ = c.configurator.RemovePortDetectFirewallRule()
	}
	if err == nil {
		c.Notify("Port Detector stopped (detected results retained).")
	}
	return err
}

// ClearPortDetections clears recorded port detections and verbose detector logs.
func (c *Controller) ClearPortDetections() {
	c.mu.RLock()
	svc := c.portSvc
	c.mu.RUnlock()
	if svc != nil {
		svc.Clear()
	}
	c.Notify("Cleared Port Detector results.")
}

// SetPortDetectVerbose updates verbose mode in config and on any running Port Detector.
func (c *Controller) SetPortDetectVerbose(v bool) {
	c.mu.RLock()
	svc := c.portSvc
	c.mu.RUnlock()
	if svc != nil {
		svc.SetVerbose(v)
	}
}

// SetPortDetectOnlySubnet updates lab-subnet filtering on any running Port Detector.
func (c *Controller) SetPortDetectOnlySubnet(v bool) {
	c.mu.RLock()
	svc := c.portSvc
	c.mu.RUnlock()
	if svc != nil {
		svc.SetOnlySubnet(v)
	}
}

// SetPortDetectRespondHTTP updates HTTP 200/204 connectivity-check replies on any running Port Detector.
func (c *Controller) SetPortDetectRespondHTTP(v bool) {
	c.mu.RLock()
	svc := c.portSvc
	c.mu.RUnlock()
	if svc != nil {
		svc.SetRespondHTTPCheck(v)
	}
}

// StartLabNet starts enabled WAN simulation services (Local NTP, Npcap ICMP Ping Responder)
// and selective TCP proxy rules strictly on the isolated provisioning interface.
func (c *Controller) StartLabNet(ctx context.Context) error {
	c.mu.RLock()
	ntpCur, icmpCur, proxyCur := c.ntpSvc, c.icmpSvc, c.proxySvc
	adapters := append([]network.Adapter(nil), c.adapters...)
	c.mu.RUnlock()
	if (ntpCur != nil && isNTPRunning(ntpCur)) || (icmpCur != nil && isICMPRunning(icmpCur)) || (proxyCur != nil && isProxyRunning(proxyCur)) {
		return errors.New("WAN & Proxy services are already running")
	}

	cfg := c.Config()
	if !cfg.LabNet.NTPEnabled && !cfg.LabNet.ICMPEnabled && !cfg.LabNet.ProxyEnabled {
		return errors.New("enable at least one service (Local NTP, ICMP Responder, or TCP Proxy)")
	}
	bindIP, err := netip.ParseAddr(cfg.EffectiveBindIP())
	if err != nil || !bindIP.Is4() {
		return fmt.Errorf("invalid bind IP %q", cfg.EffectiveBindIP())
	}
	isLoopback := cfg.Network.AdapterName == config.LoopbackAdapterName

	var subnetPrefix netip.Prefix
	if isLoopback {
		subnetPrefix = netip.MustParsePrefix("127.0.0.0/8")
	} else if plen, ok := config.ParseSubnetMask(cfg.Network.SubnetMask); ok {
		subnetPrefix = netip.PrefixFrom(bindIP, plen).Masked()
	}

	adapterGUID := cfg.Network.AdapterGUID
	for _, a := range adapters {
		if a.Name == cfg.Network.AdapterName {
			if a.GUID != "" {
				adapterGUID = a.GUID
			} else if adapterGUID == "" {
				adapterGUID = a.Name
			}
			break
		}
	}

	skipPorts := map[uint16]bool{}
	c.mu.RLock()
	uspSvcLab := c.uspSvc
	c.mu.RUnlock()
	if cfg.ACS.Enabled && cfg.ACS.Port > 0 && cfg.ACS.Port <= 65535 {
		skipPorts[uint16(cfg.ACS.Port)] = true
	}
	if cfg.DNS.Enabled && cfg.DNS.Port > 0 && cfg.DNS.Port <= 65535 {
		skipPorts[uint16(cfg.DNS.Port)] = true
	}
	if uspSvcLab != nil && uspSvcLab.Status().Running {
		if cfg.USP.WSEnabled && cfg.USP.WSPort > 0 && cfg.USP.WSPort <= 65535 {
			skipPorts[uint16(cfg.USP.WSPort)] = true
		}
		if cfg.USP.MQTTEnabled && !cfg.USP.MQTTUseExternal && cfg.USP.MQTTPort > 0 && cfg.USP.MQTTPort <= 65535 {
			skipPorts[uint16(cfg.USP.MQTTPort)] = true
		}
		if cfg.USP.STOMPEnabled && cfg.USP.STOMPPort > 0 && cfg.USP.STOMPPort <= 65535 {
			skipPorts[uint16(cfg.USP.STOMPPort)] = true
		}
	}

	var proxyRules []labnet.ProxyRule
	var proxyPorts []uint16
	if cfg.LabNet.ProxyEnabled {
		for _, r := range cfg.LabNet.ProxyRules {
			if !r.Enabled || r.ListenPort < 1 || r.ListenPort > 65535 || strings.TrimSpace(r.TargetAddr) == "" {
				continue
			}
			p := uint16(r.ListenPort)
			if skipPorts[p] {
				continue
			}
			proxyRules = append(proxyRules, labnet.ProxyRule{
				ListenPort: p,
				TargetAddr: strings.TrimSpace(r.TargetAddr),
				Enabled:    true,
			})
			proxyPorts = append(proxyPorts, p)
		}
	}

	fwAdded := false
	if !isLoopback && cfg.Network.CreateFirewallRules && c.configurator.IsElevated() {
		ntpPort := 0
		if cfg.LabNet.NTPEnabled {
			ntpPort = cfg.LabNet.NTPPort
		}
		proxySpec := portdetect.FormatPortSpec(proxyPorts)
		if fwErr := c.configurator.AddLabNetFirewallRules(cfg.Network.LocalIP, cfg.Network.SubnetMask, cfg.LabNet.ICMPEnabled, ntpPort, proxySpec); fwErr != nil {
			c.labnetLog.Warn("Failed to add LabNet firewall rules", "error", fwErr)
		} else {
			fwAdded = true
			c.labnetLog.Info("Added scoped LabNet firewall rules", "icmp", cfg.LabNet.ICMPEnabled, "ntp_port", ntpPort, "proxy_ports", proxySpec)
		}
	}

	var ntpSvc *labnet.NTPServer
	var icmpSvc *labnet.ICMPResponder
	var proxySvc *labnet.TCPProxy
	started := 0
	var errs []string

	if cfg.LabNet.NTPEnabled {
		ntpSvc = labnet.NewNTPServer(labnet.NTPOptions{
			BindIP: bindIP,
			Port:   cfg.LabNet.NTPPort,
			Logger: c.labnetLog,
		})
		if sErr := ntpSvc.Start(ctx); sErr != nil {
			errs = append(errs, "NTP: "+sErr.Error())
		} else {
			started++
		}
	}

	if cfg.LabNet.ICMPEnabled {
		icmpSvc = labnet.NewICMPResponder(labnet.ICMPOptions{
			AdapterGUID:  adapterGUID,
			SubnetPrefix: subnetPrefix,
			LocalIP:      bindIP,
			TargetSpec:   cfg.LabNet.ICMPTargets,
			Logger:       c.labnetLog,
		})
		if sErr := icmpSvc.Start(ctx); sErr != nil {
			errs = append(errs, "ICMP: "+sErr.Error())
		} else {
			started++
		}
	}

	if cfg.LabNet.ProxyEnabled {
		proxySvc = labnet.NewTCPProxy(labnet.ProxyOptions{
			BindIP:       bindIP,
			SubnetPrefix: subnetPrefix,
			SkipPorts:    skipPorts,
			Rules:        proxyRules,
			Logger:       c.labnetLog,
		})
		if sErr := proxySvc.Start(ctx); sErr != nil {
			errs = append(errs, "Proxy: "+sErr.Error())
		} else {
			started++
		}
	}

	if started == 0 {
		if fwAdded {
			_ = c.configurator.RemoveLabNetFirewallRules()
		}
		return errors.New(strings.Join(errs, "; "))
	}

	c.mu.Lock()
	c.ntpSvc = ntpSvc
	c.icmpSvc = icmpSvc
	c.proxySvc = proxySvc
	c.labnetFWActive = fwAdded
	c.mu.Unlock()

	if len(errs) > 0 {
		c.Notify("WAN & Proxy partially started (" + strings.Join(errs, "; ") + ")")
	} else {
		c.Notify(fmt.Sprintf("WAN & Proxy started on %s (%d component(s))", bindIP, started))
	}
	return nil
}

// StopLabNet stops NTP, ICMP responder, and TCP proxy services and cleans up temporary firewall rules.
func (c *Controller) StopLabNet(ctx context.Context) error {
	c.mu.Lock()
	ntpSvc, icmpSvc, proxySvc := c.ntpSvc, c.icmpSvc, c.proxySvc
	fwActive := c.labnetFWActive
	c.labnetFWActive = false
	c.mu.Unlock()

	if ntpSvc != nil {
		_ = ntpSvc.Stop(ctx)
	}
	if icmpSvc != nil {
		_ = icmpSvc.Stop(ctx)
	}
	if proxySvc != nil {
		_ = proxySvc.Stop(ctx)
	}
	if fwActive {
		_ = c.configurator.RemoveLabNetFirewallRules()
	}
	c.Notify("WAN & Proxy services stopped.")
	return nil
}

func isNTPRunning(s *labnet.NTPServer) bool {
	r, _, _, _ := s.Status()
	return r
}

func isICMPRunning(s *labnet.ICMPResponder) bool {
	r, _, _, _ := s.Status()
	return r
}

func isProxyRunning(s *labnet.TCPProxy) bool {
	r, _, _, _ := s.Status()
	return r
}

// ApplyDetectedACSPort copies a detected destination port (and optional HTTP path) into ACS config.
func (c *Controller) ApplyDetectedACSPort(port uint16, httpPath string) error {
	if port == 0 {
		return errors.New("detected port must be 1..65535")
	}
	cfg := c.Config()
	cfg.ACS.Port = int(port)
	cleanPath := strings.TrimSpace(httpPath)
	if strings.HasPrefix(cleanPath, "/") {
		if qIdx := strings.IndexByte(cleanPath, '?'); qIdx >= 0 {
			cleanPath = cleanPath[:qIdx]
		}
		if cleanPath != "" {
			cfg.ACS.Path = cleanPath
		}
	}
	if err := c.SaveConfig(cfg); err != nil {
		return err
	}
	c.Notify(fmt.Sprintf("Applied detected ACS port %d (path %s) — restart services on Dashboard to apply.", cfg.ACS.Port, cfg.ACS.Path))
	return nil
}

// ServicesRunning reports whether any of DHCP, DNS, or ACS is currently running.
func (c *Controller) ServicesRunning() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return (c.dhcpSvc != nil && c.dhcpSvc.Status().State == dhcp.StateRunning) ||
		(c.dnsSvc != nil && c.dnsSvc.Status().State == dhcp.StateRunning) ||
		(c.acsSvc != nil && c.acsSvc.Status().State == dhcp.StateRunning) ||
		(c.uspSvc != nil && c.uspSvc.Status().Running)
}

func expDuration(minutes int) time.Duration {
	if minutes < 1 {
		minutes = 1
	}
	return time.Duration(minutes) * time.Minute
}

// QueueReadOnly enqueues a read-only CWMP task (or runs live USP Get/GetSupportedDM) for a device.
func (c *Controller) QueueReadOnly(deviceKey string, kind queue.TaskKind, path string, nextLevel bool) error {
	if dev, ok := c.registry.Get(deviceKey); ok && isUSPDevice(dev) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			uspSvc := c.activeUSP()
			if uspSvc == nil {
				c.Notify("USP Controller is not running")
				return
			}
			target := strings.TrimSpace(path)
			if target == "" {
				target = "Device."
			}
			switch kind {
			case queue.KindGetParameterNames:
				if _, err := uspSvc.GetSupportedDM(ctx, dev.EndpointID, []string{target}, nextLevel); err != nil {
					c.Notify("USP GetSupportedDM failed: " + err.Error())
					return
				}
				c.Notify("USP GetSupportedDM refreshed " + target)
			default:
				if _, err := uspSvc.Get(ctx, dev.EndpointID, []string{target}); err != nil {
					c.Notify("USP Get failed: " + err.Error())
					return
				}
				c.Notify("USP Get refreshed " + target)
			}
		}()
		return nil
	}
	cfg := c.Config()
	now := time.Now()
	task := queue.Task{
		DeviceKey:  deviceKey,
		Kind:       kind,
		ReadOnly:   true,
		ParamPath:  path,
		NextLevel:  nextLevel,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
	}
	if kind == queue.KindGetParameterValues && path != "" {
		task.ParamNames = []string{path}
	}
	res, err := c.queue.Enqueue(task, now)
	if err != nil {
		return err
	}
	c.queueLog.Info("Read-only task queued", "task", res.ID, "device", deviceKey, "kind", string(kind), "path", path)
	c.autoSummon(deviceKey, string(kind))
	return nil
}

// RefreshPath queues read-only discovery/refresh RPCs for an object subtree (GPN+GPV) or leaf parameter (GPV)
// and auto-summons the CPE once.
func (c *Controller) RefreshPath(deviceKey, path string) error {
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return fmt.Errorf("device %q not found", deviceKey)
	}
	path = strings.TrimSpace(path)
	if isUSPDevice(dev) {
		if path == "" {
			path = "Device."
		}
		uspSvc := c.activeUSP()
		if uspSvc == nil {
			return errors.New("USP Controller is not running")
		}
		c.Notify("Refreshing USP path " + path + "...")
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if strings.HasSuffix(path, ".") {
				_, _ = uspSvc.GetSupportedDM(ctx, dev.EndpointID, []string{path}, false)
			}
			vals, err := uspSvc.Get(ctx, dev.EndpointID, []string{path})
			if err != nil {
				c.Notify("USP refresh failed: " + err.Error())
				return
			}
			c.Notify(fmt.Sprintf("USP refreshed %s (%d parameter(s))", path, len(vals)))
		}()
		return nil
	}
	if path == "" {
		path = dev.DataModel.RootPrefix()
	}
	cfg := c.Config()
	now := time.Now()
	exp := now.Add(expDuration(cfg.Queue.ExpirationMinutes))

	if path == "" {
		_, err := c.queue.Enqueue(queue.Task{
			DeviceKey:  deviceKey,
			Kind:       queue.KindGetParameterNames,
			ReadOnly:   true,
			ParamPath:  "",
			NextLevel:  true,
			MaxRetries: cfg.Queue.MaxRetries,
			ExpiresAt:  exp,
		}, now)
		if err != nil && !errors.Is(err, queue.ErrDuplicate) {
			return err
		}
		c.autoSummon(deviceKey, "refresh root")
		return nil
	}

	if strings.HasSuffix(path, ".") {
		_, errGPN := c.queue.Enqueue(queue.Task{
			DeviceKey:  deviceKey,
			Kind:       queue.KindGetParameterNames,
			ReadOnly:   true,
			ParamPath:  path,
			NextLevel:  false,
			MaxRetries: cfg.Queue.MaxRetries,
			ExpiresAt:  exp,
		}, now)
		if errGPN != nil && !errors.Is(errGPN, queue.ErrDuplicate) {
			return errGPN
		}
		_, errGPV := c.queue.Enqueue(queue.Task{
			DeviceKey:  deviceKey,
			Kind:       queue.KindGetParameterValues,
			ReadOnly:   true,
			ParamPath:  path,
			ParamNames: []string{path},
			MaxRetries: cfg.Queue.MaxRetries,
			ExpiresAt:  exp,
		}, now)
		if errGPV != nil && !errors.Is(errGPV, queue.ErrDuplicate) {
			return errGPV
		}
	} else {
		_, errGPV := c.queue.Enqueue(queue.Task{
			DeviceKey:  deviceKey,
			Kind:       queue.KindGetParameterValues,
			ReadOnly:   true,
			ParamPath:  path,
			ParamNames: []string{path},
			MaxRetries: cfg.Queue.MaxRetries,
			ExpiresAt:  exp,
		}, now)
		if errGPV != nil && !errors.Is(errGPV, queue.ErrDuplicate) {
			return errGPV
		}
	}
	c.queueLog.Info("Refresh path queued", "device", deviceKey, "path", path)
	c.autoSummon(deviceKey, "refresh "+path)
	return nil
}

// QueueSetParameterValues enqueues a custom parameter write (SetParameterValues) for an
// authorized device. Strictly gated on ModeProvisioning.
func (c *Controller) QueueSetParameterValues(deviceKey string, params []queue.SetParamItem) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("SetParameterValues is blocked in Monitor mode; switch to Provisioning mode first")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	if len(params) == 0 {
		return queue.Task{}, errors.New("no parameters specified")
	}

	var names []string
	for i := range params {
		params[i].Name = strings.TrimSpace(params[i].Name)
		if params[i].Name == "" || strings.HasSuffix(params[i].Name, ".") {
			return queue.Task{}, fmt.Errorf("invalid leaf parameter name %q", params[i].Name)
		}
		if security.IsSensitiveKey(params[i].Name) && params[i].Value != "" {
			security.RegisterSecret(params[i].Value)
		}
		names = append(names, params[i].Name)
	}

	if isUSPDevice(dev) {
		uspSvc := c.activeUSP()
		if uspSvc == nil {
			return queue.Task{}, errors.New("USP Controller is not running")
		}
		pmap := make(map[string]string, len(params))
		for _, p := range params {
			pmap[p.Name] = p.Value
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := uspSvc.Set(ctx, dev.EndpointID, "", pmap, false); err != nil {
			return queue.Task{}, err
		}
		now := time.Now()
		tk, _ := c.queue.Enqueue(queue.Task{
			DeviceKey: deviceKey,
			Kind:      queue.KindSetParameterValues,
			ReadOnly:  false,
			Approved:  true,
			SetParams: params,
			ExpiresAt: now.Add(5 * time.Minute),
			DedupKey:  queue.ComputeDedupKey(deviceKey, queue.KindSetParameterValues, fmt.Sprintf("usp|%d", now.UnixNano())),
		}, now)
		if tk.ID != "" {
			_ = c.queue.NextDeliverable(deviceKey, config.ModeProvisioning, now)
			c.queue.Complete(tk.ID, fmt.Sprintf("USP Set applied (%d param(s))", len(params)), false, now)
		}
		c.Notify(fmt.Sprintf("USP Set applied on %s (%d param(s))", deviceKey, len(params)))
		return tk, nil
	}

	cfg := c.Config()
	now := time.Now()
	dedupDetail := strings.Join(names, ",") + "|" + fmt.Sprintf("%d", now.UnixNano())
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey:  deviceKey,
		Kind:       queue.KindSetParameterValues,
		ReadOnly:   false,
		Approved:   true,
		SetParams:  params,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeDedupKey(deviceKey, queue.KindSetParameterValues, dedupDetail),
	}, now)
	if err != nil {
		return queue.Task{}, err
	}
	c.queueLog.Info("Custom SetParameterValues queued", "task", t.ID, "device", deviceKey, "params", strings.Join(names, ","))
	c.autoSummon(deviceKey, "SetParameterValues")
	return t, nil
}

// QueueAddObject queues a TR-069 AddObject RPC to create a new multi-instance object child.
func (c *Controller) QueueAddObject(deviceKey, objectPath string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("AddObject is blocked in Monitor mode; switch to Provisioning mode first")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	objectPath = strings.TrimSpace(objectPath)
	if objectPath == "" || !strings.HasSuffix(objectPath, ".") {
		return queue.Task{}, fmt.Errorf("AddObject path must be an object path ending with '.' (got %q)", objectPath)
	}
	if isUSPDevice(dev) {
		uspSvc := c.activeUSP()
		if uspSvc == nil {
			return queue.Task{}, errors.New("USP Controller is not running")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		inst, err := uspSvc.Add(ctx, dev.EndpointID, objectPath, nil)
		if err != nil {
			return queue.Task{}, err
		}
		now := time.Now()
		tk, _ := c.queue.Enqueue(queue.Task{
			DeviceKey: deviceKey,
			Kind:      queue.KindAddObject,
			Approved:  true,
			ParamPath: objectPath,
			ExpiresAt: now.Add(5 * time.Minute),
			DedupKey:  queue.ComputeDedupKey(deviceKey, queue.KindAddObject, fmt.Sprintf("usp|%s|%d", objectPath, now.UnixNano())),
		}, now)
		if tk.ID != "" {
			_ = c.queue.NextDeliverable(deviceKey, config.ModeProvisioning, now)
			c.queue.Complete(tk.ID, "USP Add -> "+inst, false, now)
		}
		c.Notify(fmt.Sprintf("USP Add created instance %s on %s", inst, deviceKey))
		return tk, nil
	}
	cfg := c.Config()
	now := time.Now()
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey:  deviceKey,
		Kind:       queue.KindAddObject,
		ReadOnly:   false,
		Approved:   true,
		ParamPath:  objectPath,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeDedupKey(deviceKey, queue.KindAddObject, fmt.Sprintf("%s|%d", objectPath, now.UnixNano())),
	}, now)
	if err != nil {
		return queue.Task{}, err
	}
	c.queueLog.Info("AddObject queued", "task", t.ID, "device", deviceKey, "object", objectPath)
	c.autoSummon(deviceKey, "AddObject")
	return t, nil
}

// QueueDeleteObject queues a TR-069 DeleteObject RPC to remove an object instance.
func (c *Controller) QueueDeleteObject(deviceKey, objectPath string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("DeleteObject is blocked in Monitor mode; switch to Provisioning mode first")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	objectPath = strings.TrimSpace(objectPath)
	if objectPath == "" || !strings.HasSuffix(objectPath, ".") {
		return queue.Task{}, fmt.Errorf("DeleteObject path must be an instance path ending with '.' (got %q)", objectPath)
	}
	if isUSPDevice(dev) {
		uspSvc := c.activeUSP()
		if uspSvc == nil {
			return queue.Task{}, errors.New("USP Controller is not running")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := uspSvc.Delete(ctx, dev.EndpointID, []string{objectPath}); err != nil {
			return queue.Task{}, err
		}
		now := time.Now()
		tk, _ := c.queue.Enqueue(queue.Task{
			DeviceKey: deviceKey,
			Kind:      queue.KindDeleteObject,
			Approved:  true,
			ParamPath: objectPath,
			ExpiresAt: now.Add(5 * time.Minute),
			DedupKey:  queue.ComputeDedupKey(deviceKey, queue.KindDeleteObject, fmt.Sprintf("usp|%s|%d", objectPath, now.UnixNano())),
		}, now)
		if tk.ID != "" {
			_ = c.queue.NextDeliverable(deviceKey, config.ModeProvisioning, now)
			c.queue.Complete(tk.ID, "USP Delete -> "+objectPath, false, now)
		}
		c.Notify(fmt.Sprintf("USP Delete removed %s on %s", objectPath, deviceKey))
		return tk, nil
	}
	cfg := c.Config()
	now := time.Now()
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey:  deviceKey,
		Kind:       queue.KindDeleteObject,
		ReadOnly:   false,
		Approved:   true,
		ParamPath:  objectPath,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeDedupKey(deviceKey, queue.KindDeleteObject, objectPath),
	}, now)
	if err != nil {
		return queue.Task{}, err
	}
	c.queueLog.Info("DeleteObject queued", "task", t.ID, "device", deviceKey, "object", objectPath)
	c.autoSummon(deviceKey, "DeleteObject")
	return t, nil
}

// QueueReboot queues a TR-069 Reboot RPC for an authorized device.
func (c *Controller) QueueReboot(deviceKey string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("Reboot is blocked in Monitor mode; switch to Provisioning mode first")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	if isUSPDevice(dev) {
		res, err := c.ExecuteUSPOperate(context.Background(), deviceKey, "Device.Reboot()", nil)
		if err != nil {
			return queue.Task{}, err
		}
		return queue.Task{ID: res.CommandKey, DeviceKey: deviceKey, Kind: queue.KindReboot}, nil
	}
	cfg := c.Config()
	now := time.Now()
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey:  deviceKey,
		Kind:       queue.KindReboot,
		ReadOnly:   false,
		Approved:   true,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeDedupKey(deviceKey, queue.KindReboot, fmt.Sprintf("%d", now.UnixNano())),
	}, now)
	if err != nil {
		return queue.Task{}, err
	}
	c.queueLog.Info("Reboot queued", "task", t.ID, "device", deviceKey)
	c.autoSummon(deviceKey, "Reboot")
	return t, nil
}

// QueueFactoryReset queues a TR-069 FactoryReset RPC for an authorized device.
func (c *Controller) QueueFactoryReset(deviceKey string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("FactoryReset is blocked in Monitor mode; switch to Provisioning mode first")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	if isUSPDevice(dev) {
		res, err := c.ExecuteUSPOperate(context.Background(), deviceKey, "Device.FactoryReset()", nil)
		if err != nil {
			return queue.Task{}, err
		}
		return queue.Task{ID: res.CommandKey, DeviceKey: deviceKey, Kind: queue.KindFactoryReset}, nil
	}
	cfg := c.Config()
	now := time.Now()
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey:  deviceKey,
		Kind:       queue.KindFactoryReset,
		ReadOnly:   false,
		Approved:   true,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeDedupKey(deviceKey, queue.KindFactoryReset, fmt.Sprintf("%d", now.UnixNano())),
	}, now)
	if err != nil {
		return queue.Task{}, err
	}
	c.queueLog.Info("FactoryReset queued", "task", t.ID, "device", deviceKey)
	c.autoSummon(deviceKey, "FactoryReset")
	return t, nil
}

// QueueDownload stages localFilePath on the isolated CWMP HTTP listener and queues a Download RPC.
func (c *Controller) QueueDownload(deviceKey, fileType, localFilePath, targetFileName string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("Download is blocked in Monitor mode; switch to Provisioning mode first")
	}
	if _, ok := c.registry.Get(deviceKey); !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	sf, err := c.fileStore.Stage(localFilePath)
	if err != nil {
		return queue.Task{}, err
	}
	if strings.TrimSpace(targetFileName) == "" {
		targetFileName = sf.Filename
	}
	if strings.TrimSpace(fileType) == "" {
		fileType = "1 Firmware Upgrade Image"
	}

	c.mu.RLock()
	acs := c.acsSvc
	cfg := c.cfg
	c.mu.RUnlock()

	hostPort := fmt.Sprintf("%s:%d", cfg.EffectiveBindIP(), cfg.ACS.Port)
	if acs != nil && acs.Status().Addr != "" {
		hostPort = acs.Status().Addr
	}
	dlURL := fmt.Sprintf("http://%s/files/%s/%s", hostPort, sf.Token, url.PathEscape(sf.Filename))

	now := time.Now()
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey: deviceKey,
		Kind:      queue.KindDownload,
		ReadOnly:  false,
		Approved:  true,
		Download: &queue.DownloadSpec{
			FileType:       fileType,
			URL:            dlURL,
			FileSize:       sf.Size,
			TargetFileName: targetFileName,
		},
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeDedupKey(deviceKey, queue.KindDownload, fmt.Sprintf("%s|%d", sf.Token, now.UnixNano())),
	}, now)
	if err != nil {
		return queue.Task{}, err
	}
	c.queueLog.Info("Download queued", "task", t.ID, "device", deviceKey, "file", sf.Filename, "bytes", sf.Size)
	c.autoSummon(deviceKey, "Download")
	return t, nil
}

// DeleteDevice removes deviceKey from the in-memory registry and cancels its pending tasks.
func (c *Controller) DeleteDevice(deviceKey string) error {
	c.queue.CancelDevice(deviceKey, time.Now())
	if !c.registry.Delete(deviceKey) {
		return fmt.Errorf("device %q not found", deviceKey)
	}
	c.appLog.Info("Device removed from registry", "device", deviceKey)
	return nil
}

// ApproveProvision enqueues an explicitly approved provisioning task for deviceKey and profileID.
func (c *Controller) ApproveProvision(deviceKey, profileID string) error {
	if c.Mode() != config.ModeProvisioning {
		return errors.New("provisioning tasks can only be approved in Provisioning mode")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return fmt.Errorf("device %q not found", deviceKey)
	}
	if dev.DataModel == device.ModelUnknown {
		return errors.New("device data model is Unknown; wait for Inform/GPN discovery first")
	}

	cfg := c.Config()
	var prof *config.ProfileConfig
	for i := range cfg.Profiles {
		if cfg.Profiles[i].ID == profileID || cfg.Profiles[i].Name == profileID {
			p := cfg.Profiles[i]
			prof = &p
			break
		}
	}
	if prof == nil {
		return fmt.Errorf("profile %q not found", profileID)
	}

	now := time.Now()
	t, err := c.queue.Enqueue(queue.Task{
		DeviceKey:  deviceKey,
		Kind:       queue.KindProvisionProfile,
		ReadOnly:   false,
		Approved:   true,
		Profile:    prof,
		MaxRetries: cfg.Queue.MaxRetries,
		ExpiresAt:  now.Add(expDuration(cfg.Queue.ExpirationMinutes)),
		DedupKey:   queue.ComputeProfileDedupKey(deviceKey, *prof),
	}, now)
	if err != nil {
		return err
	}

	c.registry.SetProvisionStatus(deviceKey, device.ProvPending, fmt.Sprintf("Approved profile %q queued (%s)", prof.Name, t.ID))
	c.queueLog.Info("Approved task pending", "task", t.ID, "device", deviceKey, "profile", prof.Name)
	c.autoSummon(deviceKey, "provision "+prof.Name)
	return nil
}

// RetryTask re-enqueues a failed, expired, or cancelled task with reset retries and fresh expiry.
func (c *Controller) RetryTask(id string) (queue.Task, error) {
	cfg := c.Config()
	now := time.Now()
	tk, err := c.queue.Retry(id, now, now.Add(expDuration(cfg.Queue.ExpirationMinutes)))
	if err != nil {
		return queue.Task{}, err
	}
	c.queueLog.Info("Task retried", "orig", id, "task", tk.ID, "device", tk.DeviceKey, "kind", string(tk.Kind))
	c.autoSummon(tk.DeviceKey, "retry "+string(tk.Kind))
	return tk, nil
}

// DeviceTasks returns all tasks belonging to deviceKey sorted newest first.
func (c *Controller) DeviceTasks(deviceKey string) []queue.Task {
	all := c.queue.List()
	var out []queue.Task
	for _, tk := range all {
		if tk.DeviceKey == deviceKey {
			out = append(out, tk)
		}
	}
	return out
}

// CancelTask cancels a pending task by ID.
func (c *Controller) CancelTask(id string) error {
	err := c.queue.Cancel(id, time.Now())
	if err == nil {
		c.queueLog.Info("Task cancelled", "task", id)
		c.Notify("Cancelled pending task " + id)
	}
	return err
}

// PendingRecovery returns any leftover network recovery state.
func (c *Controller) PendingRecovery() (*network.RecoveryState, error) {
	return c.configurator.PendingRecovery()
}

// RestoreNetwork invokes recovery restoration and refreshes the adapter list.
func (c *Controller) RestoreNetwork() error {
	if err := c.configurator.Restore(); err != nil {
		return err
	}
	c.netLog.Info("Network configuration restored from recovery state")
	return c.RefreshAdapters()
}

// Snapshot returns a point-in-time read-only view for GUI rendering.
func (c *Controller) Snapshot() DashboardSnapshot {
	c.mu.RLock()
	cfg := c.cfg.Clone()
	mode := c.mode
	reveal := c.revealSensitive
	notice := c.notice
	noticeTime := c.noticeTime
	adapters := append([]network.Adapter(nil), c.adapters...)
	dhcpSvc := c.dhcpSvc
	dnsSvc := c.dnsSvc
	acsSvc := c.acsSvc
	uspSvc := c.uspSvc
	portSvc := c.portSvc
	ntpSvc := c.ntpSvc
	icmpSvc := c.icmpSvc
	proxySvc := c.proxySvc
	c.mu.RUnlock()

	dhcpSt := dhcp.StatusSnapshot{Name: "DHCP", State: dhcp.StateStopped}
	var leases []dhcp.Lease
	if dhcpSvc != nil {
		dhcpSt = dhcpSvc.Status()
		leases = dhcpSvc.Leases()
	}
	dnsSt := dhcp.StatusSnapshot{Name: "DNS", State: dhcp.StateStopped}
	var dnsQueries []dns.QueryLogEntry
	if dnsSvc != nil {
		dnsSt = dnsSvc.Status()
		dnsQueries = dnsSvc.QueryLog()
	}
	acsSt := dhcp.StatusSnapshot{Name: "ACS", State: dhcp.StateStopped}
	if acsSvc != nil {
		acsSt = acsSvc.Status()
	}
	uspSt := usp.StatusSnapshot{
		EndpointID: cfg.USP.ControllerEndpointID,
		TLSEnabled: cfg.USP.TLSEnabled,
	}
	if uspSvc != nil {
		uspSt = uspSvc.Status()
	}
	portProg := portdetect.ProgressSnapshot{
		RawEnabled:       cfg.PortDetect.EnableRaw,
		OnlySubnet:       cfg.PortDetect.OnlySubnet,
		RespondHTTPCheck: cfg.PortDetect.RespondHTTPCheck,
		RawState:         "Stopped",
		ProbeEnabled:     cfg.PortDetect.EnableProbe,
		ProbeState:       "Stopped",
		Verbose:          cfg.PortDetect.Verbose,
	}
	var portDets []portdetect.DetectedEntry
	var portLogs []string
	if portSvc != nil {
		portProg = portSvc.Progress()
		portDets = portSvc.Detections()
		portLogs = portSvc.VerboseLogs()
	}

	lnStatus := LabNetStatus{
		NpcapAvailable: labnet.NpcapAvailable(),
		NTPState:       "Stopped",
		ICMPState:      "Stopped",
		ProxyState:     "Stopped",
	}
	if ntpSvc != nil {
		run, addr, replies, errStr := ntpSvc.Status()
		if run {
			lnStatus.Running = true
			lnStatus.NTPState = "Running (" + addr + ")"
		} else if errStr != "" {
			lnStatus.NTPState = "Error: " + errStr
		}
		lnStatus.NTPReplies = replies
	}
	if icmpSvc != nil {
		run, st, replies, lastTgt := icmpSvc.Status()
		if run {
			lnStatus.Running = true
		}
		lnStatus.ICMPState = st
		lnStatus.ICMPReplies = replies
		lnStatus.ICMPLastTarget = lastTgt
	}
	if proxySvc != nil {
		run, active, conns, st := proxySvc.Status()
		if run {
			lnStatus.Running = true
		}
		lnStatus.ProxyState = st
		lnStatus.ProxyRulesActive = active
		lnStatus.ProxyConns = conns
	}

	rec, _ := c.configurator.PendingRecovery()
	iso := network.CheckIsolation(adapters, cfg.Network.AdapterName, cfg.Network.LocalIP, cfg.Network.SubnetMask, cfg.DHCP.Enabled, !cfg.Network.ConfigureAdapter)

	return DashboardSnapshot{
		Mode:               mode,
		RevealSensitive:    reveal,
		Elevated:           security.IsElevated(),
		Config:             cfg,
		Adapters:           adapters,
		Isolation:          iso,
		DHCPStatus:         dhcpSt,
		DNSStatus:          dnsSt,
		ACSStatus:          acsSt,
		USPStatus:          uspSt,
		PortDetectProgress: portProg,
		PortDetections:     portDets,
		PortDetectLogs:     portLogs,
		LabNet:             lnStatus,
		ActiveSessions:     c.sessions.ActiveCount(),
		Leases:             leases,
		DNSQueries:         dnsQueries,
		Devices:            c.registry.List(),
		Tasks:              c.queue.List(),
		History:            c.history.List(),
		Inspector:          c.inspector.List(),
		PendingRecovery:    rec,
		Notice:             notice,
		NoticeTime:         noticeTime,
	}
}

func toDNSRecords(in []config.DNSRecord) []dns.RecordEntry {
	out := make([]dns.RecordEntry, 0, len(in))
	for _, r := range in {
		addr, err := netip.ParseAddr(strings.TrimSpace(r.IP))
		if err != nil || !addr.Is4() {
			continue
		}
		out = append(out, dns.RecordEntry{
			Hostname: r.Hostname,
			IP:       addr,
			TTL:      r.TTL,
		})
	}
	return out
}

func isUSPDevice(dev device.Device) bool {
	return dev.Protocol != "" && dev.Protocol != device.ProtoCWMP
}

func (c *Controller) activeUSP() *usp.Controller {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.uspSvc != nil && c.uspSvc.Status().Running {
		return c.uspSvc
	}
	return nil
}

// StartUSP starts the TR-369 USP Controller (WebSocket, MQTT, STOMP) strictly on EffectiveBindIP.
func (c *Controller) StartUSP(ctx context.Context) error {
	if act := c.activeUSP(); act != nil {
		return errors.New("USP Controller is already running")
	}
	cfg := c.Config()
	bindIP, err := netip.ParseAddr(cfg.EffectiveBindIP())
	if err != nil || !bindIP.Is4() {
		return fmt.Errorf("invalid bind IP %q for USP Controller", cfg.EffectiveBindIP())
	}

	opts := c.buildUSPOptions(cfg, bindIP)
	svc := usp.NewController(opts)
	isLoopback := cfg.Network.AdapterName == config.LoopbackAdapterName

	fwAdded := false
	if !isLoopback && cfg.Network.CreateFirewallRules && c.configurator.IsElevated() {
		wsPort, mqttPort, stompPort := 0, 0, 0
		if cfg.USP.WSEnabled {
			wsPort = cfg.USP.WSPort
		}
		if cfg.USP.MQTTEnabled && !cfg.USP.MQTTUseExternal {
			mqttPort = cfg.USP.MQTTPort
		}
		if cfg.USP.STOMPEnabled {
			stompPort = cfg.USP.STOMPPort
		}
		if err := c.configurator.AddUSPFirewallRules(cfg.Network.LocalIP, cfg.Network.SubnetMask, wsPort, mqttPort, stompPort); err != nil {
			c.uspLog.Warn("Failed to add USP firewall rules", "error", err)
		} else {
			fwAdded = true
			c.uspLog.Info("Created temporary MiniACS USP firewall rules")
		}
	}

	if err := svc.Start(ctx); err != nil {
		if fwAdded {
			_ = c.configurator.RemoveUSPFirewallRules()
		}
		return err
	}

	c.mu.Lock()
	c.uspSvc = svc
	c.uspFWActive = fwAdded
	dnsSvc := c.dnsSvc
	c.mu.Unlock()
	if dnsSvc != nil {
		dnsSvc.UpdateUSPDNSSD(buildUSPDNSSDConfig(cfg, bindIP, true))
	}
	c.Notify("USP (TR-369) Controller started on " + bindIP.String())
	return nil
}

// StopUSP stops the TR-369 USP Controller and removes any temporary USP firewall rules.
func (c *Controller) StopUSP(ctx context.Context) error {
	c.mu.Lock()
	svc := c.uspSvc
	fwActive := c.uspFWActive
	dnsSvc := c.dnsSvc
	cfg := c.cfg.Clone()
	c.uspSvc = nil
	c.uspFWActive = false
	c.mu.Unlock()
	if svc != nil {
		_ = svc.Stop(ctx)
	}
	if fwActive {
		_ = c.configurator.RemoveUSPFirewallRules()
	}
	if dnsSvc != nil {
		if acsIP, err := netip.ParseAddr(cfg.EffectiveBindIP()); err == nil {
			dnsSvc.UpdateUSPDNSSD(buildUSPDNSSDConfig(cfg, acsIP, false))
		}
	}
	c.Notify("USP (TR-369) Controller stopped.")
	return nil
}

// ExecuteUSPOperate invokes a TR-369 Operate command on a connected USP Agent (Provisioning Mode gated).
func (c *Controller) ExecuteUSPOperate(ctx context.Context, deviceKey, command string, inputArgs map[string]string) (*usp.OperateResultSummary, error) {
	if c.Mode() != config.ModeProvisioning {
		return nil, errors.New("USP Operate is blocked in Monitor mode; switch to Provisioning mode first")
	}
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return nil, fmt.Errorf("device %q not found", deviceKey)
	}
	if !isUSPDevice(dev) {
		return nil, fmt.Errorf("device %s uses %s (USP Operate is only for TR-369 USP Agents)", deviceKey, dev.Protocol)
	}
	uspSvc := c.activeUSP()
	if uspSvc == nil {
		return nil, errors.New("USP Controller is not running")
	}
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, errors.New("USP command path cannot be empty")
	}
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res, err := uspSvc.Operate(tctx, dev.EndpointID, command, inputArgs)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tk, _ := c.queue.Enqueue(queue.Task{
		DeviceKey:   deviceKey,
		Kind:        queue.KindUSPOperate,
		Approved:    true,
		Command:     command,
		CommandArgs: inputArgs,
		ExpiresAt:   now.Add(5 * time.Minute),
		DedupKey:    queue.ComputeDedupKey(deviceKey, queue.KindUSPOperate, fmt.Sprintf("%s|%d", command, now.UnixNano())),
	}, now)
	if tk.ID != "" {
		_ = c.queue.NextDeliverable(deviceKey, config.ModeProvisioning, now)
		c.queue.Complete(tk.ID, "USP Operate "+command, false, now)
	}
	c.Notify("USP Operate executed: " + command)
	return res, nil
}

// RunTR469Check runs interactive TP-469-aligned compliance tests against a connected USP Agent.
func (c *Controller) RunTR469Check(ctx context.Context, deviceKey string) (usp.TR469Report, error) {
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return usp.TR469Report{}, fmt.Errorf("device %q not found", deviceKey)
	}
	if !isUSPDevice(dev) {
		return usp.TR469Report{}, fmt.Errorf("device %s is not a TR-369 USP Agent", deviceKey)
	}
	uspSvc := c.activeUSP()
	if uspSvc == nil {
		return usp.TR469Report{}, errors.New("USP Controller is not running")
	}
	allowWrites := c.Mode() == config.ModeProvisioning
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rep, err := uspSvc.RunTR469Check(tctx, dev.EndpointID, allowWrites)
	if err != nil {
		return rep, err
	}
	c.Notify(fmt.Sprintf("TR-469 Quick Check on %s: %d PASS, %d FAIL, %d SKIP", deviceKey, rep.Passed, rep.Failed, rep.Skipped))
	return rep, nil
}

// ExportUSPLabCA exports the active MiniACS USP Root CA (or custom cert) PEM file to destPath.
func (c *Controller) ExportUSPLabCA(destPath string) error {
	c.mu.RLock()
	svc := c.uspSvc
	cfg := c.cfg.Clone()
	c.mu.RUnlock()
	if svc != nil {
		return svc.ExportCACert(destPath)
	}
	bindIP, _ := netip.ParseAddr(cfg.EffectiveBindIP())
	tmp := usp.NewController(c.buildUSPOptions(cfg, bindIP))
	return tmp.ExportCACert(destPath)
}

func (c *Controller) buildUSPOptions(cfg config.Config, bindIP netip.Addr) usp.Options {
	wsPass, _ := cfg.USP.WSAuthPass()
	mqttPass, _ := cfg.USP.MQTTAuthPass()
	stompPass, _ := cfg.USP.STOMPAuthPass()
	return usp.Options{
		BindIP:                bindIP,
		ControllerEndpointID:  cfg.USP.ControllerEndpointID,
		WSEnabled:             cfg.USP.WSEnabled,
		WSPort:                cfg.USP.WSPort,
		WSPath:                cfg.USP.WSPath,
		WSAuthUser:            cfg.USP.WSAuthUser,
		WSAuthPass:            wsPass,
		MQTTEnabled:           cfg.USP.MQTTEnabled,
		MQTTPort:              cfg.USP.MQTTPort,
		MQTTUseExternal:       cfg.USP.MQTTUseExternal,
		MQTTExternalAddr:      cfg.USP.MQTTExternalAddr,
		MQTTControllerTopic:   cfg.USP.MQTTControllerTopic,
		MQTTAgentTopicPrefix:  cfg.USP.MQTTAgentTopicPrefix,
		MQTTAuthUser:          cfg.USP.MQTTAuthUser,
		MQTTAuthPass:          mqttPass,
		STOMPEnabled:          cfg.USP.STOMPEnabled,
		STOMPPort:             cfg.USP.STOMPPort,
		STOMPControllerDest:   cfg.USP.STOMPControllerDest,
		STOMPAgentDestPrefix:  cfg.USP.STOMPAgentDestPrefix,
		STOMPAuthUser:         cfg.USP.STOMPAuthUser,
		STOMPAuthPass:         stompPass,
		AutoDiscoverOnConnect: cfg.USP.AutoDiscoverOnConnect,
		TLS: usp.TLSOptions{
			Enabled:           cfg.USP.TLSEnabled,
			Mode:              cfg.USP.TLSMode,
			CertPath:          cfg.USP.TLSCertPath,
			KeyPath:           cfg.USP.TLSKeyPath,
			CAPath:            cfg.USP.TLSCAPath,
			RequireClientCert: cfg.USP.TLSRequireClientCert,
			LocalIP:           bindIP.String(),
			Hostnames:         []string{cfg.DNS.ACSHostname},
		},
		Registry:  c.registry,
		Inspector: c.inspector,
		Logger:    c.uspLog,
	}
}

func buildUSPDNSSDConfig(cfg config.Config, acsIP netip.Addr, uspActive bool) dns.USPDNSSDConfig {
	return dns.USPDNSSDConfig{
		Enabled:       cfg.DNS.USPDNSSDEnabled && (cfg.USP.Enabled || uspActive),
		Domain:        cfg.DHCP.DomainName,
		TargetHost:    cfg.DNS.ACSHostname,
		TargetIP:      acsIP,
		ControllerEID: cfg.USP.ControllerEndpointID,
		TTL:           cfg.DNS.DefaultTTL,
		WSEnabled:     cfg.USP.WSEnabled,
		WSPort:        cfg.USP.WSPort,
		WSPath:        cfg.USP.WSPath,
		WSTLS:         cfg.USP.TLSEnabled,
		MQTTEnabled:   cfg.USP.MQTTEnabled && !cfg.USP.MQTTUseExternal,
		MQTTPort:      cfg.USP.MQTTPort,
		MQTTTopic:     cfg.USP.MQTTControllerTopic,
		MQTTTLS:       cfg.USP.TLSEnabled,
		STOMPEnabled:  cfg.USP.STOMPEnabled,
		STOMPPort:     cfg.USP.STOMPPort,
		STOMPDest:     cfg.USP.STOMPControllerDest,
		STOMPTLS:      cfg.USP.TLSEnabled,
	}
}
