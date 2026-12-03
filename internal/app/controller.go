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
	"miniacs/internal/logging"
	"miniacs/internal/network"
	"miniacs/internal/provision"
	"miniacs/internal/queue"
	"miniacs/internal/security"
)

// DashboardSnapshot holds thread-safe state snapshots rendered by the GUI ticker.
type DashboardSnapshot struct {
	Mode            config.OperatingMode
	RevealSensitive bool
	Elevated        bool
	Config          config.Config
	Adapters        []network.Adapter
	Isolation       network.IsolationReport
	DHCPStatus      dhcp.StatusSnapshot
	DNSStatus       dhcp.StatusSnapshot
	ACSStatus       dhcp.StatusSnapshot
	ActiveSessions  int
	Leases          []dhcp.Lease
	DNSQueries      []dns.QueryLogEntry
	Devices         []device.Device
	Tasks           []queue.Task
	History         []provision.HistoryEntry
	Inspector       []cwmp.InspectorEntry
	PendingRecovery *network.RecoveryState
}

// Controller orchestrates MiniACS configuration, isolated network services, CWMP sessions,
// device registry, task queue, and approved provisioning.
type Controller struct {
	mu              sync.RWMutex
	cfgPath         string
	cfg             config.Config
	mode            config.OperatingMode
	revealSensitive bool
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
	configurator    *network.Configurator
	adapters        []network.Adapter
	registry        *device.Registry
	queue           *queue.Queue
	inspector       *cwmp.Inspector
	fileStore       *cwmp.FileStore
	history         *provision.HistoryStore
	sessions        *cwmp.SessionManager

	dhcpSvc *dhcp.Service
	dnsSvc  *dns.Service
	acsSvc  *cwmp.Server
}

// NewController initializes the application controller with loaded config and services.
func NewController(cfgPath string, cfg config.Config, logMgr *logging.Manager) *Controller {
	c := &Controller{
		cfgPath:      cfgPath,
		cfg:          cfg,
		mode:         config.ModeMonitor,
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
	return c.cfg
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

// TriggerConnectionRequest sends an isolated HTTP Connection Request ("Summon") to deviceKey's
// ConnectionRequestURL. Empty username/password fall back to cached device credentials if present.
func (c *Controller) TriggerConnectionRequest(ctx context.Context, deviceKey, username, password string) (*cwmp.ConnReqResult, error) {
	dev, ok := c.registry.Get(deviceKey)
	if !ok {
		return nil, fmt.Errorf("device %q not found", deviceKey)
	}
	if strings.TrimSpace(dev.ConnectionRequestURL) == "" {
		return nil, fmt.Errorf("device %s has not reported a ConnectionRequestURL", deviceKey)
	}

	if username == "" && password == "" {
		username, password = dev.ConnectionRequestCreds()
	}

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
		Username:      username,
		Password:      password,
		AllowedSubnet: allowed,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		c.cwmpLog.Warn("Connection Request failed", "device", deviceKey, "url", dev.ConnectionRequestURL, "error", err)
		return res, err
	}
	c.cwmpLog.Info("Connection Request triggered", "device", deviceKey, "url", dev.ConnectionRequestURL, "status", res.StatusCode, "auth", res.AuthUsed)
	return res, nil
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
	if err := cfg.Validate(); err != nil {
		return err
	}
	if c.cfgPath != "" {
		if err := config.Save(c.cfgPath, cfg); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.cfg = cfg
	dnsSvc := c.dnsSvc
	c.mu.Unlock()

	c.logMgr.SetLevel(logging.ParseLevel(cfg.Logging.Level))
	c.logMgr.SetFileLogging(cfg.Logging.FileLogging, cfg.Logging.LogDir)

	if dnsSvc != nil {
		if acsIP, err := netip.ParseAddr(cfg.EffectiveBindIP()); err == nil {
			dnsSvc.UpdateRecords(cfg.DNS.ACSHostname, acsIP, cfg.DNS.DefaultTTL, toDNSRecords(cfg.DNS.Records))
		}
	}
	c.appLog.Info("Configuration saved")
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
		dnsSvc = dns.NewService(dns.Options{
			BindIP:         bindIP,
			Port:           cfg.DNS.Port,
			ACSHostname:    cfg.DNS.ACSHostname,
			ACSIP:          bindIP,
			DefaultTTL:     cfg.DNS.DefaultTTL,
			Records:        toDNSRecords(cfg.DNS.Records),
			DiagnosticMode: cfg.DNS.DiagnosticMode,
			RefuseUnknown:  cfg.DNS.RefuseUnknown,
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
			BindIP:    bindIP,
			Port:      67,
			PoolStart: poolStart,
			PoolEnd:   poolEnd,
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

// ServicesRunning reports whether any of DHCP, DNS, or ACS is currently running.
func (c *Controller) ServicesRunning() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return (c.dhcpSvc != nil && c.dhcpSvc.Status().State == dhcp.StateRunning) ||
		(c.dnsSvc != nil && c.dnsSvc.Status().State == dhcp.StateRunning) ||
		(c.acsSvc != nil && c.acsSvc.Status().State == dhcp.StateRunning)
}

func expDuration(minutes int) time.Duration {
	if minutes < 1 {
		minutes = 1
	}
	return time.Duration(minutes) * time.Minute
}

// QueueReadOnly enqueues a read-only CWMP task (GPN, GPV, or GetRPCMethods) for a device.
func (c *Controller) QueueReadOnly(deviceKey string, kind queue.TaskKind, path string, nextLevel bool) error {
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
	return nil
}

// QueueSetParameterValues enqueues a custom parameter write (SetParameterValues) for an
// authorized device. Strictly gated on ModeProvisioning.
func (c *Controller) QueueSetParameterValues(deviceKey string, params []queue.SetParamItem) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("SetParameterValues is blocked in Monitor mode; switch to Provisioning mode first")
	}
	if _, ok := c.registry.Get(deviceKey); !ok {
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
	return t, nil
}

// QueueAddObject queues a TR-069 AddObject RPC to create a new multi-instance object child.
func (c *Controller) QueueAddObject(deviceKey, objectPath string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("AddObject is blocked in Monitor mode; switch to Provisioning mode first")
	}
	if _, ok := c.registry.Get(deviceKey); !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	objectPath = strings.TrimSpace(objectPath)
	if objectPath == "" || !strings.HasSuffix(objectPath, ".") {
		return queue.Task{}, fmt.Errorf("AddObject path must be an object path ending with '.' (got %q)", objectPath)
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
	return t, nil
}

// QueueDeleteObject queues a TR-069 DeleteObject RPC to remove an object instance.
func (c *Controller) QueueDeleteObject(deviceKey, objectPath string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("DeleteObject is blocked in Monitor mode; switch to Provisioning mode first")
	}
	if _, ok := c.registry.Get(deviceKey); !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
	}
	objectPath = strings.TrimSpace(objectPath)
	if objectPath == "" || !strings.HasSuffix(objectPath, ".") {
		return queue.Task{}, fmt.Errorf("DeleteObject path must be an instance path ending with '.' (got %q)", objectPath)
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
	return t, nil
}

// QueueReboot queues a TR-069 Reboot RPC for an authorized device.
func (c *Controller) QueueReboot(deviceKey string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("Reboot is blocked in Monitor mode; switch to Provisioning mode first")
	}
	if _, ok := c.registry.Get(deviceKey); !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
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
	return t, nil
}

// QueueFactoryReset queues a TR-069 FactoryReset RPC for an authorized device.
func (c *Controller) QueueFactoryReset(deviceKey string) (queue.Task, error) {
	if c.Mode() != config.ModeProvisioning {
		return queue.Task{}, errors.New("FactoryReset is blocked in Monitor mode; switch to Provisioning mode first")
	}
	if _, ok := c.registry.Get(deviceKey); !ok {
		return queue.Task{}, fmt.Errorf("device %q not found", deviceKey)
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
	return nil
}

// CancelTask cancels a pending task by ID.
func (c *Controller) CancelTask(id string) error {
	err := c.queue.Cancel(id, time.Now())
	if err == nil {
		c.queueLog.Info("Task cancelled", "task", id)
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
	cfg := c.cfg
	mode := c.mode
	reveal := c.revealSensitive
	adapters := append([]network.Adapter(nil), c.adapters...)
	dhcpSvc := c.dhcpSvc
	dnsSvc := c.dnsSvc
	acsSvc := c.acsSvc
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

	rec, _ := c.configurator.PendingRecovery()
	iso := network.CheckIsolation(adapters, cfg.Network.AdapterName, cfg.Network.LocalIP, cfg.Network.SubnetMask, cfg.DHCP.Enabled, !cfg.Network.ConfigureAdapter)

	return DashboardSnapshot{
		Mode:            mode,
		RevealSensitive: reveal,
		Elevated:        security.IsElevated(),
		Config:          cfg,
		Adapters:        adapters,
		Isolation:       iso,
		DHCPStatus:      dhcpSt,
		DNSStatus:       dnsSt,
		ACSStatus:       acsSt,
		ActiveSessions:  c.sessions.ActiveCount(),
		Leases:          leases,
		DNSQueries:      dnsQueries,
		Devices:         c.registry.List(),
		Tasks:           c.queue.List(),
		History:         c.history.List(),
		Inspector:       c.inspector.List(),
		PendingRecovery: rec,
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
