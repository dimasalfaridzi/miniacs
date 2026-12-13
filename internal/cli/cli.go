package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/device"
	"miniacs/internal/network"
	"miniacs/internal/queue"
)

// Options configures CLI execution and runtime service overrides.
type Options struct {
	Version      string
	ListAdapters bool
	JSON         bool
	NoPrompt     bool
	Interface    string
	LocalIP      string
	SubnetMask   string
	DHCP         bool
	DNS          bool
	ACS          bool
	USP          bool
	LabNet       bool
	PortDetect   bool
	Mode         string

	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer

	explicit map[string]bool
}

// MarkExplicit records flag names as explicitly provided by the caller (useful in tests).
func (o *Options) MarkExplicit(names ...string) {
	if o.explicit == nil {
		o.explicit = make(map[string]bool)
	}
	for _, n := range names {
		o.explicit[n] = true
	}
}

func (o *Options) isExplicit(name string) bool {
	return o.explicit != nil && o.explicit[name]
}

// RegisterFlags registers MiniACS CLI flags onto fs and returns the bound Options struct.
func RegisterFlags(fs *flag.FlagSet) *Options {
	opts := &Options{}
	fs.BoolVar(&opts.ListAdapters, "list-adapters", false, "List detected network interfaces and exit")
	fs.BoolVar(&opts.JSON, "json", false, "Emit JSON output for CLI status, lists, and query commands")
	fs.BoolVar(&opts.NoPrompt, "no-prompt", false, "Run services headless without an interactive REPL prompt")
	fs.StringVar(&opts.Interface, "iface", "", "Override network interface name (exact, substring, or 'loopback')")
	fs.StringVar(&opts.LocalIP, "ip", "", "Override local IPv4 bind address (e.g. 192.168.77.1)")
	fs.StringVar(&opts.SubnetMask, "mask", "", "Override subnet mask (e.g. 255.255.255.0)")
	fs.BoolVar(&opts.DHCP, "dhcp", false, "Enable or disable the DHCP server (-dhcp / -dhcp=false)")
	fs.BoolVar(&opts.DNS, "dns", false, "Enable or disable the DNS server (-dns / -dns=false)")
	fs.BoolVar(&opts.ACS, "acs", false, "Enable or disable the TR-069 CWMP ACS (-acs / -acs=false)")
	fs.BoolVar(&opts.USP, "usp", false, "Start or disable the TR-369 USP Controller (-usp / -usp=false)")
	fs.BoolVar(&opts.LabNet, "labnet", false, "Start LabNet WAN simulation (NTP/ICMP/TCP Proxy)")
	fs.BoolVar(&opts.PortDetect, "portdetect", false, "Start passive client Port Detector")
	fs.StringVar(&opts.Mode, "mode", "", "Initial operating mode: monitor (default) or provisioning")
	return opts
}

// Run executes MiniACS in CLI / headless mode until cancelled, signalled, or exited via REPL.
func Run(ctx context.Context, ctrl *app.Controller, fs *flag.FlagSet, opts Options) error {
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.ErrOut == nil {
		opts.ErrOut = os.Stderr
	}
	if fs != nil {
		if opts.explicit == nil {
			opts.explicit = make(map[string]bool)
		}
		fs.Visit(func(f *flag.Flag) {
			opts.explicit[f.Name] = true
		})
	}

	if err := ctrl.RefreshAdapters(); err != nil && !opts.ListAdapters {
		fmt.Fprintf(opts.ErrOut, "warning: refresh adapters: %v\n", err)
	}

	if opts.ListAdapters {
		return runListAdapters(ctrl, opts)
	}

	cfg, err := applyStartupOverrides(ctrl, opts)
	if err != nil {
		return err
	}

	switch strings.ToLower(strings.TrimSpace(opts.Mode)) {
	case "", string(config.ModeMonitor):
		ctrl.SetMode(config.ModeMonitor)
	case string(config.ModeProvisioning):
		ctrl.SetMode(config.ModeProvisioning)
	default:
		return fmt.Errorf("invalid -mode %q (want 'monitor' or 'provisioning')", opts.Mode)
	}

	sigCtx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	defer shutdownAll(ctrl)

	if cfg.DHCP.Enabled || cfg.DNS.Enabled || cfg.ACS.Enabled {
		if err := ctrl.StartServices(sigCtx); err != nil {
			return fmt.Errorf("start core services: %w", err)
		}
	}

	wantUSP := cfg.USP.Enabled
	if opts.isExplicit("usp") {
		wantUSP = opts.USP
	}
	if wantUSP {
		if err := ctrl.StartUSP(sigCtx); err != nil {
			if opts.isExplicit("usp") && opts.USP {
				return fmt.Errorf("start USP controller: %w", err)
			}
			fmt.Fprintf(opts.ErrOut, "warning: USP controller did not start: %v\n", err)
		}
	}

	wantPortDetect := cfg.PortDetect.AutoStart
	if opts.isExplicit("portdetect") {
		wantPortDetect = opts.PortDetect
	}
	if wantPortDetect {
		if err := ctrl.StartPortDetector(sigCtx); err != nil {
			if opts.isExplicit("portdetect") && opts.PortDetect {
				return fmt.Errorf("start port detector: %w", err)
			}
			fmt.Fprintf(opts.ErrOut, "warning: Port Detector did not start: %v\n", err)
		}
	}

	wantLabNet := cfg.LabNet.AutoStart
	if opts.isExplicit("labnet") {
		wantLabNet = opts.LabNet
	}
	if wantLabNet {
		if err := ctrl.StartLabNet(sigCtx); err != nil {
			if opts.isExplicit("labnet") && opts.LabNet {
				return fmt.Errorf("start LabNet: %w", err)
			}
			fmt.Fprintf(opts.ErrOut, "warning: LabNet did not start: %v\n", err)
		}
	}

	r := &runner{
		ctrl: ctrl,
		opts: opts,
		json: opts.JSON,
		in:   opts.In,
		out:  opts.Out,
		err:  opts.ErrOut,
	}

	if err := r.printStatus(); err != nil {
		return err
	}

	if opts.NoPrompt {
		if !r.json {
			fmt.Fprintln(r.out, "Headless mode active (-no-prompt). Press Ctrl+C or send SIGTERM to stop.")
		}
		<-sigCtx.Done()
		return nil
	}

	return r.repl(sigCtx)
}

func shutdownAll(ctrl *app.Controller) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = ctrl.StopPortDetector(ctx)
	_ = ctrl.StopLabNet(ctx)
	_ = ctrl.StopUSP(ctx)
	_ = ctrl.StopServices(ctx)
}

func runListAdapters(ctrl *app.Controller, opts Options) error {
	snap := ctrl.Snapshot()
	if opts.JSON {
		payload := struct {
			Platform string            `json:"platform"`
			Arch     string            `json:"arch"`
			Elevated bool              `json:"elevated"`
			Adapters []network.Adapter `json:"adapters"`
		}{
			Platform: runtime.GOOS,
			Arch:     runtime.GOARCH,
			Elevated: snap.Elevated,
			Adapters: snap.Adapters,
		}
		return writeJSON(opts.Out, payload)
	}
	fmt.Fprintf(opts.Out, "MiniACS Adapters (%s/%s, elevated=%v)\n", runtime.GOOS, runtime.GOARCH, snap.Elevated)
	fmt.Fprintf(opts.Out, "%-26s %-10s %-5s %-18s %s\n", "NAME", "TYPE", "UP", "MAC", "IPv4")
	for _, a := range snap.Adapters {
		ips := strings.Join(a.IPv4Strings(), ", ")
		if ips == "" {
			ips = "-"
		}
		mac := a.MAC
		if mac == "" {
			mac = "-"
		}
		fmt.Fprintf(opts.Out, "%-26s %-10s %-5v %-18s %s\n", truncate(a.Name, 26), a.TypeLabel(), a.OperUp, mac, ips)
	}
	return nil
}

func applyStartupOverrides(ctrl *app.Controller, opts Options) (config.Config, error) {
	cfg := ctrl.Config()
	if strings.TrimSpace(opts.Interface) != "" {
		adapters := ctrl.Snapshot().Adapters
		matched, err := resolveAdapter(adapters, opts.Interface)
		if err != nil {
			return cfg, err
		}
		cfg.Network.AdapterName = matched.Name
		cfg.Network.AdapterGUID = matched.GUID
		if matched.Name == config.LoopbackAdapterName {
			if strings.TrimSpace(opts.LocalIP) == "" {
				cfg.Network.LocalIP = "127.0.0.1"
			}
			if strings.TrimSpace(opts.SubnetMask) == "" {
				cfg.Network.SubnetMask = "255.0.0.0"
			}
		}
	}
	if strings.TrimSpace(opts.LocalIP) != "" {
		cfg.Network.LocalIP = strings.TrimSpace(opts.LocalIP)
	}
	if strings.TrimSpace(opts.SubnetMask) != "" {
		cfg.Network.SubnetMask = strings.TrimSpace(opts.SubnetMask)
	}
	if opts.isExplicit("dhcp") {
		cfg.DHCP.Enabled = opts.DHCP
	}
	if opts.isExplicit("dns") {
		cfg.DNS.Enabled = opts.DNS
	}
	if opts.isExplicit("acs") {
		cfg.ACS.Enabled = opts.ACS
	}
	if opts.isExplicit("usp") {
		cfg.USP.Enabled = opts.USP
	}
	if err := ctrl.ApplyRuntimeConfig(cfg); err != nil {
		return cfg, fmt.Errorf("invalid configuration: %w", err)
	}
	return ctrl.Config(), nil
}

func resolveAdapter(adapters []network.Adapter, query string) (network.Adapter, error) {
	q := strings.TrimSpace(query)
	if strings.EqualFold(q, "loopback") {
		for _, a := range adapters {
			if a.Name == config.LoopbackAdapterName {
				return a, nil
			}
		}
		return network.LoopbackTestAdapter(), nil
	}
	for _, a := range adapters {
		if a.Name == q || (a.GUID != "" && a.GUID == q) {
			return a, nil
		}
	}
	var ciMatches []network.Adapter
	for _, a := range adapters {
		if strings.EqualFold(a.Name, q) {
			ciMatches = append(ciMatches, a)
		}
	}
	if len(ciMatches) == 1 {
		return ciMatches[0], nil
	}
	var subMatches []network.Adapter
	ql := strings.ToLower(q)
	for _, a := range adapters {
		if strings.Contains(strings.ToLower(a.Name), ql) || strings.Contains(strings.ToLower(a.Description), ql) {
			subMatches = append(subMatches, a)
		}
	}
	if len(subMatches) == 1 {
		return subMatches[0], nil
	}
	if len(subMatches) > 1 {
		names := make([]string, 0, len(subMatches))
		for _, a := range subMatches {
			names = append(names, a.Name)
		}
		return network.Adapter{}, fmt.Errorf("interface %q matched multiple adapters: %s", query, strings.Join(names, ", "))
	}
	return network.Adapter{}, fmt.Errorf("interface %q not found (run -list-adapters to see available interfaces)", query)
}

type runner struct {
	ctrl *app.Controller
	opts Options
	json bool
	in   io.Reader
	out  io.Writer
	err  io.Writer
}

func (r *runner) repl(ctx context.Context) error {
	if !r.json {
		fmt.Fprintln(r.out, "Type 'help' for commands, 'quit' or Ctrl+D to stop services and exit.")
	}
	lines := make(chan string)
	scanErr := make(chan error, 1)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(r.in)
		sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
		for sc.Scan() {
			lines <- sc.Text()
		}
		scanErr <- sc.Err()
	}()

	for {
		if !r.json {
			fmt.Fprint(r.out, "miniacs> ")
		}
		select {
		case <-ctx.Done():
			fmt.Fprintln(r.out)
			return nil
		case line, ok := <-lines:
			if !ok {
				if err := <-scanErr; err != nil {
					return err
				}
				return nil
			}
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			done, err := r.execLine(ctx, line)
			if err != nil {
				r.printError(err)
			}
			if done {
				return nil
			}
		}
	}
}

func (r *runner) execLine(ctx context.Context, line string) (bool, error) {
	args, err := splitShellArgs(line)
	if err != nil {
		return false, err
	}
	if len(args) == 0 {
		return false, nil
	}
	cmd := strings.ToLower(args[0])
	rest := args[1:]

	switch cmd {
	case "quit", "exit", "q":
		if !r.json {
			fmt.Fprintln(r.out, "Stopping services...")
		}
		return true, nil
	case "help", "?":
		r.printHelp()
		return false, nil
	case "status":
		return false, r.printStatus()
	case "adapters":
		_ = r.ctrl.RefreshAdapters()
		opts := r.opts
		opts.JSON = r.json
		return false, runListAdapters(r.ctrl, opts)
	case "mode":
		return false, r.cmdMode(rest)
	case "reveal":
		return false, r.cmdToggleBool("reveal", rest, r.ctrl.RevealSensitive, r.ctrl.SetRevealSensitive)
	case "json":
		return false, r.cmdToggleBool("json", rest, func() bool { return r.json }, func(v bool) { r.json = v })
	case "save":
		if err := r.ctrl.SaveConfig(r.ctrl.Config()); err != nil {
			return false, err
		}
		r.printMessage("Configuration saved to " + r.ctrl.ConfigPath())
		return false, nil
	case "devices", "devs", "ls":
		return false, r.cmdDevices()
	case "show":
		return false, r.cmdShowDevice(rest)
	case "params":
		return false, r.cmdParams(rest)
	case "refresh":
		return false, r.cmdRefresh(rest)
	case "summon":
		return false, r.cmdSummon(ctx, rest)
	case "set":
		return false, r.cmdSet(rest)
	case "add":
		return false, r.cmdAdd(rest)
	case "del", "delete":
		return false, r.cmdDel(rest)
	case "operate":
		return false, r.cmdOperate(ctx, rest)
	case "tr469":
		return false, r.cmdTR469(ctx, rest)
	case "reboot":
		return false, r.cmdReboot(rest)
	case "factory-reset":
		return false, r.cmdFactoryReset(rest)
	case "leases":
		return false, r.cmdLeases()
	case "dns":
		return false, r.cmdDNS()
	case "ports":
		return false, r.cmdPorts()
	case "logs":
		return false, r.cmdLogs(rest)
	case "usp":
		return false, r.cmdUSP(ctx, rest)
	case "portdetect":
		return false, r.cmdPortDetect(ctx, rest)
	case "labnet":
		return false, r.cmdLabNet(ctx, rest)
	default:
		return false, fmt.Errorf("unknown command %q (type 'help' for available commands)", args[0])
	}
}

func (r *runner) cmdMode(args []string) error {
	if len(args) == 0 {
		if r.json {
			return writeJSON(r.out, map[string]string{"mode": string(r.ctrl.Mode())})
		}
		fmt.Fprintf(r.out, "Current mode: %s\n", r.ctrl.Mode())
		return nil
	}
	target := strings.ToLower(args[0])
	switch target {
	case "monitor":
		r.ctrl.SetMode(config.ModeMonitor)
		r.printMessage("Switched to Monitor mode (read-only).")
		return nil
	case "provisioning", "prov":
		if len(args) < 2 || !strings.EqualFold(args[1], "confirm") {
			return errors.New("switching to Provisioning mode unlocks device writes; run: mode provisioning confirm")
		}
		r.ctrl.SetMode(config.ModeProvisioning)
		r.printMessage("Switched to Provisioning mode (writes unlocked).")
		return nil
	default:
		return errors.New("usage: mode [monitor | provisioning confirm]")
	}
}

func (r *runner) cmdToggleBool(name string, args []string, get func() bool, set func(bool)) error {
	if len(args) == 0 {
		if r.json {
			return writeJSON(r.out, map[string]bool{name: get()})
		}
		fmt.Fprintf(r.out, "%s=%v\n", name, get())
		return nil
	}
	switch strings.ToLower(args[0]) {
	case "on", "true", "1", "yes":
		set(true)
	case "off", "false", "0", "no":
		set(false)
	default:
		return fmt.Errorf("usage: %s [on|off]", name)
	}
	if r.json {
		return writeJSON(r.out, map[string]bool{name: get()})
	}
	fmt.Fprintf(r.out, "%s=%v\n", name, get())
	return nil
}

func (r *runner) resolveDevice(query string) (device.Device, error) {
	devs := r.ctrl.Registry().List()
	q := strings.TrimSpace(query)
	if q == "" {
		return device.Device{}, errors.New("device selector required (use 'devices' to list)")
	}
	for _, d := range devs {
		if d.Key == q || d.SerialNumber == q || (d.EndpointID != "" && d.EndpointID == q) {
			return d, nil
		}
	}
	ql := strings.ToLower(q)
	var matches []device.Device
	for _, d := range devs {
		if strings.Contains(strings.ToLower(d.Key), ql) ||
			strings.Contains(strings.ToLower(d.SerialNumber), ql) ||
			strings.Contains(strings.ToLower(d.EndpointID), ql) {
			matches = append(matches, d)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		keys := make([]string, 0, len(matches))
		for _, m := range matches {
			keys = append(keys, m.Key)
		}
		return device.Device{}, fmt.Errorf("device selector %q is ambiguous (%s)", query, strings.Join(keys, ", "))
	}
	return device.Device{}, fmt.Errorf("device %q not found", query)
}

func (r *runner) cmdDevices() error {
	devs := r.ctrl.Registry().List()
	if r.json {
		return writeJSON(r.out, devs)
	}
	if len(devs) == 0 {
		fmt.Fprintln(r.out, "No devices registered yet.")
		return nil
	}
	fmt.Fprintf(r.out, "%-28s %-10s %-15s %-6s %-7s %-18s %s\n", "KEY", "PROTO", "IP", "ONLINE", "MODEL", "LAST SEEN", "STATUS")
	for _, d := range devs {
		proto := d.Protocol
		if proto == "" {
			proto = device.ProtoCWMP
		}
		fmt.Fprintf(r.out, "%-28s %-10s %-15s %-6v %-7s %-18s %s\n",
			truncate(d.Key, 28),
			truncate(proto, 10),
			truncate(d.IPAddress, 15),
			d.Online,
			string(d.DataModel),
			d.LastSeen.Format("15:04:05"),
			d.ProvisionStatus,
		)
	}
	return nil
}

func (r *runner) cmdShowDevice(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: show <device>")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, dev)
	}
	proto := dev.Protocol
	if proto == "" {
		proto = device.ProtoCWMP
	}
	fmt.Fprintf(r.out, "Device:        %s\n", dev.Key)
	fmt.Fprintf(r.out, "Protocol:      %s (Online=%v)\n", proto, dev.Online)
	if dev.EndpointID != "" {
		fmt.Fprintf(r.out, "EndpointID:    %s\n", dev.EndpointID)
	}
	fmt.Fprintf(r.out, "Vendor/Model:  %s %s (OUI=%s Serial=%s)\n", dev.Manufacturer, dev.ProductClass, dev.OUI, dev.SerialNumber)
	fmt.Fprintf(r.out, "DataModel:     %s\n", dev.DataModel)
	fmt.Fprintf(r.out, "IP Address:    %s\n", dev.IPAddress)
	if dev.ConnectionRequestURL != "" {
		fmt.Fprintf(r.out, "ConnReq URL:   %s\n", dev.ConnectionRequestURL)
	}
	fmt.Fprintf(r.out, "Status:        %s (%s)\n", dev.ProvisionStatus, dev.ProvisionNote)
	fmt.Fprintf(r.out, "Cached Params: %d\n", len(dev.Params))
	return nil
}

type paramView struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Type     string `json:"type"`
	Writable string `json:"writable"`
}

func (r *runner) cmdParams(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: params <device> [filter]")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	filter := ""
	if len(args) > 1 {
		filter = strings.ToLower(args[1])
	}
	reveal := r.ctrl.RevealSensitive()

	names := make([]string, 0, len(dev.Params))
	for k := range dev.Params {
		if filter != "" && !strings.Contains(strings.ToLower(k), filter) {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)

	rows := make([]paramView, 0, len(names))
	for _, n := range names {
		p := dev.Params[n]
		rw := "?"
		if p.Writable != nil {
			if *p.Writable {
				rw = "RW"
			} else {
				rw = "RO"
			}
		}
		rows = append(rows, paramView{
			Name:     n,
			Value:    p.DisplayValue(reveal),
			Type:     p.Type,
			Writable: rw,
		})
	}
	if r.json {
		return writeJSON(r.out, rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(r.out, "No cached parameters matched.")
		return nil
	}
	for _, row := range rows {
		fmt.Fprintf(r.out, "[%2s] %-52s = %s (%s)\n", row.Writable, row.Name, row.Value, row.Type)
	}
	return nil
}

func (r *runner) cmdRefresh(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: refresh <device> [path]")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	path := ""
	if len(args) > 1 {
		path = args[1]
	} else {
		path = dev.DataModel.RootPrefix()
	}
	if err := r.ctrl.RefreshPath(dev.Key, path); err != nil {
		return err
	}
	r.printMessage(fmt.Sprintf("Refresh requested for %s (%s)", dev.Key, path))
	return nil
}

func (r *runner) cmdSummon(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: summon <device> [user] [pass]")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	var user, pass string
	if len(args) > 1 {
		user = args[1]
	}
	if len(args) > 2 {
		pass = args[2]
	}
	res, err := r.ctrl.TriggerConnectionRequest(ctx, dev.Key, user, pass)
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, res)
	}
	fmt.Fprintf(r.out, "Summoned %s: HTTP %d (%s, %s)\n", dev.Key, res.StatusCode, res.AuthUsed, res.Latency.Round(time.Millisecond))
	return nil
}

func (r *runner) requireProvisioningMode(op string) error {
	if r.ctrl.Mode() != config.ModeProvisioning {
		return fmt.Errorf("%s is blocked in Monitor mode; run 'mode provisioning confirm' first", op)
	}
	return nil
}

func (r *runner) cmdSet(args []string) error {
	if err := r.requireProvisioningMode("set"); err != nil {
		return err
	}
	if len(args) < 2 {
		return errors.New("usage: set <device> <path>=<value> [type]  OR  set <device> <path> <value> [type]")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	var path, val, ptype string
	if eq := strings.IndexByte(args[1], '='); eq > 0 {
		path = strings.TrimSpace(args[1][:eq])
		val = args[1][eq+1:]
		if len(args) > 2 {
			ptype = args[2]
		}
	} else {
		if len(args) < 3 {
			return errors.New("usage: set <device> <path> <value> [type]")
		}
		path = strings.TrimSpace(args[1])
		val = args[2]
		if len(args) > 3 {
			ptype = args[3]
		}
	}
	if ptype == "" {
		if cached, ok := dev.Params[path]; ok && cached.Type != "" {
			ptype = cached.Type
		} else {
			ptype = "xsd:string"
		}
	}
	tk, err := r.ctrl.QueueSetParameterValues(dev.Key, []queue.SetParamItem{{
		Name:  path,
		Value: val,
		Type:  ptype,
	}})
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, tk)
	}
	fmt.Fprintf(r.out, "Queued/applied Set on %s: %s (task %s)\n", dev.Key, path, tk.ID)
	return nil
}

func (r *runner) cmdAdd(args []string) error {
	if err := r.requireProvisioningMode("add"); err != nil {
		return err
	}
	if len(args) < 2 {
		return errors.New("usage: add <device> <objectPath.>")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	tk, err := r.ctrl.QueueAddObject(dev.Key, args[1])
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, tk)
	}
	fmt.Fprintf(r.out, "AddObject %s on %s -> task %s\n", args[1], dev.Key, tk.ID)
	return nil
}

func (r *runner) cmdDel(args []string) error {
	if err := r.requireProvisioningMode("del"); err != nil {
		return err
	}
	if len(args) < 2 {
		return errors.New("usage: del <device> <instancePath.>")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	tk, err := r.ctrl.QueueDeleteObject(dev.Key, args[1])
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, tk)
	}
	fmt.Fprintf(r.out, "DeleteObject %s on %s -> task %s\n", args[1], dev.Key, tk.ID)
	return nil
}

func (r *runner) cmdOperate(ctx context.Context, args []string) error {
	if err := r.requireProvisioningMode("operate"); err != nil {
		return err
	}
	if len(args) < 2 {
		return errors.New("usage: operate <device> <command()> [key=value ...]")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	inArgs := make(map[string]string)
	for _, kv := range args[2:] {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return fmt.Errorf("invalid argument %q (expected key=value)", kv)
		}
		inArgs[kv[:eq]] = kv[eq+1:]
	}
	res, err := r.ctrl.ExecuteUSPOperate(ctx, dev.Key, args[1], inArgs)
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, res)
	}
	fmt.Fprintf(r.out, "Operate %s completed (key=%s, async=%s, outputs=%d)\n", res.Command, res.CommandKey, res.AsyncPath, len(res.OutputArgs))
	for k, v := range res.OutputArgs {
		fmt.Fprintf(r.out, "  %s = %s\n", k, v)
	}
	return nil
}

func (r *runner) cmdTR469(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: tr469 <device>")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	rep, err := r.ctrl.RunTR469Check(ctx, dev.Key)
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, rep)
	}
	fmt.Fprintf(r.out, "TR-469 Quick Check (%s via %s): %d PASS, %d FAIL, %d SKIP\n", rep.EndpointID, rep.Protocol, rep.Passed, rep.Failed, rep.Skipped)
	for _, item := range rep.Items {
		fmt.Fprintf(r.out, "  [%-4s] %-16s %s (%s)\n", item.Status, item.ID, item.Name, item.Detail)
	}
	return nil
}

func (r *runner) cmdReboot(args []string) error {
	if err := r.requireProvisioningMode("reboot"); err != nil {
		return err
	}
	if len(args) < 1 {
		return errors.New("usage: reboot <device>")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	tk, err := r.ctrl.QueueReboot(dev.Key)
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, tk)
	}
	fmt.Fprintf(r.out, "Reboot queued/executed for %s (task %s)\n", dev.Key, tk.ID)
	return nil
}

func (r *runner) cmdFactoryReset(args []string) error {
	if err := r.requireProvisioningMode("factory-reset"); err != nil {
		return err
	}
	if len(args) < 2 || !strings.EqualFold(args[1], "confirm") {
		return errors.New("usage: factory-reset <device> confirm")
	}
	dev, err := r.resolveDevice(args[0])
	if err != nil {
		return err
	}
	tk, err := r.ctrl.QueueFactoryReset(dev.Key)
	if err != nil {
		return err
	}
	if r.json {
		return writeJSON(r.out, tk)
	}
	fmt.Fprintf(r.out, "FactoryReset queued/executed for %s (task %s)\n", dev.Key, tk.ID)
	return nil
}

func (r *runner) cmdLeases() error {
	snap := r.ctrl.Snapshot()
	if r.json {
		return writeJSON(r.out, snap.Leases)
	}
	if len(snap.Leases) == 0 {
		fmt.Fprintln(r.out, "No active DHCP leases.")
		return nil
	}
	fmt.Fprintf(r.out, "%-15s %-17s %-20s %s\n", "IP", "MAC", "HOSTNAME", "EXPIRES")
	for _, l := range snap.Leases {
		fmt.Fprintf(r.out, "%-15s %-17s %-20s %s\n", l.IP.String(), l.MAC, truncate(l.Hostname, 20), l.Expires.Format("15:04:05"))
	}
	return nil
}

func (r *runner) cmdDNS() error {
	snap := r.ctrl.Snapshot()
	if r.json {
		return writeJSON(r.out, snap.DNSQueries)
	}
	if len(snap.DNSQueries) == 0 {
		fmt.Fprintln(r.out, "No DNS queries recorded.")
		return nil
	}
	for _, q := range snap.DNSQueries {
		fmt.Fprintf(r.out, "%s %-15s %-6s %-32s -> %s (%s)\n",
			q.Time.Format("15:04:05"), q.Source, q.QType, q.Name, q.Answer, q.RCode)
	}
	return nil
}

func (r *runner) cmdPorts() error {
	snap := r.ctrl.Snapshot()
	if r.json {
		return writeJSON(r.out, map[string]interface{}{
			"progress":   snap.PortDetectProgress,
			"detections": snap.PortDetections,
		})
	}
	p := snap.PortDetectProgress
	fmt.Fprintf(r.out, "PortDetector running=%v bind=%s raw=%s (%d/%d) probe=%s (%d/%d, %d conns)\n",
		p.Running, p.BindIP, p.RawState, p.RawPacketsMatched, p.RawPacketsTotal, p.ProbeState, p.ProbeBound, p.ProbeTotal, p.ProbeConnsTotal)
	for _, d := range snap.PortDetections {
		fmt.Fprintf(r.out, "%s %-15s -> %-15s:%-5d %-4s hits=%-4d src=%-9s dns=%s\n",
			d.LastSeen.Format("15:04:05"), d.SrcIP, d.DstIP, d.Port, d.Proto, d.Hits, d.Source, d.DNSName)
	}
	return nil
}

func (r *runner) cmdLogs(args []string) error {
	limit := 30
	if len(args) > 0 {
		if v, err := strconv.Atoi(args[0]); err == nil && v > 0 {
			limit = v
		}
	}
	entries := r.ctrl.LogManager().Recent(limit)
	if r.json {
		return writeJSON(r.out, entries)
	}
	for _, e := range entries {
		fmt.Fprintln(r.out, e.FormatLine())
	}
	return nil
}

func (r *runner) cmdUSP(ctx context.Context, args []string) error {
	if len(args) == 0 || strings.EqualFold(args[0], "status") {
		snap := r.ctrl.Snapshot().USPStatus
		if r.json {
			return writeJSON(r.out, snap)
		}
		fmt.Fprintf(r.out, "USP running=%v eid=%s ws=%s mqtt=%s stomp=%s tls=%v agents=%d\n",
			snap.Running, snap.EndpointID, snap.WSAddr, snap.MQTTAddr, snap.STOMPAddr, snap.TLSEnabled, len(snap.Agents))
		return nil
	}
	switch strings.ToLower(args[0]) {
	case "start":
		if err := r.ctrl.StartUSP(ctx); err != nil {
			return err
		}
		r.printMessage("USP (TR-369) Controller started.")
		return nil
	case "stop":
		if err := r.ctrl.StopUSP(ctx); err != nil {
			return err
		}
		r.printMessage("USP (TR-369) Controller stopped.")
		return nil
	case "export-ca":
		if len(args) < 2 {
			return errors.New("usage: usp export-ca <path>")
		}
		if err := r.ctrl.ExportUSPLabCA(args[1]); err != nil {
			return err
		}
		r.printMessage("Exported USP CA certificate to " + args[1])
		return nil
	default:
		return errors.New("usage: usp [start|stop|status|export-ca <path>]")
	}
}

func (r *runner) cmdPortDetect(ctx context.Context, args []string) error {
	if len(args) == 0 || strings.EqualFold(args[0], "status") {
		return r.cmdPorts()
	}
	switch strings.ToLower(args[0]) {
	case "start":
		if err := r.ctrl.StartPortDetector(ctx); err != nil {
			return err
		}
		r.printMessage("Port Detector started.")
		return nil
	case "stop":
		if err := r.ctrl.StopPortDetector(ctx); err != nil {
			return err
		}
		r.printMessage("Port Detector stopped.")
		return nil
	case "clear":
		r.ctrl.ClearPortDetections()
		r.printMessage("Cleared port detections.")
		return nil
	default:
		return errors.New("usage: portdetect [start|stop|clear|status]")
	}
}

func (r *runner) cmdLabNet(ctx context.Context, args []string) error {
	if len(args) == 0 || strings.EqualFold(args[0], "status") {
		ln := r.ctrl.Snapshot().LabNet
		if r.json {
			return writeJSON(r.out, ln)
		}
		fmt.Fprintf(r.out, "LabNet running=%v pcap=%v ntp=%s (%d) icmp=%s (%d) proxy=%s (%d rules, %d conns)\n",
			ln.Running, ln.NpcapAvailable, ln.NTPState, ln.NTPReplies, ln.ICMPState, ln.ICMPReplies, ln.ProxyState, ln.ProxyRulesActive, ln.ProxyConns)
		return nil
	}
	switch strings.ToLower(args[0]) {
	case "start":
		if err := r.ctrl.StartLabNet(ctx); err != nil {
			return err
		}
		r.printMessage("LabNet WAN simulation started.")
		return nil
	case "stop":
		if err := r.ctrl.StopLabNet(ctx); err != nil {
			return err
		}
		r.printMessage("LabNet WAN simulation stopped.")
		return nil
	default:
		return errors.New("usage: labnet [start|stop|status]")
	}
}

func (r *runner) printStatus() error {
	snap := r.ctrl.Snapshot()
	if r.json {
		payload := map[string]interface{}{
			"version":          r.opts.Version,
			"platform":         runtime.GOOS + "/" + runtime.GOARCH,
			"mode":             snap.Mode,
			"reveal_sensitive": snap.RevealSensitive,
			"elevated":         snap.Elevated,
			"adapter":          snap.Config.Network.AdapterName,
			"bind_ip":          snap.Config.EffectiveBindIP(),
			"isolation_ok":     snap.Isolation.OK,
			"isolation_msg":    isolationSummary(snap.Isolation),
			"dhcp":             snap.DHCPStatus,
			"dns":              snap.DNSStatus,
			"acs":              snap.ACSStatus,
			"usp":              snap.USPStatus,
			"port_detect":      snap.PortDetectProgress,
			"lab_net":          snap.LabNet,
			"devices_count":    len(snap.Devices),
			"leases_count":     len(snap.Leases),
			"tasks_count":      len(snap.Tasks),
		}
		return writeJSON(r.out, payload)
	}
	ver := r.opts.Version
	if ver == "" {
		ver = "dev"
	}
	fmt.Fprintf(r.out, "MiniACS CLI %s (%s/%s, elevated=%v)\n", ver, runtime.GOOS, runtime.GOARCH, snap.Elevated)
	fmt.Fprintf(r.out, "Mode: %s | Reveal: %v | Interface: %s | Bind IP: %s | Isolation: %v (%s)\n",
		snap.Mode, snap.RevealSensitive, snap.Config.Network.AdapterName, snap.Config.EffectiveBindIP(), snap.Isolation.OK, isolationSummary(snap.Isolation))
	fmt.Fprintf(r.out, "Services: DHCP=%s | DNS=%s | ACS=%s | USP=%v | PortDetect=%v | LabNet=%v\n",
		snap.DHCPStatus.State, snap.DNSStatus.State, snap.ACSStatus.State, snap.USPStatus.Running, snap.PortDetectProgress.Running, snap.LabNet.Running)
	fmt.Fprintf(r.out, "Counts:   Devices=%d | Leases=%d | Tasks=%d | ActiveSessions=%d\n",
		len(snap.Devices), len(snap.Leases), len(snap.Tasks), snap.ActiveSessions)
	return nil
}

func (r *runner) printMessage(msg string) {
	if r.json {
		_ = writeJSON(r.out, map[string]string{"message": msg})
		return
	}
	fmt.Fprintln(r.out, msg)
}

func (r *runner) printError(err error) {
	if r.json {
		_ = writeJSON(r.out, map[string]string{"error": err.Error()})
		return
	}
	fmt.Fprintf(r.err, "error: %v\n", err)
}

func (r *runner) printHelp() {
	help := `MiniACS CLI Commands:
  status                         Show service status, isolation, and counts
  adapters                       List detected network interfaces
  mode [monitor|provisioning confirm]  View or switch operating mode
  reveal [on|off]                Toggle display of redacted secret values
  json [on|off]                  Toggle JSON output format in the REPL
  save                           Persist current config changes to config.json

  devices                        List discovered CWMP CPEs & TR-369 USP Agents
  show <dev>                     Inspect one device (Key, Serial, EndpointID, or prefix)
  params <dev> [filter]          Show cached TR-069/TR-181 parameters
  refresh <dev> [path]           Queue GPN/GPV refresh (default: root data model)
  summon <dev> [user] [pass]     Send CWMP Connection Request to CPE

  set <dev> <path>=<val> [type]  Queue CWMP SPV or live USP Set (Provisioning Mode)
  add <dev> <objectPath.>        Add object instance (Provisioning Mode)
  del <dev> <instancePath.>      Delete object instance (Provisioning Mode)
  operate <dev> <cmd()> [k=v]    Run TR-369 USP Operate command (Provisioning Mode)
  tr469 <dev>                    Run TR-469 Quick Check diagnostics on a USP Agent
  reboot <dev>                   Reboot CPE or USP Agent (Provisioning Mode)
  factory-reset <dev> confirm    Factory reset device (Provisioning Mode)

  leases | dns | ports | logs [N]  View DHCP leases, DNS queries, ports, or logs
  usp [start|stop|status|export-ca <path>]
  portdetect [start|stop|clear|status]
  labnet [start|stop|status]
  quit | exit                    Stop services cleanly and exit`
	if r.json {
		_ = writeJSON(r.out, map[string]string{"help": help})
		return
	}
	fmt.Fprintln(r.out, help)
}

func isolationSummary(rep network.IsolationReport) string {
	if len(rep.Errors) > 0 {
		return strings.Join(rep.Errors, "; ")
	}
	if len(rep.Warnings) > 0 {
		return strings.Join(rep.Warnings, "; ")
	}
	if rep.OK {
		return "OK"
	}
	return "not checked"
}

func writeJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func truncate(s string, max int) string {
	if max <= 3 || len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func splitShellArgs(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	quote := byte(0)

	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			inToken = true
			continue
		}
		if c == ' ' || c == '\t' {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}
