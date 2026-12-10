package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"miniacs/internal/config"
	"miniacs/internal/security"
)

// ErrNeedAdmin indicates that an interface or firewall modification requires Windows Administrator rights.
var ErrNeedAdmin = errors.New("administrator privileges required for network/firewall changes")

// Runner abstracts external command execution (netsh) for unit testing.
type Runner interface {
	Run(name string, args ...string) (string, error)
}

// ExecRunner invokes OS commands directly.
type ExecRunner struct{}

func (ExecRunner) Run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// RecoveryState captures an adapter's prior IPv4 configuration and temporary firewall rules
// so MiniACS can restore the system after stop or crash recovery.
type RecoveryState struct {
	AdapterIndex        uint32    `json:"adapter_index"`
	AdapterName         string    `json:"adapter_name"`
	AdapterGUID         string    `json:"adapter_guid"`
	OriginalDHCPEnabled bool      `json:"original_dhcp_enabled"`
	OriginalIPv4        []string  `json:"original_ipv4"`
	OriginalGateways    []string  `json:"original_gateways"`
	FirewallRules       []string  `json:"firewall_rules"`
	Timestamp           time.Time `json:"timestamp"`
	PID                 int       `json:"pid"`
}

// Configurator manages isolated adapter IPv4 assignment, temporary firewall rules, and recovery.
type Configurator struct {
	Runner       Runner
	Enumerate    func() ([]Adapter, error)
	IsElevated   func() bool
	RecoveryPath string
	PollTimeout  time.Duration
	PollInterval time.Duration
}

// DefaultRecoveryPath returns %APPDATA%\MiniACS\recovery.json on Windows.
func DefaultRecoveryPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "MiniACS", "recovery.json"), nil
}

// NewConfigurator returns a production Configurator backed by netsh and Windows APIs.
func NewConfigurator() *Configurator {
	recPath, _ := DefaultRecoveryPath()
	return &Configurator{
		Runner:       ExecRunner{},
		Enumerate:    EnumerateAdapters,
		IsElevated:   security.IsElevated,
		RecoveryPath: recPath,
		PollTimeout:  10 * time.Second,
		PollInterval: 300 * time.Millisecond,
	}
}

// PendingRecovery returns any saved recovery state left over from a running or crashed session.
func (c *Configurator) PendingRecovery() (*RecoveryState, error) {
	if c.RecoveryPath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(c.RecoveryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var st RecoveryState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Apply saves recovery state and configures a static IPv4 address (with no default gateway)
// on the selected provisioning adapter.
func (c *Configurator) Apply(adapter Adapter, localIP, mask string) error {
	if adapter.Name == config.LoopbackAdapterName {
		return nil
	}
	if !c.isElevated() {
		return ErrNeedAdmin
	}
	if _, err := netip.ParseAddr(localIP); err != nil {
		return fmt.Errorf("invalid IP %q: %w", localIP, err)
	}
	if _, ok := config.ParseSubnetMask(mask); !ok {
		return fmt.Errorf("invalid mask %q", mask)
	}

	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		st = &RecoveryState{
			AdapterIndex:        adapter.Index,
			AdapterName:         adapter.Name,
			AdapterGUID:         adapter.GUID,
			OriginalDHCPEnabled: adapter.DHCPEnabled,
			OriginalIPv4:        adapter.IPv4Strings(),
			OriginalGateways:    adapter.GatewayStrings(),
			Timestamp:           time.Now().UTC(),
			PID:                 os.Getpid(),
		}
		if err := c.saveRecovery(st); err != nil {
			return err
		}
	}

	out, err := c.Runner.Run("netsh", "interface", "ipv4", "set", "address",
		"name="+adapter.Name, "static", localIP, mask)
	if err != nil {
		return fmt.Errorf("netsh set static address failed (%s): %w", out, err)
	}

	if err := c.waitForIP(adapter.Name, localIP); err != nil {
		return err
	}
	return nil
}

// AddFirewallRules creates narrowly scoped inbound firewall rules for MiniACS services
// bound to localIP and records their names in the recovery file.
func (c *Configurator) AddFirewallRules(localIP, mask string, dhcp bool, dns bool, dnsPort int, acs bool, acsPort int) error {
	if !c.isElevated() {
		return ErrNeedAdmin
	}
	ip, err := netip.ParseAddr(localIP)
	if err != nil {
		return fmt.Errorf("invalid local IP: %w", err)
	}
	plen, ok := config.ParseSubnetMask(mask)
	if !ok {
		return fmt.Errorf("invalid subnet mask %q", mask)
	}
	subnet := netip.PrefixFrom(ip, plen).Masked().String()

	type ruleSpec struct {
		name     string
		proto    string
		port     int
		remoteIP string
	}
	var specs []ruleSpec
	if dhcp {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-DHCP", proto: "UDP", port: 67, remoteIP: "any"})
	}
	if dns {
		specs = append(specs,
			ruleSpec{name: "MiniACS-Temp-DNS-UDP", proto: "UDP", port: dnsPort, remoteIP: subnet},
			ruleSpec{name: "MiniACS-Temp-DNS-TCP", proto: "TCP", port: dnsPort, remoteIP: subnet},
		)
	}
	if acs {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-ACS", proto: "TCP", port: acsPort, remoteIP: subnet})
	}
	if len(specs) == 0 {
		return nil
	}

	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		st = &RecoveryState{
			Timestamp: time.Now().UTC(),
			PID:       os.Getpid(),
		}
	}

	// Clean any stale rules with the same names before adding.
	for _, sp := range specs {
		_, _ = c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+sp.name)
		out, err := c.Runner.Run("netsh", "advfirewall", "firewall", "add", "rule",
			"name="+sp.name,
			"dir=in",
			"action=allow",
			"protocol="+sp.proto,
			"localport="+strconv.Itoa(sp.port),
			"localip="+localIP,
			"remoteip="+sp.remoteIP,
		)
		if err != nil {
			_ = c.RemoveFirewallRules(st.FirewallRules)
			return fmt.Errorf("add firewall rule %s failed (%s): %w", sp.name, out, err)
		}
		if !containsStr(st.FirewallRules, sp.name) {
			st.FirewallRules = append(st.FirewallRules, sp.name)
		}
	}
	return c.saveRecovery(st)
}

// PortDetectFirewallRuleName is the scoped inbound firewall rule used while TCP Port Detector probes run.
const PortDetectFirewallRuleName = "MiniACS-Temp-PortDetect"

// AddPortDetectFirewallRule creates a narrowly scoped inbound TCP firewall rule allowing the
// configured lab subnet to reach localPorts on localIP while Port Detector probes run.
func (c *Configurator) AddPortDetectFirewallRule(localIP, mask, localPorts string) error {
	if !c.isElevated() {
		return ErrNeedAdmin
	}
	ip, err := netip.ParseAddr(localIP)
	if err != nil {
		return fmt.Errorf("invalid local IP: %w", err)
	}
	plen, ok := config.ParseSubnetMask(mask)
	if !ok {
		return fmt.Errorf("invalid subnet mask %q", mask)
	}
	localPorts = strings.TrimSpace(localPorts)
	if localPorts == "" {
		return nil
	}
	subnet := netip.PrefixFrom(ip, plen).Masked().String()

	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		st = &RecoveryState{
			Timestamp: time.Now().UTC(),
			PID:       os.Getpid(),
		}
	}

	_, _ = c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+PortDetectFirewallRuleName)
	out, err := c.Runner.Run("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+PortDetectFirewallRuleName,
		"dir=in",
		"action=allow",
		"protocol=TCP",
		"localport="+localPorts,
		"localip="+localIP,
		"remoteip="+subnet,
	)
	if err != nil {
		return fmt.Errorf("add firewall rule %s failed (%s): %w", PortDetectFirewallRuleName, out, err)
	}
	if !containsStr(st.FirewallRules, PortDetectFirewallRuleName) {
		st.FirewallRules = append(st.FirewallRules, PortDetectFirewallRuleName)
	}
	return c.saveRecovery(st)
}

// RemovePortDetectFirewallRule deletes the temporary Port Detector firewall rule and removes
// its entry from recovery.json (removing recovery.json if nothing else remains pending).
func (c *Configurator) RemovePortDetectFirewallRule() error {
	if !c.isElevated() {
		return nil
	}
	_, _ = c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+PortDetectFirewallRuleName)

	st, err := c.PendingRecovery()
	if err != nil || st == nil {
		return nil
	}
	kept := make([]string, 0, len(st.FirewallRules))
	for _, r := range st.FirewallRules {
		if r != PortDetectFirewallRuleName {
			kept = append(kept, r)
		}
	}
	st.FirewallRules = kept
	if st.AdapterName == "" && len(st.FirewallRules) == 0 {
		if c.RecoveryPath != "" {
			_ = os.Remove(c.RecoveryPath)
		}
		return nil
	}
	return c.saveRecovery(st)
}

var labNetFirewallRuleNames = []string{
	"MiniACS-Temp-ICMP",
	"MiniACS-Temp-NTP",
	"MiniACS-Temp-Proxy",
}

// AddLabNetFirewallRules adds narrowly scoped inbound firewall rules for Lab WAN simulation
// and selective TCP proxy listeners bound strictly to localIP and its isolated subnet.
func (c *Configurator) AddLabNetFirewallRules(localIP, mask string, allowICMP bool, ntpPort int, proxyPorts string) error {
	if !c.isElevated() {
		return ErrNeedAdmin
	}
	ip, err := netip.ParseAddr(localIP)
	if err != nil {
		return fmt.Errorf("invalid local IP: %w", err)
	}
	plen, ok := config.ParseSubnetMask(mask)
	if !ok {
		return fmt.Errorf("invalid subnet mask %q", mask)
	}
	subnet := netip.PrefixFrom(ip, plen).Masked().String()

	type ruleSpec struct {
		name      string
		proto     string
		localPort string
	}
	var specs []ruleSpec
	if allowICMP {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-ICMP", proto: "icmpv4:8,any"})
	}
	if ntpPort > 0 && ntpPort <= 65535 {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-NTP", proto: "UDP", localPort: strconv.Itoa(ntpPort)})
	}
	if strings.TrimSpace(proxyPorts) != "" {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-Proxy", proto: "TCP", localPort: strings.TrimSpace(proxyPorts)})
	}
	if len(specs) == 0 {
		return nil
	}

	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		st = &RecoveryState{
			Timestamp: time.Now().UTC(),
			PID:       os.Getpid(),
		}
	}

	for _, sp := range specs {
		_, _ = c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+sp.name)
		args := []string{
			"advfirewall", "firewall", "add", "rule",
			"name=" + sp.name,
			"dir=in",
			"action=allow",
			"protocol=" + sp.proto,
			"localip=" + localIP,
			"remoteip=" + subnet,
		}
		if sp.localPort != "" {
			args = append(args, "localport="+sp.localPort)
		}
		out, err := c.Runner.Run("netsh", args...)
		if err != nil {
			_ = c.RemoveLabNetFirewallRules()
			return fmt.Errorf("add firewall rule %s failed (%s): %w", sp.name, out, err)
		}
		if !containsStr(st.FirewallRules, sp.name) {
			st.FirewallRules = append(st.FirewallRules, sp.name)
		}
	}
	return c.saveRecovery(st)
}

// RemoveLabNetFirewallRules deletes temporary Lab WAN/Proxy firewall rules and updates recovery.json.
func (c *Configurator) RemoveLabNetFirewallRules() error {
	if !c.isElevated() {
		return nil
	}
	for _, n := range labNetFirewallRuleNames {
		_, _ = c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+n)
	}
	st, err := c.PendingRecovery()
	if err != nil || st == nil {
		return nil
	}
	dropSet := map[string]bool{
		"MiniACS-Temp-ICMP":  true,
		"MiniACS-Temp-NTP":   true,
		"MiniACS-Temp-Proxy": true,
	}
	kept := make([]string, 0, len(st.FirewallRules))
	for _, r := range st.FirewallRules {
		if !dropSet[r] {
			kept = append(kept, r)
		}
	}
	st.FirewallRules = kept
	if st.AdapterName == "" && len(st.FirewallRules) == 0 {
		if c.RecoveryPath != "" {
			_ = os.Remove(c.RecoveryPath)
		}
		return nil
	}
	return c.saveRecovery(st)
}

var uspFirewallRuleNames = []string{
	"MiniACS-Temp-USP-WS",
	"MiniACS-Temp-USP-MQTT",
	"MiniACS-Temp-USP-STOMP",
}

// AddUSPFirewallRules adds narrowly scoped inbound TCP firewall rules for active USP MTP listeners.
func (c *Configurator) AddUSPFirewallRules(localIP, mask string, wsPort, mqttPort, stompPort int) error {
	if !c.isElevated() {
		return ErrNeedAdmin
	}
	ip, err := netip.ParseAddr(localIP)
	if err != nil {
		return fmt.Errorf("invalid local IP: %w", err)
	}
	plen, ok := config.ParseSubnetMask(mask)
	if !ok {
		return fmt.Errorf("invalid subnet mask %q", mask)
	}
	subnet := netip.PrefixFrom(ip, plen).Masked().String()

	type ruleSpec struct {
		name string
		port int
	}
	var specs []ruleSpec
	if wsPort > 0 && wsPort <= 65535 {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-USP-WS", port: wsPort})
	}
	if mqttPort > 0 && mqttPort <= 65535 {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-USP-MQTT", port: mqttPort})
	}
	if stompPort > 0 && stompPort <= 65535 {
		specs = append(specs, ruleSpec{name: "MiniACS-Temp-USP-STOMP", port: stompPort})
	}
	if len(specs) == 0 {
		return nil
	}

	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		st = &RecoveryState{
			Timestamp: time.Now().UTC(),
			PID:       os.Getpid(),
		}
	}

	for _, sp := range specs {
		_, _ = c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+sp.name)
		out, err := c.Runner.Run("netsh", "advfirewall", "firewall", "add", "rule",
			"name="+sp.name,
			"dir=in",
			"action=allow",
			"protocol=TCP",
			"localport="+strconv.Itoa(sp.port),
			"localip="+localIP,
			"remoteip="+subnet,
		)
		if err != nil {
			_ = c.RemoveUSPFirewallRules()
			return fmt.Errorf("add firewall rule %s failed (%s): %w", sp.name, out, err)
		}
		if !containsStr(st.FirewallRules, sp.name) {
			st.FirewallRules = append(st.FirewallRules, sp.name)
		}
	}
	return c.saveRecovery(st)
}

// RemoveUSPFirewallRules deletes temporary USP MTP firewall rules and updates recovery.json.
func (c *Configurator) RemoveUSPFirewallRules() error {
	if !c.isElevated() {
		return nil
	}
	for _, n := range uspFirewallRuleNames {
		_, _ = c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+n)
	}
	st, err := c.PendingRecovery()
	if err != nil || st == nil {
		return nil
	}
	dropSet := map[string]bool{
		"MiniACS-Temp-USP-WS":    true,
		"MiniACS-Temp-USP-MQTT":  true,
		"MiniACS-Temp-USP-STOMP": true,
	}
	kept := make([]string, 0, len(st.FirewallRules))
	for _, r := range st.FirewallRules {
		if !dropSet[r] {
			kept = append(kept, r)
		}
	}
	st.FirewallRules = kept
	if st.AdapterName == "" && len(st.FirewallRules) == 0 {
		if c.RecoveryPath != "" {
			_ = os.Remove(c.RecoveryPath)
		}
		return nil
	}
	return c.saveRecovery(st)
}

// RemoveFirewallRules deletes the named temporary MiniACS firewall rules.
func (c *Configurator) RemoveFirewallRules(names []string) error {
	if len(names) == 0 {
		return nil
	}
	if !c.isElevated() {
		return ErrNeedAdmin
	}
	var errs []string
	for _, n := range names {
		out, err := c.Runner.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+n)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s (%v)", n, out, err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// Restore restores the original IPv4 configuration and deletes temporary firewall rules
// based on the persisted recovery file.
func (c *Configurator) Restore() error {
	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		return nil
	}
	if !c.isElevated() {
		return ErrNeedAdmin
	}

	var errs []string
	if len(st.FirewallRules) > 0 {
		if err := c.RemoveFirewallRules(st.FirewallRules); err != nil {
			errs = append(errs, err.Error())
		}
	}

	if st.AdapterName != "" {
		if st.OriginalDHCPEnabled {
			out, err := c.Runner.Run("netsh", "interface", "ipv4", "set", "address",
				"name="+st.AdapterName, "source=dhcp")
			if err != nil {
				errs = append(errs, fmt.Sprintf("restore dhcp (%s): %v", out, err))
			}
		} else if len(st.OriginalIPv4) > 0 {
			for idx, cidr := range st.OriginalIPv4 {
				p, err := netip.ParsePrefix(cidr)
				if err != nil {
					errs = append(errs, fmt.Sprintf("parse saved prefix %q: %v", cidr, err))
					continue
				}
				mask := prefixToMaskString(p.Bits())
				if idx == 0 {
					args := []string{"interface", "ipv4", "set", "address", "name=" + st.AdapterName, "static", p.Addr().String(), mask}
					if len(st.OriginalGateways) > 0 {
						args = append(args, st.OriginalGateways[0])
					}
					out, err := c.Runner.Run("netsh", args...)
					if err != nil {
						errs = append(errs, fmt.Sprintf("restore static (%s): %v", out, err))
					}
				} else {
					out, err := c.Runner.Run("netsh", "interface", "ipv4", "add", "address",
						"name="+st.AdapterName, p.Addr().String(), mask)
					if err != nil {
						errs = append(errs, fmt.Sprintf("restore extra static (%s): %v", out, err))
					}
				}
			}
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	if c.RecoveryPath != "" {
		if err := os.Remove(c.RecoveryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove recovery file: %w", err)
		}
	}
	return nil
}

func (c *Configurator) isElevated() bool {
	if c.IsElevated == nil {
		return false
	}
	return c.IsElevated()
}

func (c *Configurator) waitForIP(adapterName, localIP string) error {
	if c.Enumerate == nil {
		return nil
	}
	target, err := netip.ParseAddr(localIP)
	if err != nil {
		return err
	}
	timeout := c.PollTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	interval := c.PollInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		adapters, err := c.Enumerate()
		if err == nil {
			for _, a := range adapters {
				if a.Name == adapterName {
					for _, p := range a.IPv4 {
						if p.Addr() == target {
							return nil
						}
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s to appear on %q", localIP, adapterName)
		}
		time.Sleep(interval)
	}
}

func (c *Configurator) saveRecovery(st *RecoveryState) error {
	if c.RecoveryPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.RecoveryPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.RecoveryPath), "recovery-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, c.RecoveryPath)
}

func prefixToMaskString(bits int) string {
	var m uint32
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", (m>>24)&0xFF, (m>>16)&0xFF, (m>>8)&0xFF, m&0xFF)
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
