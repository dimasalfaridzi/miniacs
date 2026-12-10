package network

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"miniacs/internal/config"
)

type fakeCmd struct {
	name string
	args []string
}

type fakeRunner struct {
	cmds []fakeCmd
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	f.cmds = append(f.cmds, fakeCmd{name: name, args: append([]string(nil), args...)})
	return "Ok.", nil
}

func TestCheckIsolation(t *testing.T) {
	labNic := Adapter{
		Index:  10,
		Name:   "Ethernet 2",
		OperUp: true,
		IfType: 6,
		IPv4:   []netip.Prefix{netip.MustParsePrefix("192.168.77.1/24")},
	}
	prodNic := Adapter{
		Index:    11,
		Name:     "Wi-Fi",
		OperUp:   true,
		IfType:   71,
		IPv4:     []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")},
		Gateways: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
	}

	rep := CheckIsolation([]Adapter{labNic, prodNic}, "Ethernet 2", "192.168.77.1", "255.255.255.0", true, true)
	if !rep.OK || len(rep.Errors) != 0 {
		t.Fatalf("expected isolated NIC to pass: %+v", rep)
	}

	// Gateway on selected NIC must fail.
	badNic := labNic
	badNic.Gateways = []netip.Addr{netip.MustParseAddr("192.168.77.254")}
	rep = CheckIsolation([]Adapter{badNic, prodNic}, "Ethernet 2", "192.168.77.1", "255.255.255.0", true, true)
	if rep.OK {
		t.Fatalf("expected gateway on selected NIC to fail isolation")
	}

	// Subnet overlap on another adapter must fail.
	overlap := prodNic
	overlap.IPv4 = []netip.Prefix{netip.MustParsePrefix("192.168.77.99/24")}
	rep = CheckIsolation([]Adapter{labNic, overlap}, "Ethernet 2", "192.168.77.1", "255.255.255.0", true, true)
	if rep.OK {
		t.Fatalf("expected subnet overlap to fail isolation")
	}

	// Loopback test mode refuses DHCP, allows DNS+ACS.
	rep = CheckIsolation(nil, config.LoopbackAdapterName, "192.168.77.1", "255.255.255.0", true, true)
	if rep.OK {
		t.Fatalf("expected loopback with DHCP enabled to fail")
	}
	rep = CheckIsolation(nil, config.LoopbackAdapterName, "192.168.77.1", "255.255.255.0", false, true)
	if !rep.OK {
		t.Fatalf("expected loopback without DHCP to pass: %+v", rep)
	}
}

func TestConfiguratorApplyFirewallAndRestore(t *testing.T) {
	recPath := filepath.Join(t.TempDir(), "recovery.json")
	runner := &fakeRunner{}
	assigned := false

	cfg := &Configurator{
		Runner: runner,
		Enumerate: func() ([]Adapter, error) {
			ips := []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}
			if assigned {
				ips = []netip.Prefix{netip.MustParsePrefix("192.168.77.1/24")}
			}
			return []Adapter{{
				Index:       5,
				Name:        "Ethernet 2",
				GUID:        "{TEST-GUID}",
				DHCPEnabled: true,
				OperUp:      true,
				IPv4:        ips,
			}}, nil
		},
		IsElevated:   func() bool { return true },
		RecoveryPath: recPath,
		PollTimeout:  200 * time.Millisecond,
		PollInterval: 10 * time.Millisecond,
	}

	orig := Adapter{
		Index:       5,
		Name:        "Ethernet 2",
		GUID:        "{TEST-GUID}",
		DHCPEnabled: true,
		OperUp:      true,
		IPv4:        []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")},
	}
	// Simulate netsh assigning the new IP immediately upon invocation.
	wrapped := &callbackRunner{inner: runner, onRun: func(name string, args []string) {
		if len(args) > 5 && args[2] == "set" && args[4] == "name=Ethernet 2" && args[5] == "static" {
			assigned = true
		}
	}}
	cfg.Runner = wrapped

	if err := cfg.Apply(orig, "192.168.77.1", "255.255.255.0"); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if err := cfg.AddFirewallRules("192.168.77.1", "255.255.255.0", true, true, 53, true, 7547); err != nil {
		t.Fatalf("AddFirewallRules failed: %v", err)
	}

	pend, err := cfg.PendingRecovery()
	if err != nil || pend == nil {
		t.Fatalf("expected pending recovery file, got %v %v", pend, err)
	}
	if len(pend.FirewallRules) != 4 {
		t.Fatalf("expected 4 firewall rules recorded, got %v", pend.FirewallRules)
	}

	if err := cfg.Restore(); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	pendAfter, err := cfg.PendingRecovery()
	if err != nil || pendAfter != nil {
		t.Fatalf("expected recovery file removed after Restore, got %v %v", pendAfter, err)
	}

	// Verify restore issued source=dhcp and deleted firewall rules.
	var sawDHCP, sawDel bool
	for _, c := range runner.cmds {
		joined := strings.Join(c.args, " ")
		if strings.Contains(joined, "source=dhcp") {
			sawDHCP = true
		}
		if strings.Contains(joined, "delete rule name=MiniACS-Temp-ACS") {
			sawDel = true
		}
	}
	if !sawDHCP || !sawDel {
		t.Fatalf("missing expected restore commands: dhcp=%v del=%v cmds=%+v", sawDHCP, sawDel, runner.cmds)
	}
}

func TestConfiguratorNeedsAdmin(t *testing.T) {
	cfg := &Configurator{
		Runner:       &fakeRunner{},
		IsElevated:   func() bool { return false },
		RecoveryPath: filepath.Join(t.TempDir(), "recovery.json"),
	}
	if err := cfg.Apply(Adapter{Name: "Ethernet 2"}, "192.168.77.1", "255.255.255.0"); !errors.Is(err, ErrNeedAdmin) {
		t.Fatalf("expected ErrNeedAdmin, got %v", err)
	}
}

func TestConfiguratorPortDetectFirewallLifecycle(t *testing.T) {
	recPath := filepath.Join(t.TempDir(), "recovery.json")
	runner := &fakeRunner{}
	cfg := &Configurator{
		Runner:       runner,
		IsElevated:   func() bool { return true },
		RecoveryPath: recPath,
	}

	if err := cfg.AddPortDetectFirewallRule("192.168.77.1", "255.255.255.0", "80,443,8000-8010"); err != nil {
		t.Fatalf("AddPortDetectFirewallRule: %v", err)
	}
	pend, err := cfg.PendingRecovery()
	if err != nil || pend == nil || len(pend.FirewallRules) != 1 || pend.FirewallRules[0] != PortDetectFirewallRuleName {
		t.Fatalf("expected PortDetectFirewallRule in recovery.json, got %+v err=%v", pend, err)
	}

	var sawAdd bool
	for _, c := range runner.cmds {
		j := strings.Join(c.args, " ")
		if strings.Contains(j, "name=MiniACS-Temp-PortDetect") && strings.Contains(j, "localport=80,443,8000-8010") && strings.Contains(j, "remoteip=192.168.77.0/24") {
			sawAdd = true
		}
	}
	if !sawAdd {
		t.Fatalf("expected scoped PortDetect add rule command, got %+v", runner.cmds)
	}

	if err := cfg.RemovePortDetectFirewallRule(); err != nil {
		t.Fatalf("RemovePortDetectFirewallRule: %v", err)
	}
	if pendAfter, err := cfg.PendingRecovery(); err != nil || pendAfter != nil {
		t.Fatalf("expected empty recovery.json removed after RemovePortDetectFirewallRule, got %+v err=%v", pendAfter, err)
	}
}

func TestConfiguratorLabNetFirewallLifecycle(t *testing.T) {
	recPath := filepath.Join(t.TempDir(), "recovery.json")
	runner := &fakeRunner{}
	cfg := &Configurator{
		Runner:       runner,
		IsElevated:   func() bool { return true },
		RecoveryPath: recPath,
	}

	if err := cfg.AddLabNetFirewallRules("192.168.77.1", "255.255.255.0", true, 123, "8080,8443"); err != nil {
		t.Fatalf("AddLabNetFirewallRules: %v", err)
	}
	pend, err := cfg.PendingRecovery()
	if err != nil || pend == nil || len(pend.FirewallRules) != 3 {
		t.Fatalf("expected 3 LabNet firewall rules in recovery.json, got %+v err=%v", pend, err)
	}

	var sawICMP, sawNTP, sawProxy bool
	for _, c := range runner.cmds {
		j := strings.Join(c.args, " ")
		if strings.Contains(j, "name=MiniACS-Temp-ICMP") && strings.Contains(j, "protocol=icmpv4:8,any") {
			sawICMP = true
		}
		if strings.Contains(j, "name=MiniACS-Temp-NTP") && strings.Contains(j, "localport=123") {
			sawNTP = true
		}
		if strings.Contains(j, "name=MiniACS-Temp-Proxy") && strings.Contains(j, "localport=8080,8443") {
			sawProxy = true
		}
	}
	if !sawICMP || !sawNTP || !sawProxy {
		t.Fatalf("missing expected LabNet rules: icmp=%v ntp=%v proxy=%v", sawICMP, sawNTP, sawProxy)
	}

	if err := cfg.RemoveLabNetFirewallRules(); err != nil {
		t.Fatalf("RemoveLabNetFirewallRules: %v", err)
	}
	if pendAfter, err := cfg.PendingRecovery(); err != nil || pendAfter != nil {
		t.Fatalf("expected recovery.json cleaned up after RemoveLabNetFirewallRules, got %+v err=%v", pendAfter, err)
	}
}

func TestEnumerateAdaptersReadOnly(t *testing.T) {
	adapters, err := EnumerateAdapters()
	if err != nil {
		t.Fatalf("EnumerateAdapters failed: %v", err)
	}
	if len(adapters) == 0 {
		t.Fatalf("expected at least one Windows adapter")
	}
}

type callbackRunner struct {
	inner *fakeRunner
	onRun func(name string, args []string)
}

func (c *callbackRunner) Run(name string, args ...string) (string, error) {
	if c.onRun != nil {
		c.onRun(name, args)
	}
	return c.inner.Run(name, args...)
}
