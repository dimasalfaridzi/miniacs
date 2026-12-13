package network

import (
	"errors"
	"net/netip"
	"path/filepath"
	"runtime"
	"testing"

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

func TestParseLinuxAndDarwinDefaultRoutes(t *testing.T) {
	linuxRoute := "" +
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth0\t004DA8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	lgws := parseLinuxProcRoute(linuxRoute)
	if len(lgws["wlan0"]) != 1 || lgws["wlan0"][0].String() != "192.168.1.1" {
		t.Fatalf("unexpected Linux default gateway parse: %+v", lgws)
	}
	if len(lgws["eth0"]) != 0 {
		t.Fatalf("expected no default gateway on eth0, got %+v", lgws["eth0"])
	}

	darwinOut := "" +
		"Routing tables\n\n" +
		"Internet:\n" +
		"Destination        Gateway            Flags               Netif Expire\n" +
		"default            192.168.1.254      UGScg                 en0\n" +
		"127                127.0.0.1          UCS                   lo0\n" +
		"192.168.77         link#7             UC                    en5\n"
	dgws := parseDarwinNetstatRoutes(darwinOut)
	if len(dgws["en0"]) != 1 || dgws["en0"][0].String() != "192.168.1.254" {
		t.Fatalf("unexpected macOS default gateway parse: %+v", dgws)
	}
	if len(dgws["en5"]) != 0 {
		t.Fatalf("expected no default gateway on en5, got %+v", dgws["en5"])
	}
}

func TestEnumerateAdaptersReadOnly(t *testing.T) {
	adapters, err := EnumerateAdapters()
	if err != nil {
		t.Fatalf("EnumerateAdapters failed: %v", err)
	}
	if runtime.GOOS == "windows" && len(adapters) == 0 {
		t.Fatalf("expected at least one Windows adapter")
	}
}
