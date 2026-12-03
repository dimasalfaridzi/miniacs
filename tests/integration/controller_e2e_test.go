package integration

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/dhcp"
	"miniacs/internal/logging"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func freeDualPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		cand := pc.LocalAddr().(*net.UDPAddr).Port
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
		_ = pc.Close()
		if err == nil {
			_ = ln.Close()
			return cand
		}
	}
	t.Fatal("failed to find free dual UDP+TCP port on 127.0.0.1")
	return 0
}

func TestControllerLoopbackWithExternalCPESim(t *testing.T) {
	acsPort := freeTCPPort(t)
	dnsPort := freeDualPort(t)

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = true
	cfg.DNS.Port = dnsPort
	cfg.ACS.Enabled = true
	cfg.ACS.Port = acsPort

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := app.NewController(filepath.Join(t.TempDir(), "config.json"), cfg, logMgr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := ctrl.StartServices(ctx); err != nil {
		t.Fatalf("Controller StartServices failed: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		if err := ctrl.StopServices(stopCtx); err != nil {
			t.Errorf("StopServices failed: %v", err)
		}
	}()

	snap := ctrl.Snapshot()
	if snap.ACSStatus.State != dhcp.StateRunning || snap.DNSStatus.State != dhcp.StateRunning {
		t.Fatalf("expected ACS & DNS running, got acs=%+v dns=%+v", snap.ACSStatus, snap.DNSStatus)
	}

	// Verify local DNS resolves acs.miniacs.lab -> 127.0.0.1.
	dnsCli := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("acs.miniacs.lab.", mdns.TypeA)
	r, _, err := dnsCli.Exchange(m, snap.DNSStatus.Addr)
	if err != nil || r.Rcode != mdns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("DNS query failed: resp=%+v err=%v", r, err)
	}
	if aRec, ok := r.Answer[0].(*mdns.A); !ok || aRec.A.String() != "127.0.0.1" {
		t.Fatalf("unexpected DNS answer: %+v", r.Answer[0])
	}

	// Build and run external cpesim subprocess against the live Controller ACS.
	simExe := filepath.Join(t.TempDir(), "cpesim.exe")
	repoRoot := filepath.Join("..", "..")
	buildCmd := exec.Command("go", "build", "-o", simExe, "./tests/simulator/cmd/cpesim")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cpesim failed: %v\n%s", err, string(out))
	}

	acsURL := fmt.Sprintf("http://127.0.0.1:%d/", acsPort)
	runCmd := exec.CommandContext(ctx, simExe, "-url", acsURL, "-model", "tr181", "-serial", "E2E-SIM-01")
	out, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cpesim failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "terminated=true") {
		t.Fatalf("unexpected cpesim output: %s", string(out))
	}

	after := ctrl.Snapshot()
	if len(after.Devices) != 1 || after.Devices[0].SerialNumber != "E2E-SIM-01" {
		t.Fatalf("expected E2E-SIM-01 registered in controller, got %+v", after.Devices)
	}
	if len(after.Inspector) < 4 {
		t.Fatalf("expected sanitized SOAP inspector entries, got %d", len(after.Inspector))
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	if err := ctrl.StopServices(stopCtx); err != nil {
		t.Fatalf("StopServices failed: %v", err)
	}
	finalSnap := ctrl.Snapshot()
	if finalSnap.ACSStatus.State != dhcp.StateStopped || finalSnap.DNSStatus.State != dhcp.StateStopped {
		t.Fatalf("expected services stopped, got acs=%s dns=%s", finalSnap.ACSStatus.State, finalSnap.DNSStatus.State)
	}
}
