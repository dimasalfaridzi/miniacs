package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/device"
	"miniacs/internal/logging"
	"miniacs/internal/queue"
	"miniacs/tests/uspsim"
)

func freeLoopbackTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func freeLoopbackDualPort(t *testing.T) int {
	t.Helper()
	for cand := 16500; cand < 16900; cand++ {
		addr := fmt.Sprintf("127.0.0.1:%d", cand)
		pc, e1 := net.ListenPacket("udp4", addr)
		if e1 != nil {
			continue
		}
		ln, e2 := net.Listen("tcp4", addr)
		_ = pc.Close()
		if e2 == nil {
			_ = ln.Close()
			return cand
		}
	}
	t.Fatal("failed to find free dual UDP+TCP port on 127.0.0.1")
	return 0
}

func TestAppControllerUSPEndToEndAllMTPs(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = true
	cfg.DNS.Port = freeLoopbackDualPort(t)
	cfg.DNS.USPDNSSDEnabled = true
	cfg.ACS.Enabled = true
	cfg.ACS.Port = freeLoopbackTCPPort(t)

	cfg.USP.Enabled = true
	cfg.USP.ControllerEndpointID = "proto::miniacs-controller"
	cfg.USP.WSEnabled = true
	cfg.USP.WSPort = freeLoopbackTCPPort(t)
	cfg.USP.WSPath = "/usp"
	cfg.USP.MQTTEnabled = true
	cfg.USP.MQTTPort = freeLoopbackTCPPort(t)
	cfg.USP.STOMPEnabled = true
	cfg.USP.STOMPPort = freeLoopbackTCPPort(t)
	cfg.USP.TLSEnabled = false
	cfg.USP.AutoDiscoverOnConnect = true

	ctrl := app.NewController(cfgPath, cfg, logMgr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := ctrl.StartServices(ctx); err != nil {
		t.Fatalf("StartServices: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = ctrl.StopServices(stopCtx)
	}()

	// 1. Verify DNS-SD SRV + PTR resolution for _usp-ctr-ws._tcp over live UDP DNS.
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", cfg.DNS.Port)
	dnsCli := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	qPTR := new(mdns.Msg)
	qPTR.SetQuestion("_usp-ctr-ws._tcp.miniacs.lab.", mdns.TypePTR)
	rPTR, _, err := dnsCli.Exchange(qPTR, dnsAddr)
	if err != nil || len(rPTR.Answer) != 1 || len(rPTR.Extra) < 2 {
		t.Fatalf("DNS-SD PTR _usp-ctr-ws failed: r=%+v err=%v", rPTR, err)
	}

	// 2. Connect WS, MQTT 5.0, MQTT 3.1.1, and STOMP 1.2 simulated USP Agents.
	simWS := uspsim.NewAgent("os::10E840-INTWS", cfg.USP.ControllerEndpointID)
	defer simWS.Close()
	if err := simWS.ConnectWS(ctx, fmt.Sprintf("127.0.0.1:%d", cfg.USP.WSPort), "/usp", "", "", nil); err != nil {
		t.Fatalf("WS agent connect: %v", err)
	}

	simMQ5 := uspsim.NewAgent("os::10E840-INTMQ5", cfg.USP.ControllerEndpointID)
	defer simMQ5.Close()
	if err := simMQ5.ConnectMQTT(ctx, fmt.Sprintf("127.0.0.1:%d", cfg.USP.MQTTPort), cfg.USP.MQTTControllerTopic, "usp/agent/mq5", "", "", 5, nil); err != nil {
		t.Fatalf("MQTT 5 agent connect: %v", err)
	}

	simMQ3 := uspsim.NewAgent("os::10E840-INTMQ3", cfg.USP.ControllerEndpointID)
	defer simMQ3.Close()
	if err := simMQ3.ConnectMQTT(ctx, fmt.Sprintf("127.0.0.1:%d", cfg.USP.MQTTPort), cfg.USP.MQTTControllerTopic, "usp/agent/mq3", "", "", 4, nil); err != nil {
		t.Fatalf("MQTT 3.1.1 agent connect: %v", err)
	}

	simST := uspsim.NewAgent("os::10E840-INTST", cfg.USP.ControllerEndpointID)
	defer simST.Close()
	if err := simST.ConnectSTOMP(ctx, fmt.Sprintf("127.0.0.1:%d", cfg.USP.STOMPPort), "acs.miniacs.lab", cfg.USP.STOMPControllerDest, "/queue/usp/agent/st1", "", "", nil); err != nil {
		t.Fatalf("STOMP agent connect: %v", err)
	}

	// Wait for auto-discovery of all 4 agents in Registry.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := ctrl.Snapshot()
		if len(snap.USPStatus.Agents) >= 4 {
			d, ok := ctrl.Registry().Get(simWS.EndpointID)
			if ok && len(d.Params) >= 5 && len(d.SupportedCommands) >= 2 {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	snap := ctrl.Snapshot()
	if !snap.USPStatus.Running || len(snap.USPStatus.Agents) != 4 {
		t.Fatalf("expected 4 live USP agents, got running=%v count=%d", snap.USPStatus.Running, len(snap.USPStatus.Agents))
	}

	// 3. Verify Monitor Mode blocks writes while permitting TR-469 read-only check.
	if _, err := ctrl.QueueSetParameterValues(simWS.EndpointID, []queue.SetParamItem{{Name: "Device.WiFi.SSID.1.SSID", Value: "Blocked"}}); err == nil {
		t.Fatal("expected SetParameterValues blocked in Monitor Mode")
	}
	if _, err := ctrl.QueueAddObject(simWS.EndpointID, "Device.WiFi.SSID."); err == nil {
		t.Fatal("expected AddObject blocked in Monitor Mode")
	}
	if _, err := ctrl.ExecuteUSPOperate(ctx, simST.EndpointID, "Device.Reboot()", nil); err == nil {
		t.Fatal("expected ExecuteUSPOperate blocked in Monitor Mode")
	}
	repMon, err := ctrl.RunTR469Check(ctx, simMQ5.EndpointID)
	if err != nil || repMon.Failed != 0 || repMon.Skipped < 1 {
		t.Fatalf("unexpected Monitor Mode TR-469 check report: %+v err=%v", repMon, err)
	}

	// 4. Switch to Provisioning Mode and verify Set, Add, Delete, Operate, and Inspector redaction/reveal.
	ctrl.SetMode(config.ModeProvisioning)
	if _, err := ctrl.QueueSetParameterValues(simWS.EndpointID, []queue.SetParamItem{{Name: "Device.LocalAgent.Password", Value: "TopSecretNew99"}}); err != nil {
		t.Fatalf("Set password in Provisioning Mode failed: %v", err)
	}
	if _, err := ctrl.QueueAddObject(simMQ3.EndpointID, "Device.WiFi.SSID."); err != nil {
		t.Fatalf("AddObject via MQTT 3.1.1 failed: %v", err)
	}
	if _, err := ctrl.QueueDeleteObject(simMQ3.EndpointID, "Device.WiFi.SSID.2."); err != nil {
		t.Fatalf("DeleteObject via MQTT 3.1.1 failed: %v", err)
	}
	opRes, err := ctrl.ExecuteUSPOperate(ctx, simST.EndpointID, "Device.DeviceInfo.X_PingTest()", map[string]string{"Host": "1.1.1.1"})
	if err != nil || opRes.OutputArgs["Echo"] != "1.1.1.1" {
		t.Fatalf("Operate via STOMP failed: %+v err=%v", opRes, err)
	}

	// Check Inspector recorded sanitized USP JSON (masking TopSecretNew99) and preserves raw reveal.
	foundRedacted := false
	foundRaw := false
	for _, e := range ctrl.Inspector().List() {
		if e.DeviceKey == simWS.EndpointID && strings.HasPrefix(e.Protocol, "USP") {
			sanitized := e.DisplayPayload(false)
			raw := e.DisplayPayload(true)
			if strings.Contains(raw, "TopSecretNew99") {
				foundRaw = true
				if strings.Contains(sanitized, "TopSecretNew99") {
					t.Fatalf("secret leaked in default sanitized USP Inspector payload:\n%s", sanitized)
				}
				foundRedacted = true
			}
		}
	}
	if !foundRaw || !foundRedacted {
		t.Fatalf("expected USP Inspector entry with both raw and redacted password (raw=%v redacted=%v)", foundRaw, foundRedacted)
	}

	// Verify registry has expected protocol tag on USP agent.
	devMQ, _ := ctrl.Registry().Get(simMQ5.EndpointID)
	if devMQ.Protocol != device.ProtoUSPMQTT {
		t.Fatalf("expected %s, got %q", device.ProtoUSPMQTT, devMQ.Protocol)
	}
}

func TestAppControllerUSPExportCA(t *testing.T) {
	dir := t.TempDir()
	logMgr := logging.NewManager(logging.Options{Level: logging.LevelInfo})
	defer logMgr.Close()

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.USP.TLSEnabled = true
	cfg.USP.TLSMode = "auto"
	ctrl := app.NewController(filepath.Join(dir, "config.json"), cfg, logMgr)

	// Override APPDATA / cert path indirectly through ExportUSPLabCA sanity check:
	outCA := filepath.Join(dir, "ca.pem")
	if err := ctrl.ExportUSPLabCA(outCA); err != nil {
		t.Fatalf("ExportUSPLabCA failed: %v", err)
	}
	b, err := os.ReadFile(outCA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		t.Fatalf("exported CA is not a valid PEM certificate")
	}
	// Quick compile verification for crypto/tls usage in integration tests.
	_ = &tls.Config{RootCAs: pool}
}
