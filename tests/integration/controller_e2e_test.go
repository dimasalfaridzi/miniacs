package integration

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/device"
	"miniacs/internal/dhcp"
	"miniacs/internal/logging"
	"miniacs/internal/queue"
	"miniacs/internal/security"
	"miniacs/tests/simulator"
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
	for cand := 15353; cand < 15553; cand++ {
		addr := fmt.Sprintf("127.0.0.1:%d", cand)
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			continue
		}
		ln, err := net.Listen("tcp4", addr)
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

func TestControllerSummonAndRevealSensitiveToggle(t *testing.T) {
	acsPort := freeTCPPort(t)
	dnsPort := freeDualPort(t)

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = true
	cfg.DNS.Port = dnsPort
	cfg.ACS.Enabled = true
	cfg.ACS.Port = acsPort
	cfg.ACS.AutoReadManagementServer = false
	cfg.ACS.AutoSummon = false
	cfg.ACS.AutoDiscoverTree = false
	cfg.Profiles[0].ACSURL = "http://summoned-acs.example.local:7547/"

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := app.NewController(filepath.Join(t.TempDir(), "config.json"), cfg, logMgr)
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

	cpe := simulator.New(simulator.Options{
		URL:                   fmt.Sprintf("http://127.0.0.1:%d/", acsPort),
		Model:                 "tr181",
		SerialNumber:          "SUMMON-01",
		IncludeInformPassword: true,
		ConnReqUser:           "labcr",
		ConnReqPass:           "cr-secret-99",
	})

	doneCh := make(chan error, 1)
	_, stopCR, err := cpe.StartConnReqListener(ctx, func(res *simulator.SessionResult, sErr error) {
		if sErr != nil {
			doneCh <- sErr
			return
		}
		if res == nil || !res.Terminated {
			doneCh <- fmt.Errorf("summoned session did not terminate cleanly: %+v", res)
			return
		}
		doneCh <- nil
	})
	if err != nil {
		t.Fatalf("StartConnReqListener: %v", err)
	}
	defer stopCR()

	// Initial Inform registers CPE and ConnectionRequestURL.
	if _, err := cpe.RunSession(ctx); err != nil {
		t.Fatalf("initial RunSession: %v", err)
	}

	devKey := "001122-SimGateway-SUMMON-01"
	snap := ctrl.Snapshot()
	if snap.RevealSensitive {
		t.Fatal("RevealSensitive must default to false")
	}
	pwEntry := snap.Devices[0].Params["Device.ManagementServer.Password"]
	if pwEntry.DisplayValue(false) != security.RedactedPlaceholder || pwEntry.DisplayValue(true) != "example-sim-pw" {
		t.Fatalf("unexpected password reveal behavior: masked=%q raw=%q", pwEntry.DisplayValue(false), pwEntry.DisplayValue(true))
	}
	ctrl.SetRevealSensitive(true)
	if !ctrl.Snapshot().RevealSensitive {
		t.Fatal("expected RevealSensitive=true after SetRevealSensitive(true)")
	}
	if !strings.Contains(snap.Inspector[0].DisplayPayload(true), "example-sim-pw") || strings.Contains(snap.Inspector[0].DisplayPayload(false), "example-sim-pw") {
		t.Fatal("inspector DisplayPayload toggle mismatch")
	}

	// Switch to Provisioning mode, approve profile, and summon CPE via Digest Connection Request.
	ctrl.SetMode(config.ModeProvisioning)
	if err := ctrl.ApproveProvision(devKey, cfg.Profiles[0].ID); err != nil {
		t.Fatalf("ApproveProvision: %v", err)
	}
	res, err := ctrl.TriggerConnectionRequest(ctx, devKey, "labcr", "cr-secret-99")
	if err != nil || res.AuthUsed != "Digest" {
		t.Fatalf("TriggerConnectionRequest failed: res=%+v err=%v", res, err)
	}

	select {
	case sErr := <-doneCh:
		if sErr != nil {
			t.Fatalf("summoned session error: %v", sErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for summoned CWMP session")
	}

	dev, _ := ctrl.Registry().Get(devKey)
	if dev.ProvisionStatus != device.ProvApplied {
		t.Fatalf("expected ProvApplied after Summon, got %s", dev.ProvisionStatus)
	}
	if got, _ := cpe.Param("Device.ManagementServer.URL"); got.Value != "http://summoned-acs.example.local:7547/" {
		t.Fatalf("CPE URL was not updated via Summon: %+v", got)
	}
}

func TestControllerFullTreeGPNAndCustomSetParameterValues(t *testing.T) {
	acsPort := freeTCPPort(t)
	dnsPort := freeDualPort(t)

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = true
	cfg.DNS.Port = dnsPort
	cfg.ACS.Enabled = true
	cfg.ACS.Port = acsPort
	cfg.ACS.AutoReadManagementServer = true
	cfg.ACS.AutoSummon = false
	cfg.ACS.AutoDiscoverTree = false

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := app.NewController(filepath.Join(t.TempDir(), "config.json"), cfg, logMgr)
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

	cpe := simulator.New(simulator.Options{
		URL:          fmt.Sprintf("http://127.0.0.1:%d/", acsPort),
		Model:        "tr181",
		SerialNumber: "TREE-01",
	})

	sessionDone := make(chan error, 4)
	_, stopCR, err := cpe.StartConnReqListener(ctx, func(res *simulator.SessionResult, sErr error) {
		if sErr != nil {
			sessionDone <- sErr
			return
		}
		if res == nil || !res.Terminated {
			sessionDone <- fmt.Errorf("unexpected session result: %+v", res)
			return
		}
		sessionDone <- nil
	})
	if err != nil {
		t.Fatalf("StartConnReqListener: %v", err)
	}
	defer stopCR()

	// Initial Inform + auto-queued GPN/GPV ManagementServer.
	if _, err := cpe.RunSession(ctx); err != nil {
		t.Fatalf("initial RunSession: %v", err)
	}

	devKey := "001122-SimGateway-TREE-01"
	// Queue full recursive GPN on Device. (NextLevel=false) and summon CPE.
	if err := ctrl.QueueReadOnly(devKey, queue.KindGetParameterNames, "Device.", false); err != nil {
		t.Fatalf("QueueReadOnly GPN: %v", err)
	}
	if _, err := ctrl.TriggerConnectionRequest(ctx, devKey, "", ""); err != nil {
		t.Fatalf("Summon for GPN: %v", err)
	}
	select {
	case err := <-sessionDone:
		if err != nil {
			t.Fatalf("GPN session failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for GPN session")
	}

	dev, _ := ctrl.Registry().Get(devKey)
	provCodeEntry, ok := dev.Params["Device.DeviceInfo.ProvisioningCode"]
	if !ok || provCodeEntry.Writable == nil || !*provCodeEntry.Writable {
		t.Fatalf("expected Device.DeviceInfo.ProvisioningCode writable=true after full tree GPN, got %+v", provCodeEntry)
	}
	hwEntry := dev.Params["Device.DeviceInfo.HardwareVersion"]
	if hwEntry.Writable == nil || *hwEntry.Writable {
		t.Fatalf("expected HardwareVersion writable=false after full tree GPN, got %+v", hwEntry)
	}

	// Custom SetParameterValues must be blocked in Monitor mode.
	_, err = ctrl.QueueSetParameterValues(devKey, []queue.SetParamItem{{
		Name:  "Device.DeviceInfo.ProvisioningCode",
		Value: "LAB-CUSTOM-99",
		Type:  "xsd:string",
	}})
	if err == nil {
		t.Fatal("expected QueueSetParameterValues blocked in Monitor mode")
	}

	// Switch to Provisioning mode, queue custom SPV, summon, and verify readback updated Registry & CPE.
	ctrl.SetMode(config.ModeProvisioning)
	if _, err := ctrl.QueueSetParameterValues(devKey, []queue.SetParamItem{{
		Name:  "Device.DeviceInfo.ProvisioningCode",
		Value: "LAB-CUSTOM-99",
		Type:  "xsd:string",
	}}); err != nil {
		t.Fatalf("QueueSetParameterValues: %v", err)
	}
	if _, err := ctrl.TriggerConnectionRequest(ctx, devKey, "", ""); err != nil {
		t.Fatalf("Summon for custom SPV: %v", err)
	}
	select {
	case err := <-sessionDone:
		if err != nil {
			t.Fatalf("custom SPV session failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for custom SPV session")
	}

	if got, _ := cpe.Param("Device.DeviceInfo.ProvisioningCode"); got.Value != "LAB-CUSTOM-99" {
		t.Fatalf("CPE ProvisioningCode not updated: %+v", got)
	}
	devAfter, _ := ctrl.Registry().Get(devKey)
	if got := devAfter.Params["Device.DeviceInfo.ProvisioningCode"].Value; got != "LAB-CUSTOM-99" {
		t.Fatalf("Registry ProvisioningCode not updated by readback: %q", got)
	}
}

func TestControllerFullACSRPCs(t *testing.T) {
	acsPort := freeTCPPort(t)
	dnsPort := freeDualPort(t)

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = true
	cfg.DNS.Port = dnsPort
	cfg.ACS.Enabled = true
	cfg.ACS.Port = acsPort
	cfg.ACS.AutoSummon = false
	cfg.ACS.AutoDiscoverTree = false

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := app.NewController(filepath.Join(t.TempDir(), "config.json"), cfg, logMgr)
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

	cpe := simulator.New(simulator.Options{
		URL:          fmt.Sprintf("http://127.0.0.1:%d/", acsPort),
		Model:        "tr181",
		SerialNumber: "FULLRPC-01",
	})
	sessionDone := make(chan error, 8)
	_, stopCR, err := cpe.StartConnReqListener(ctx, func(res *simulator.SessionResult, sErr error) {
		if sErr != nil {
			sessionDone <- sErr
			return
		}
		if res == nil || !res.Terminated {
			sessionDone <- fmt.Errorf("session not terminated cleanly: %+v", res)
			return
		}
		sessionDone <- nil
	})
	if err != nil {
		t.Fatalf("StartConnReqListener: %v", err)
	}
	defer stopCR()

	if _, err := cpe.RunSession(ctx); err != nil {
		t.Fatalf("initial RunSession: %v", err)
	}
	devKey := "001122-SimGateway-FULLRPC-01"
	objPath := "Device.Cellular.Interface.1.X_NRCellLocked."

	// Monitor mode must reject all mutating RPCs.
	if _, err := ctrl.QueueAddObject(devKey, objPath); err == nil {
		t.Fatal("Monitor mode must reject QueueAddObject")
	}
	if _, err := ctrl.QueueDeleteObject(devKey, objPath+"1."); err == nil {
		t.Fatal("Monitor mode must reject QueueDeleteObject")
	}
	if _, err := ctrl.QueueReboot(devKey); err == nil {
		t.Fatal("Monitor mode must reject QueueReboot")
	}
	if _, err := ctrl.QueueFactoryReset(devKey); err == nil {
		t.Fatal("Monitor mode must reject QueueFactoryReset")
	}

	// Switch to Provisioning mode and test AddObject -> SetParameterValues -> DeleteObject -> Download -> Reboot -> FactoryReset.
	ctrl.SetMode(config.ModeProvisioning)

	waitSession := func(label string) {
		t.Helper()
		if _, err := ctrl.TriggerConnectionRequest(ctx, devKey, "", ""); err != nil {
			t.Fatalf("%s Summon failed: %v", label, err)
		}
		select {
		case sErr := <-sessionDone:
			if sErr != nil {
				t.Fatalf("%s session failed: %v", label, sErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s session timed out", label)
		}
	}

	// 1. AddObject
	if _, err := ctrl.QueueAddObject(devKey, objPath); err != nil {
		t.Fatalf("QueueAddObject: %v", err)
	}
	waitSession("AddObject")

	dev, _ := ctrl.Registry().Get(devKey)
	if _, ok := dev.Params[objPath+"1.CellID"]; !ok {
		t.Fatalf("expected AddObject to discover %s1.CellID into Registry", objPath)
	}

	// 2. Edit new instance parameter via SetParameterValues
	if _, err := ctrl.QueueSetParameterValues(devKey, []queue.SetParamItem{{
		Name:  objPath + "1.CellID",
		Value: "510183E6DA4203",
		Type:  "xsd:string",
	}}); err != nil {
		t.Fatalf("QueueSetParameterValues on instance: %v", err)
	}
	waitSession("SPV on instance")
	if got, _ := cpe.Param(objPath + "1.CellID"); got.Value != "510183E6DA4203" {
		t.Fatalf("instance CellID not updated on CPE: %+v", got)
	}

	// 3. DeleteObject
	if _, err := ctrl.QueueDeleteObject(devKey, objPath+"1."); err != nil {
		t.Fatalf("QueueDeleteObject: %v", err)
	}
	waitSession("DeleteObject")
	devAfterDel, _ := ctrl.Registry().Get(devKey)
	if _, exists := devAfterDel.Params[objPath+"1.CellID"]; exists {
		t.Fatalf("expected %s1.CellID pruned from Registry after DeleteObject", objPath)
	}

	// 4. Push File (Download)
	sampleFile := filepath.Join(t.TempDir(), "lab-config.xml")
	payload := []byte("<config>miniacs-lab-test</config>")
	if err := os.WriteFile(sampleFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.QueueDownload(devKey, "3 Vendor Configuration File", sampleFile, "lab-config.xml"); err != nil {
		t.Fatalf("QueueDownload: %v", err)
	}
	waitSession("Download")
	if string(cpe.DownloadedData) != string(payload) {
		t.Fatalf("CPE did not download staged file: got %q", string(cpe.DownloadedData))
	}

	// 5. Reboot & FactoryReset
	if _, err := ctrl.QueueReboot(devKey); err != nil {
		t.Fatalf("QueueReboot: %v", err)
	}
	waitSession("Reboot")
	if _, err := ctrl.QueueFactoryReset(devKey); err != nil {
		t.Fatalf("QueueFactoryReset: %v", err)
	}
	waitSession("FactoryReset")
	if cpe.RebootCount != 1 || cpe.ResetCount != 1 {
		t.Fatalf("expected reboot=1 reset=1, got %d %d", cpe.RebootCount, cpe.ResetCount)
	}

	// 6. DeleteDevice
	if err := ctrl.DeleteDevice(devKey); err != nil {
		t.Fatalf("DeleteDevice: %v", err)
	}
	if _, ok := ctrl.Registry().Get(devKey); ok {
		t.Fatal("device still in registry after DeleteDevice")
	}
}

func TestControllerAutoDiscoverAndAutoSummon(t *testing.T) {
	acsPort := freeTCPPort(t)
	dnsPort := freeDualPort(t)

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = true
	cfg.DNS.Port = dnsPort
	cfg.ACS.Enabled = true
	cfg.ACS.Port = acsPort
	cfg.ACS.AutoSummon = true
	cfg.ACS.AutoDiscoverTree = true

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := app.NewController(filepath.Join(t.TempDir(), "config.json"), cfg, logMgr)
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

	cpe := simulator.New(simulator.Options{
		URL:          fmt.Sprintf("http://127.0.0.1:%d/", acsPort),
		Model:        "tr181",
		SerialNumber: "GENIE-01",
	})
	sessionDone := make(chan error, 4)
	_, stopCR, err := cpe.StartConnReqListener(ctx, func(res *simulator.SessionResult, sErr error) {
		sessionDone <- sErr
	})
	if err != nil {
		t.Fatalf("StartConnReqListener: %v", err)
	}
	defer stopCR()

	// Initial Inform should trigger AutoDiscoverTree (GPN + GPV on Device.) during session 1.
	if _, err := cpe.RunSession(ctx); err != nil {
		t.Fatalf("initial RunSession: %v", err)
	}

	devKey := "001122-SimGateway-GENIE-01"
	dev, ok := ctrl.Registry().Get(devKey)
	if !ok {
		t.Fatalf("expected %s registered", devKey)
	}
	if _, hasHW := dev.Params["Device.DeviceInfo.HardwareVersion"]; !hasHW {
		t.Fatalf("expected AutoDiscoverTree to populate DeviceInfo.HardwareVersion; params=%d", len(dev.Params))
	}

	// PushConnReqCreds should save creds + queue SPV + auto-summon CPE automatically.
	ctrl.SetMode(config.ModeProvisioning)
	if _, err := ctrl.PushConnReqCreds(devKey, "genie-cr", "genie-pass-42"); err != nil {
		t.Fatalf("PushConnReqCreds: %v", err)
	}
	select {
	case sErr := <-sessionDone:
		if sErr != nil {
			t.Fatalf("auto-summoned session failed: %v", sErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for auto-summoned session")
	}

	if got, _ := cpe.Param("Device.ManagementServer.ConnectionRequestUsername"); got.Value != "genie-cr" {
		t.Fatalf("CPE ConnectionRequestUsername not updated: %+v", got)
	}
	if got, _ := cpe.Param("Device.ManagementServer.ConnectionRequestPassword"); got.Value != "genie-pass-42" {
		t.Fatalf("CPE ConnectionRequestPassword not updated: %+v", got)
	}
	devAfter, _ := ctrl.Registry().Get(devKey)
	if got := devAfter.Params["Device.ManagementServer.ConnectionRequestPassword"].DisplayValue(true); got != "genie-pass-42" {
		t.Fatalf("Registry lost password raw secret after SPV: got %q", got)
	}
}
