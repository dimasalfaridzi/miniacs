package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/logging"
	"miniacs/tests/uspsim"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func newTestController(t *testing.T, cfgPath string, cfg config.Config) *app.Controller {
	t.Helper()
	logMgr := logging.NewManager(logging.Options{Level: logging.LevelInfo})
	t.Cleanup(func() { logMgr.Close() })
	return app.NewController(cfgPath, cfg, logMgr)
}

func TestCLIListAdaptersJSON(t *testing.T) {
	cfg := config.Default()
	ctrl := newTestController(t, filepath.Join(t.TempDir(), "config.json"), cfg)

	var out, errOut bytes.Buffer
	err := Run(context.Background(), ctrl, nil, Options{
		Version:      "1.8.0-test",
		ListAdapters: true,
		JSON:         true,
		Out:          &out,
		ErrOut:       &errOut,
	})
	if err != nil {
		t.Fatalf("Run -list-adapters -json: %v", err)
	}

	var decoded struct {
		Platform string `json:"platform"`
		Arch     string `json:"arch"`
		Adapters []struct {
			Name string `json:"name"`
		} `json:"adapters"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON output: %v\nraw=%s", err, out.String())
	}
	if decoded.Platform == "" || decoded.Arch == "" {
		t.Fatalf("missing platform/arch in %+v", decoded)
	}
	foundLoopback := false
	for _, a := range decoded.Adapters {
		if a.Name == config.LoopbackAdapterName {
			foundLoopback = true
			break
		}
	}
	if !foundLoopback {
		t.Fatalf("expected loopback adapter in JSON list, got %+v", decoded.Adapters)
	}
}

func TestCLIMonitorSafetyGateAndRuntimeOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	origCfg := config.Default()
	origCfg.DHCP.Enabled = false
	origCfg.DNS.Enabled = false
	origCfg.ACS.Enabled = true
	origCfg.ACS.Port = freeTCPPort(t)
	origCfg.USP.Enabled = false
	origCfg.PortDetect.AutoStart = false
	origCfg.LabNet.AutoStart = false
	if err := config.Save(cfgPath, origCfg); err != nil {
		t.Fatalf("Save initial config: %v", err)
	}
	origBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	ctrl := newTestController(t, cfgPath, origCfg)

	script := strings.Join([]string{
		"status",
		"mode",
		"set fake-dev Device.DeviceInfo.ProvisioningCode=LAB1",
		"mode provisioning",
		"mode provisioning confirm",
		"reveal on",
		"json on",
		"mode",
		"quit",
	}, "\n") + "\n"

	var out, errOut bytes.Buffer
	opts := Options{
		Version:   "1.8.0-test",
		Interface: "loopback",
		In:        strings.NewReader(script),
		Out:       &out,
		ErrOut:    &errOut,
	}
	opts.MarkExplicit("dhcp", "dns", "acs")
	opts.DHCP = false
	opts.DNS = false
	opts.ACS = true

	if err := Run(context.Background(), ctrl, nil, opts); err != nil {
		t.Fatalf("Run REPL: %v (stderr=%s)", err, errOut.String())
	}

	if !strings.Contains(errOut.String(), "Monitor mode") {
		t.Fatalf("expected Monitor mode gate error in stderr, got: %s", errOut.String())
	}
	if !strings.Contains(errOut.String(), "mode provisioning confirm") {
		t.Fatalf("expected confirm prompt error in stderr, got: %s", errOut.String())
	}
	if !strings.Contains(out.String(), `"mode": "provisioning"`) {
		t.Fatalf("expected JSON mode provisioning output, got:\n%s", out.String())
	}
	if !ctrl.RevealSensitive() {
		t.Fatalf("expected RevealSensitive=true after 'reveal on'")
	}

	// Ensure -iface loopback override did NOT overwrite on-disk config.json when 'save' was not called.
	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile after: %v", err)
	}
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("expected disk config to remain unchanged without 'save'")
	}
}

func TestCLIUSPInteractiveAndTR469(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = false
	cfg.ACS.Enabled = false
	cfg.PortDetect.AutoStart = false
	cfg.LabNet.AutoStart = false
	cfg.USP.Enabled = true
	cfg.USP.ControllerEndpointID = "proto::cli-test-ctr"
	cfg.USP.WSEnabled = true
	cfg.USP.WSPort = freeTCPPort(t)
	cfg.USP.WSPath = "/usp"
	cfg.USP.MQTTEnabled = false
	cfg.USP.STOMPEnabled = false
	cfg.USP.TLSEnabled = false
	cfg.USP.AutoDiscoverOnConnect = true

	ctrl := newTestController(t, cfgPath, cfg)

	pr, pw := io.Pipe()
	var out, errOut bytes.Buffer

	opts := Options{
		Version: "1.8.0-test",
		USP:     true,
		In:      pr,
		Out:     &out,
		ErrOut:  &errOut,
	}
	opts.MarkExplicit("usp")

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- Run(context.Background(), ctrl, nil, opts)
	}()

	// Wait until WS USP listener is active.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.Snapshot().USPStatus.Running {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ctrl.Snapshot().USPStatus.Running {
		_ = pw.Close()
		t.Fatalf("USP controller failed to start: stderr=%s", errOut.String())
	}

	sim := uspsim.NewAgent("os::10E840-CLIWS", cfg.USP.ControllerEndpointID)
	defer sim.Close()
	if err := sim.ConnectWS(context.Background(), fmt.Sprintf("127.0.0.1:%d", cfg.USP.WSPort), "/usp", "", "", nil); err != nil {
		_ = pw.Close()
		t.Fatalf("ConnectWS: %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := ctrl.Registry().Get(sim.EndpointID); ok {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, ok := ctrl.Registry().Get(sim.EndpointID); !ok {
		_ = pw.Close()
		t.Fatalf("simulated USP agent did not register")
	}

	commands := strings.Join([]string{
		"devices",
		"tr469 CLIWS",
		"mode provisioning confirm",
		"set CLIWS Device.ManagementServer.PeriodicInformInterval=120",
		"operate CLIWS Device.IP.Diagnostics.IPPing() Host=127.0.0.1",
		"quit",
	}, "\n") + "\n"
	_, _ = io.WriteString(pw, commands)
	_ = pw.Close()

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("CLI Run error: %v (stderr=%s)", err, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("CLI Run timed out")
	}

	got := out.String()
	if !strings.Contains(got, "os::10E840-CLIWS") {
		t.Fatalf("expected device in 'devices' output, got:\n%s", got)
	}
	if !strings.Contains(got, "TR-469 Quick Check") || !strings.Contains(got, "PASS") {
		t.Fatalf("expected TR-469 PASS output, got:\n%s", got)
	}
	if !strings.Contains(got, "USP Set applied") && !strings.Contains(got, "Queued/applied Set") {
		t.Fatalf("expected Set confirmation output, got:\n%s", got)
	}
	if !strings.Contains(got, "Operate Device.IP.Diagnostics.IPPing() completed") {
		t.Fatalf("expected Operate confirmation output, got:\n%s", got)
	}
}
