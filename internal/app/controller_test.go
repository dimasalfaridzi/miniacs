package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"miniacs/internal/config"
	"miniacs/internal/device"
	"miniacs/internal/logging"
)

func TestResolveConnReqCredsPriorityAndNotify(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.ACS.AutoSummon = false
	if err := cfg.ACS.SetDefaultConnReq("def-user", "def-pass"); err != nil {
		t.Fatal(err)
	}

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := NewController(cfgPath, cfg, logMgr)
	ctrl.Notify("ready for lab")
	if snap := ctrl.Snapshot(); snap.Notice != "ready for lab" || snap.NoticeTime.IsZero() {
		t.Fatalf("unexpected snapshot notice: %+v", snap)
	}

	// Device without cached CR creds -> falls back to default-lab.
	dev, _ := ctrl.Registry().UpsertFromInform(device.InformInfo{
		OUI:          "001122",
		ProductClass: "CPE",
		SerialNumber: "CR01",
		Params: []device.ParamUpdate{
			{Name: "Device.ManagementServer.ConnectionRequestURL", Value: "http://127.0.0.1:7547/cr"},
		},
	})
	if u, p, src := ctrl.ResolveConnReqCreds(dev.Key, "", ""); src != "default-lab" || u != "def-user" || p != "def-pass" {
		t.Fatalf("expected default-lab, got src=%s u=%q p=%q", src, u, p)
	}

	// Cached CPE params override default-lab.
	ctrl.Registry().UpdateParams(dev.Key, []device.ParamUpdate{
		{Name: "Device.ManagementServer.ConnectionRequestUsername", Value: "cpe-user"},
		{Name: "Device.ManagementServer.ConnectionRequestPassword", Value: "cpe-pass"},
	}, time.Now())
	if u, p, src := ctrl.ResolveConnReqCreds(dev.Key, "", ""); src != "cpe-cached" || u != "cpe-user" || p != "cpe-pass" {
		t.Fatalf("expected cpe-cached, got src=%s u=%q p=%q", src, u, p)
	}

	// Saved per-device creds (allowed even in Monitor mode) override cpe-cached.
	if err := ctrl.SaveDeviceConnReqCreds(dev.Key, "saved-user", "saved-pass"); err != nil {
		t.Fatalf("SaveDeviceConnReqCreds in Monitor mode failed: %v", err)
	}
	if u, p, src := ctrl.ResolveConnReqCreds(dev.Key, "", ""); src != "saved-device" || u != "saved-user" || p != "saved-pass" {
		t.Fatalf("expected saved-device, got src=%s u=%q p=%q", src, u, p)
	}

	// Explicit manual input overrides saved-device.
	if u, p, src := ctrl.ResolveConnReqCreds(dev.Key, "manual-u", "manual-p"); src != "manual" || u != "manual-u" || p != "manual-p" {
		t.Fatalf("expected manual, got src=%s u=%q p=%q", src, u, p)
	}

	// Verify PushConnReqCreds requires Provisioning mode, then works in Provisioning mode.
	if _, err := ctrl.PushConnReqCreds(dev.Key, "new-u", "new-p"); err == nil {
		t.Fatal("expected PushConnReqCreds blocked in Monitor mode")
	}
	ctrl.SetMode(config.ModeProvisioning)
	tk, err := ctrl.PushConnReqCreds(dev.Key, "new-u", "new-p")
	if err != nil {
		t.Fatalf("PushConnReqCreds failed: %v", err)
	}
	if len(tk.SetParams) != 2 || tk.SetParams[0].Name != "Device.ManagementServer.ConnectionRequestUsername" {
		t.Fatalf("unexpected SPV params: %+v", tk.SetParams)
	}
	if u, p, src := ctrl.ResolveConnReqCreds(dev.Key, "", ""); src != "saved-device" || u != "new-u" || p != "new-p" {
		t.Fatalf("expected updated saved-device creds, got src=%s u=%q p=%q", src, u, p)
	}

	// RefreshPath & DeviceTasks sanity check.
	if err := ctrl.RefreshPath(dev.Key, "Device.DeviceInfo."); err != nil {
		t.Fatalf("RefreshPath object failed: %v", err)
	}
	tasks := ctrl.DeviceTasks(dev.Key)
	if len(tasks) < 3 {
		t.Fatalf("expected >= 3 device tasks, got %d", len(tasks))
	}
	if err := ctrl.CancelTask(tasks[0].ID); err != nil {
		t.Fatalf("CancelTask: %v", err)
	}
	retried, err := ctrl.RetryTask(tasks[0].ID)
	if err != nil || retried.ID == tasks[0].ID {
		t.Fatalf("RetryTask failed: retried=%+v err=%v", retried, err)
	}
}

func TestAutoSummonDebounceAndDispatch(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.ACS.AutoSummon = true

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := NewController("", cfg, logMgr)
	dev, _ := ctrl.Registry().UpsertFromInform(device.InformInfo{
		OUI:          "001122",
		ProductClass: "CPE",
		SerialNumber: "AS01",
		Params: []device.ParamUpdate{
			{Name: "Device.ManagementServer.ConnectionRequestURL", Value: srv.URL + "/cr"},
		},
	})

	if err := ctrl.RefreshPath(dev.Key, "Device.DeviceInfo."); err != nil {
		t.Fatal(err)
	}
	// Second immediate queue within 3s debounce window must NOT hit server again.
	if err := ctrl.RefreshPath(dev.Key, "Device.ManagementServer."); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if snap := ctrl.Snapshot(); strings.Contains(snap.Notice, "Summoned") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 debounced auto-summon hit, got %d (notice=%q)", got, ctrl.Snapshot().Notice)
	}
}

func TestControllerPortDetectorLifecycleAndApply(t *testing.T) {
	var basePort int
	for cand := 16500; cand < 16700; cand++ {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
		if err == nil {
			_ = ln.Close()
			basePort = cand
			break
		}
	}
	if basePort == 0 {
		t.Fatal("could not allocate loopback port")
	}

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	cfg.Network.AdapterName = config.LoopbackAdapterName
	cfg.PortDetect.EnableRaw = false
	cfg.PortDetect.EnableProbe = true
	cfg.PortDetect.ProbePorts = fmt.Sprintf("%d", basePort)

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()

	ctrl := NewController(cfgPath, cfg, logMgr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.StartPortDetector(ctx); err != nil {
		t.Fatalf("StartPortDetector: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap := ctrl.Snapshot(); snap.PortDetectProgress.ProbeBound == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	ctrl.SetPortDetectVerbose(true)

	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", basePort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial detected port: %v", err)
	}
	_, _ = conn.Write([]byte("POST /tr069/custom HTTP/1.1\r\nHost: acs.test.local\r\n\r\n"))
	_ = conn.Close()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(ctrl.Snapshot().PortDetections) >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	snap := ctrl.Snapshot()
	if len(snap.PortDetections) != 1 || snap.PortDetections[0].Port != uint16(basePort) {
		t.Fatalf("expected detected port %d, got %+v", basePort, snap.PortDetections)
	}
	if snap.PortDetections[0].HTTPPath != "/tr069/custom" || !snap.PortDetectProgress.Verbose {
		t.Fatalf("unexpected detection detail/verbose: %+v %+v", snap.PortDetections[0], snap.PortDetectProgress)
	}

	if err := ctrl.ApplyDetectedACSPort(snap.PortDetections[0].Port, snap.PortDetections[0].HTTPPath+"?foo=1"); err != nil {
		t.Fatalf("ApplyDetectedACSPort: %v", err)
	}
	if updated := ctrl.Config(); updated.ACS.Port != basePort || updated.ACS.Path != "/tr069/custom" {
		t.Fatalf("ACS config not updated: port=%d path=%q", updated.ACS.Port, updated.ACS.Path)
	}

	if err := ctrl.StopPortDetector(context.Background()); err != nil {
		t.Fatalf("StopPortDetector: %v", err)
	}
	// Detections retained after stop for operator inspection
	if after := ctrl.Snapshot(); after.PortDetectProgress.Running || len(after.PortDetections) != 1 {
		t.Fatalf("expected stopped progress with retained detections, got running=%v count=%d",
			after.PortDetectProgress.Running, len(after.PortDetections))
	}
	ctrl.ClearPortDetections()
	if len(ctrl.Snapshot().PortDetections) != 0 {
		t.Fatal("expected ClearPortDetections to empty results")
	}
}
