package integration

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"miniacs/internal/config"
	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/dhcp"
	"miniacs/internal/logging"
	"miniacs/internal/provision"
	"miniacs/internal/queue"
	"miniacs/internal/security"
	"miniacs/tests/simulator"
)

type testHarness struct {
	srv       *cwmp.Server
	url       string
	reg       *device.Registry
	q         *queue.Queue
	insp      *cwmp.Inspector
	hist      *provision.HistoryStore
	logMgr    *logging.Manager
	modeMu    sync.RWMutex
	mode      config.OperatingMode
	acsCfg    config.ACSConfig
	queueCfg  config.QueueConfig
	stopClean func()
}

func newHarness(t *testing.T, autoReadMS bool) *testHarness {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	reg := device.NewRegistry()
	q := queue.NewQueue()
	insp := cwmp.NewInspector(2000)
	hist := provision.NewHistoryStore()

	h := &testHarness{
		reg:    reg,
		q:      q,
		insp:   insp,
		hist:   hist,
		logMgr: logMgr,
		mode:   config.ModeMonitor,
		acsCfg: config.ACSConfig{
			Enabled:                  true,
			Port:                     port,
			Path:                     "/",
			SessionTimeoutSec:        10,
			MaxBodyBytes:             1 << 20,
			AutoReadManagementServer: autoReadMS,
		},
		queueCfg: config.QueueConfig{
			ExpirationMinutes: 60,
			MaxRetries:        3,
		},
	}

	sm := cwmp.NewSessionManager(cwmp.SessionOptions{
		Registry:       reg,
		Queue:          q,
		Inspector:      insp,
		GetMode:        func() config.OperatingMode { h.modeMu.RLock(); defer h.modeMu.RUnlock(); return h.mode },
		GetACSConfig:   func() config.ACSConfig { return h.acsCfg },
		GetQueueConfig: func() config.QueueConfig { return h.queueCfg },
		SessionLog:     logMgr.For(logging.ModSESSION),
		CWMPLog:        logMgr.For(logging.ModCWMP),
		SecurityLog:    logMgr.For(logging.ModSECURITY),
		JobFactory: func(task *queue.Task, dev device.Device) cwmp.ActiveJob {
			if task.Kind == queue.KindProvisionProfile {
				return provision.NewJob(task, dev, logMgr.For(logging.ModPROVISION), hist)
			}
			return nil
		},
	})

	srv := cwmp.NewServer(cwmp.ServerOptions{
		BindIP:         netip.MustParseAddr("127.0.0.1"),
		Port:           port,
		Path:           "/",
		MaxBodyBytes:   1 << 20,
		SessionTimeout: 10 * time.Second,
		SessionManager: sm,
		HTTPLog:        logMgr.For(logging.ModHTTP),
		CWMPLog:        logMgr.For(logging.ModCWMP),
	})

	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("cwmp server start: %v", err)
	}
	h.srv = srv
	h.url = fmt.Sprintf("http://%s/", srv.Status().Addr)
	h.stopClean = func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Stop(shutCtx)
		_ = logMgr.Close()
	}
	t.Cleanup(h.stopClean)
	return h
}

func (h *testHarness) setMode(m config.OperatingMode) {
	h.modeMu.Lock()
	h.mode = m
	h.modeMu.Unlock()
}

func TestListenerLifecycleAndInformMonitorMode(t *testing.T) {
	h := newHarness(t, true)
	if h.srv.Status().State != dhcp.StateRunning {
		t.Fatalf("expected ACS running, got %s", h.srv.Status().State)
	}

	cpe := simulator.New(simulator.Options{
		URL:                   h.url,
		Model:                 "tr181",
		SerialNumber:          "MON-001",
		IncludeInformPassword: true,
		AuthHeader:            "Basic dXNlcjpzZWNyZXQ=",
	})
	res, err := cpe.RunSession(context.Background())
	if err != nil || !res.Terminated {
		t.Fatalf("RunSession failed: res=%+v err=%v", res, err)
	}

	dev, ok := h.reg.Get("001122-SimGateway-MON-001")
	if !ok {
		t.Fatalf("expected device registered")
	}
	if dev.DataModel != device.ModelTR181 || dev.InformCount != 1 {
		t.Fatalf("unexpected device state: %+v", dev)
	}
	if got := dev.Params["Device.ManagementServer.Password"].Value; got != security.RedactedPlaceholder {
		t.Fatalf("expected password redacted in cache, got %q", got)
	}

	// Verify Inspector & Logs contain zero plaintext credentials or Authorization headers.
	for _, e := range h.insp.List() {
		if strings.Contains(e.Payload, "example-sim-pw") || strings.Contains(e.Payload, "dXNlcjpzZWNyZXQ=") {
			t.Fatalf("inspector leaked secret:\n%s", e.Payload)
		}
	}

	h.stopClean()
	if h.srv.Status().State != dhcp.StateStopped {
		t.Fatalf("expected ACS stopped after Stop(), got %s", h.srv.Status().State)
	}
}

func TestCookieLessCPEFlow(t *testing.T) {
	h := newHarness(t, true)
	cpe := simulator.New(simulator.Options{
		URL:          h.url,
		Model:        "tr098",
		SerialNumber: "NOCOOKIE-01",
		NoCookies:    true,
	})
	res, err := cpe.RunSession(context.Background())
	if err != nil || !res.Terminated {
		t.Fatalf("cookie-less RunSession failed: res=%+v err=%v", res, err)
	}
	if len(res.RPCsSeen) < 2 || res.RPCsSeen[0] != "GetParameterNames" || res.RPCsSeen[1] != "GetParameterValues" {
		t.Fatalf("expected cookie-less CPE to receive [GetParameterNames GetParameterValues], saw %v", res.RPCsSeen)
	}
}

func TestApprovedProvisioningAndModeGate(t *testing.T) {
	h := newHarness(t, false)
	cpe := simulator.New(simulator.Options{
		URL:          h.url,
		Model:        "tr181",
		SerialNumber: "PROV-001",
		SPVStatus:    1,
	})

	// Initial session discovers CPE.
	if _, err := cpe.RunSession(context.Background()); err != nil {
		t.Fatal(err)
	}

	prof := config.Default().Profiles[0]
	prof.ACSURL = "http://target-acs.example.local:7547/"
	if err := prof.SetPassword("TargetLabPW!"); err != nil {
		t.Fatal(err)
	}
	devKey := "001122-SimGateway-PROV-001"
	_, err := h.q.Enqueue(queue.Task{
		DeviceKey:  devKey,
		Kind:       queue.KindProvisionProfile,
		ReadOnly:   false,
		Approved:   true,
		Profile:    &prof,
		MaxRetries: 2,
		ExpiresAt:  time.Now().Add(10 * time.Minute),
		DedupKey:   queue.ComputeProfileDedupKey(devKey, prof),
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// In Monitor mode, approved write task must NOT execute.
	resMon, err := cpe.RunSession(context.Background())
	if err != nil || len(resMon.RPCsSeen) != 0 {
		t.Fatalf("monitor mode must not run write RPCs: rpcs=%v err=%v", resMon.RPCsSeen, err)
	}

	// Switch to Provisioning mode: next session applies profile.
	h.setMode(config.ModeProvisioning)
	resProv, err := cpe.RunSession(context.Background())
	if err != nil || !resProv.Terminated {
		t.Fatalf("provisioning session failed: %v", err)
	}
	if got, _ := cpe.Param("Device.ManagementServer.URL"); got.Value != "http://target-acs.example.local:7547/" {
		t.Fatalf("CPE URL was not updated: %+v", got)
	}

	dev, _ := h.reg.Get(devKey)
	if dev.ProvisionStatus != device.ProvCommittedPending {
		t.Fatalf("expected ProvCommittedPending for Status=1, got %s", dev.ProvisionStatus)
	}
	hist := h.hist.List()
	if len(hist) != 1 || hist[0].DestinationVerified {
		t.Fatalf("unexpected history (DestinationVerified must remain false): %+v", hist)
	}
}

func TestReadOnlyURLAndFaultAndInterruptedSession(t *testing.T) {
	// 1. Read-only ManagementServer.URL -> ProvUnsupported without SPV.
	h1 := newHarness(t, false)
	h1.setMode(config.ModeProvisioning)
	cpeRO := simulator.New(simulator.Options{
		URL:          h1.url,
		Model:        "tr098",
		SerialNumber: "RO-001",
		ReadOnlyURL:  true,
	})
	_, _ = cpeRO.RunSession(context.Background())
	prof := config.Default().Profiles[0]
	_, _ = h1.q.Enqueue(queue.Task{
		DeviceKey:  "001122-SimGateway-RO-001",
		Kind:       queue.KindProvisionProfile,
		Approved:   true,
		Profile:    &prof,
		MaxRetries: 2,
		ExpiresAt:  time.Now().Add(time.Hour),
	}, time.Now())
	resRO, err := cpeRO.RunSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range resRO.RPCsSeen {
		if m == "SetParameterValues" {
			t.Fatalf("SetParameterValues must not be sent when URL is read-only")
		}
	}
	devRO, _ := h1.reg.Get("001122-SimGateway-RO-001")
	if devRO.ProvisionStatus != device.ProvUnsupported {
		t.Fatalf("expected ProvUnsupported, got %s", devRO.ProvisionStatus)
	}

	// 2. Fault injection -> ProvFault.
	h2 := newHarness(t, false)
	h2.setMode(config.ModeProvisioning)
	cpeF := simulator.New(simulator.Options{
		URL:             h2.url,
		Model:           "tr181",
		SerialNumber:    "FLT-001",
		InjectFaultCode: 9003,
	})
	_, _ = cpeF.RunSession(context.Background())
	_, _ = h2.q.Enqueue(queue.Task{
		DeviceKey:  "001122-SimGateway-FLT-001",
		Kind:       queue.KindProvisionProfile,
		Approved:   true,
		Profile:    &prof,
		MaxRetries: 2,
		ExpiresAt:  time.Now().Add(time.Hour),
	}, time.Now())
	_, _ = cpeF.RunSession(context.Background())
	devF, _ := h2.reg.Get("001122-SimGateway-FLT-001")
	if devF.ProvisionStatus != device.ProvFault {
		t.Fatalf("expected ProvFault, got %s", devF.ProvisionStatus)
	}

	// 3. Interrupted session -> requeued -> completes on next session.
	h3 := newHarness(t, false)
	h3.setMode(config.ModeProvisioning)
	cpeInt := simulator.New(simulator.Options{
		URL:          h3.url,
		Model:        "tr181",
		SerialNumber: "INT-001",
	})
	_, _ = cpeInt.RunSession(context.Background())
	_, _ = h3.q.Enqueue(queue.Task{
		DeviceKey:  "001122-SimGateway-INT-001",
		Kind:       queue.KindProvisionProfile,
		Approved:   true,
		Profile:    &prof,
		MaxRetries: 2,
		ExpiresAt:  time.Now().Add(time.Hour),
	}, time.Now())
	cpeInt.SetDropAfter(2) // Drops right after GPN is received by CPE (before replying to GPN).
	resDrop, err := cpeInt.RunSession(context.Background())
	if err != nil || !resDrop.Dropped {
		t.Fatalf("expected dropped session, got res=%+v err=%v", resDrop, err)
	}

	// Next session arrives: old in-flight task is requeued and completes cleanly.
	cpeInt.SetDropAfter(0)
	resRec, err := cpeInt.RunSession(context.Background())
	if err != nil || !resRec.Terminated {
		t.Fatalf("recovery session failed: res=%+v err=%v", resRec, err)
	}
	devInt, _ := h3.reg.Get("001122-SimGateway-INT-001")
	if devInt.ProvisionStatus != device.ProvApplied {
		t.Fatalf("expected ProvApplied after recovery session, got %s", devInt.ProvisionStatus)
	}
}

func TestTwentyConcurrentSimulatedCPEs(t *testing.T) {
	h := newHarness(t, true)
	h.setMode(config.ModeProvisioning)

	const n = 20
	var wg sync.WaitGroup
	errCh := make(chan error, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			model := "tr181"
			ns := "urn:dslforum-org:cwmp-1-2"
			if idx%2 == 0 {
				model = "tr098"
				ns = "urn:dslforum-org:cwmp-1-0"
			}
			sn := fmt.Sprintf("CONC-%02d", idx)
			cpe := simulator.New(simulator.Options{
				URL:           h.url,
				Model:         model,
				CWMPNamespace: ns,
				SerialNumber:  sn,
			})
			res, err := cpe.RunSession(context.Background())
			if err != nil || !res.Terminated {
				errCh <- fmt.Errorf("cpe %s failed: res=%+v err=%v", sn, res, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if h.reg.Count() != n {
		t.Fatalf("expected %d distinct devices, got %d", n, h.reg.Count())
	}
}

func TestFixturesParseCleanly(t *testing.T) {
	fixturesDir := filepath.Join("..", "fixtures")
	entries, err := os.ReadDir(fixturesDir)
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	if len(entries) < 3 {
		t.Fatalf("expected at least 3 XML fixtures")
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(fixturesDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cwmp.ParseSOAP(raw); err != nil {
			t.Fatalf("fixture %s failed ParseSOAP: %v", e.Name(), err)
		}
	}
}
