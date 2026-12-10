package usp_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/logging"
	"miniacs/internal/usp"
	"miniacs/tests/uspsim"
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

func TestProtoWireRoundTrip(t *testing.T) {
	msg := &usp.Msg{
		Header: usp.Header{MsgID: "m-100", MsgType: usp.MsgTypeGetSupportedDMResp},
		Body: usp.Body{
			Response: &usp.Response{
				GetSupportedDMResp: &usp.GetSupportedDMResp{
					ReqObjResults: []usp.GetSupportedDMReqObjResult{{
						ReqObjPath: "Device.DeviceInfo.",
						SupportedObjs: []usp.SupportedObjectResult{{
							SupportedObjPath: "Device.DeviceInfo.",
							SupportedParams: []usp.SupportedParamResult{{
								ParamName: "FriendlyName",
								Access:    1,
								ValueType: 8,
							}},
							SupportedCommands: []usp.SupportedCommandResult{{
								CommandName:    "Reboot()",
								InputArgNames:  []string{"Delay"},
								OutputArgNames: []string{"Status"},
								CommandType:    2,
							}},
						}},
					}},
				},
			},
		},
	}
	rec := &usp.Record{
		Version: "1.3",
		ToID:    "proto::ctrl",
		FromID:  "os::agent1",
		NoSessionContext: &usp.NoSessionContextRecord{
			Payload: msg.Marshal(),
		},
	}
	wire := rec.Marshal()
	decRec, err := usp.UnmarshalRecord(wire)
	if err != nil {
		t.Fatalf("UnmarshalRecord: %v", err)
	}
	if decRec.ToID != "proto::ctrl" || decRec.FromID != "os::agent1" || decRec.NoSessionContext == nil {
		t.Fatalf("decoded record mismatch: %+v", decRec)
	}
	decMsg, err := usp.UnmarshalMsg(decRec.NoSessionContext.Payload)
	if err != nil {
		t.Fatalf("UnmarshalMsg: %v", err)
	}
	if decMsg.Header.MsgID != "m-100" || decMsg.Header.MsgType != usp.MsgTypeGetSupportedDMResp {
		t.Fatalf("decoded header mismatch: %+v", decMsg.Header)
	}
	dm := decMsg.Body.Response.GetSupportedDMResp
	if len(dm.ReqObjResults) != 1 || dm.ReqObjResults[0].SupportedObjs[0].SupportedParams[0].ParamName != "FriendlyName" {
		t.Fatalf("decoded GetSupportedDMResp mismatch: %+v", dm)
	}

	// Verify Error fixed32 round-trip.
	errMsg := &usp.Msg{
		Header: usp.Header{MsgID: "e-1", MsgType: usp.MsgTypeError},
		Body:   BodyError(7026, "Invalid path", []usp.ParamError{{ParamPath: "Device.Bad.", ErrCode: 7026, ErrMsg: "missing"}}),
	}
	decErr, err := usp.UnmarshalMsg(errMsg.Marshal())
	if err != nil || decErr.Body.Error == nil || decErr.Body.Error.ErrCode != 7026 || len(decErr.Body.Error.ParamErrs) != 1 {
		t.Fatalf("decoded Error mismatch: %+v err=%v", decErr, err)
	}
}

func BodyError(code uint32, msg string, perrs []usp.ParamError) usp.Body {
	return usp.Body{
		Error: &usp.Error{
			ErrCode:   code,
			ErrMsg:    msg,
			ParamErrs: perrs,
		},
	}
}

func TestAutoTLSAndCustomCertLoader(t *testing.T) {
	dir := t.TempDir()
	tlsCfg, info, err := usp.LoadOrGenerateTLSConfig(usp.TLSOptions{
		Enabled:   true,
		Mode:      "auto",
		LocalIP:   "127.0.0.1",
		Hostnames: []string{"acs.miniacs.lab"},
		CertDir:   dir,
	})
	if err != nil {
		t.Fatalf("auto TLS: %v", err)
	}
	if tlsCfg == nil || len(tlsCfg.Certificates) != 1 || info.CAPEMPath == "" {
		t.Fatalf("unexpected auto cert info: %+v", info)
	}

	// Load those generated cert+key+CA back via custom mode with mTLS option.
	customCfg, customInfo, err := usp.LoadOrGenerateTLSConfig(usp.TLSOptions{
		Enabled:           true,
		Mode:              "custom",
		CertPath:          info.CertPEMPath,
		KeyPath:           filepath.Join(dir, "miniacs-usp-server.key"),
		CAPath:            info.CAPEMPath,
		RequireClientCert: true,
	})
	if err != nil {
		t.Fatalf("custom TLS: %v", err)
	}
	if customCfg.ClientAuth != tls.RequireAndVerifyClientCert || customInfo.Mode != "custom" {
		t.Fatalf("unexpected custom TLS config/info: %+v", customInfo)
	}
}

func TestControllerWebSocketTLSAndTR469Check(t *testing.T) {
	certDir := t.TempDir()
	wsPort := freeTCPPort(t)
	logMgr := logging.NewManager(logging.Options{Level: logging.LevelDebug})
	defer logMgr.Close()
	reg := device.NewRegistry()
	insp := cwmp.NewInspector(200)

	ctrl := usp.NewController(usp.Options{
		BindIP:               netip.MustParseAddr("127.0.0.1"),
		ControllerEndpointID: "proto::miniacs-controller",
		WSEnabled:            true,
		WSPort:               wsPort,
		WSPath:               "/usp",
		WSAuthUser:           "lab",
		WSAuthPass:           "wspass123",
		TLS: usp.TLSOptions{
			Enabled:   true,
			Mode:      "auto",
			LocalIP:   "127.0.0.1",
			Hostnames: []string{"acs.miniacs.lab"},
			CertDir:   certDir,
		},
		AutoDiscoverOnConnect: false,
		RequestTimeout:        5 * time.Second,
		Registry:              reg,
		Inspector:             insp,
		Logger:                logMgr.For(logging.ModUSP),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}
	defer ctrl.Stop(context.Background())

	caFile := filepath.Join(t.TempDir(), "exported-ca.pem")
	if err := ctrl.ExportCACert(caFile); err != nil {
		t.Fatalf("ExportCACert: %v", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse exported CA PEM")
	}

	sim := uspsim.NewAgent("os::10E840-WS01", "proto::miniacs-controller")
	defer sim.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", wsPort)
	if err := sim.ConnectWS(ctx, addr, "/usp", "lab", "wspass123", &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}); err != nil {
		t.Fatalf("sim.ConnectWS: %v", err)
	}

	// Wait for Boot Notify registration.
	waitForAgent(t, ctrl, sim.EndpointID)

	// Full tree discovery populates params, writability, types, and supported commands.
	if n, err := ctrl.DiscoverAgent(ctx, sim.EndpointID, "Device."); err != nil || n == 0 {
		t.Fatalf("DiscoverAgent: n=%d err=%v", n, err)
	}

	// Run TR-469 Quick Check (writes enabled -> all checks pass!).
	rep, err := ctrl.RunTR469Check(ctx, sim.EndpointID, true)
	if err != nil {
		t.Fatalf("RunTR469Check: %v", err)
	}
	if rep.Failed != 0 || rep.Passed < 6 {
		t.Fatalf("expected all 6 TR-469 checks to pass, got %+v", rep)
	}

	// Test Set, Add, Delete, Operate over WSS.
	if err := ctrl.Set(ctx, sim.EndpointID, "Device.WiFi.SSID.1.", map[string]string{"SSID": "Updated-USP-WiFi"}, false); err != nil {
		t.Fatalf("Set: %v", err)
	}
	newInst, err := ctrl.Add(ctx, sim.EndpointID, "Device.WiFi.SSID.", map[string]string{"SSID": "Guest-USP"})
	if err != nil || newInst == "" {
		t.Fatalf("Add failed: inst=%q err=%v", newInst, err)
	}
	opRes, err := ctrl.Operate(ctx, sim.EndpointID, "Device.DeviceInfo.X_PingTest()", map[string]string{"Host": "8.8.8.8"})
	if err != nil || opRes.OutputArgs["Echo"] != "8.8.8.8" {
		t.Fatalf("Operate failed: res=%+v err=%v", opRes, err)
	}
	if _, err := ctrl.Delete(ctx, sim.EndpointID, []string{newInst}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	dev, ok := reg.Get(sim.EndpointID)
	if !ok || dev.Protocol != device.ProtoUSPWS || !dev.Online {
		t.Fatalf("unexpected registry device: %+v", dev)
	}
	if dev.Params["Device.WiFi.SSID.1.SSID"].DisplayValue(true) != "Updated-USP-WiFi" {
		t.Fatalf("expected Updated-USP-WiFi in registry, got %+v", dev.Params["Device.WiFi.SSID.1.SSID"])
	}
	// Sensitive param redacted in Inspector & registry.
	if dev.Params["Device.LocalAgent.Password"].DisplayValue(false) != "***REDACTED***" {
		t.Fatalf("expected redacted password in registry")
	}
	if entries := insp.List(); len(entries) == 0 {
		t.Fatalf("expected Inspector entries recorded for USP traffic")
	}
}

func TestControllerMQTT311AndMQTT50BuiltInBroker(t *testing.T) {
	mqttPort := freeTCPPort(t)
	reg := device.NewRegistry()
	ctrl := usp.NewController(usp.Options{
		BindIP:                netip.MustParseAddr("127.0.0.1"),
		ControllerEndpointID:  "proto::miniacs-controller",
		MQTTEnabled:           true,
		MQTTPort:              mqttPort,
		MQTTControllerTopic:   "usp/controller/miniacs",
		MQTTAgentTopicPrefix:  "usp/agent/",
		MQTTAuthUser:          "mqttu",
		MQTTAuthPass:          "mqttp",
		AutoDiscoverOnConnect: false,
		RequestTimeout:        5 * time.Second,
		Registry:              reg,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("ctrl.Start MQTT: %v", err)
	}
	defer ctrl.Stop(context.Background())

	addr := fmt.Sprintf("127.0.0.1:%d", mqttPort)

	// 1. MQTT 5.0 Agent (uses native Response Topic)
	simV5 := uspsim.NewAgent("os::10E840-MQTT5", "proto::miniacs-controller")
	defer simV5.Close()
	if err := simV5.ConnectMQTT(ctx, addr, "usp/controller/miniacs", "usp/agent/mqtt5", "mqttu", "mqttp", 5, nil); err != nil {
		t.Fatalf("ConnectMQTT v5: %v", err)
	}
	waitForAgent(t, ctrl, simV5.EndpointID)
	valsV5, err := ctrl.Get(ctx, simV5.EndpointID, []string{"Device.DeviceInfo.SoftwareVersion"})
	if err != nil || valsV5["Device.DeviceInfo.SoftwareVersion"] != "3.69.1-sim" {
		t.Fatalf("MQTT 5.0 Get failed: %+v err=%v", valsV5, err)
	}

	// 2. MQTT 3.1.1 Agent (uses OB-USP-Agent /reply-to= topic encoding)
	simV3 := uspsim.NewAgent("os::10E840-MQTT3", "proto::miniacs-controller")
	defer simV3.Close()
	if err := simV3.ConnectMQTT(ctx, addr, "usp/controller/miniacs", "usp/agent/mqtt3", "mqttu", "mqttp", 4, nil); err != nil {
		t.Fatalf("ConnectMQTT v3.1.1: %v", err)
	}
	waitForAgent(t, ctrl, simV3.EndpointID)
	if err := ctrl.Set(ctx, simV3.EndpointID, "Device.DeviceInfo.", map[string]string{"FriendlyName": "MQTT3-Box"}, false); err != nil {
		t.Fatalf("MQTT 3.1.1 Set failed: %v", err)
	}
	valsV3, err := ctrl.Get(ctx, simV3.EndpointID, []string{"Device.DeviceInfo.FriendlyName"})
	if err != nil || valsV3["Device.DeviceInfo.FriendlyName"] != "MQTT3-Box" {
		t.Fatalf("MQTT 3.1.1 Get failed: %+v err=%v", valsV3, err)
	}
}

func TestControllerSTOMP12MTP(t *testing.T) {
	stompPort := freeTCPPort(t)
	reg := device.NewRegistry()
	ctrl := usp.NewController(usp.Options{
		BindIP:                netip.MustParseAddr("127.0.0.1"),
		ControllerEndpointID:  "proto::miniacs-controller",
		STOMPEnabled:          true,
		STOMPPort:             stompPort,
		STOMPControllerDest:   "/queue/usp/controller/miniacs",
		STOMPAgentDestPrefix:  "/queue/usp/agent/",
		STOMPAuthUser:         "stompu",
		STOMPAuthPass:         "stompp",
		AutoDiscoverOnConnect: false,
		RequestTimeout:        5 * time.Second,
		Registry:              reg,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("ctrl.Start STOMP: %v", err)
	}
	defer ctrl.Stop(context.Background())

	sim := uspsim.NewAgent("os::10E840-STOMP1", "proto::miniacs-controller")
	defer sim.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", stompPort)
	if err := sim.ConnectSTOMP(ctx, addr, "acs.miniacs.lab", "/queue/usp/controller/miniacs", "/queue/usp/agent/stomp1", "stompu", "stompp", nil); err != nil {
		t.Fatalf("ConnectSTOMP: %v", err)
	}
	waitForAgent(t, ctrl, sim.EndpointID)

	if _, err := ctrl.Operate(ctx, sim.EndpointID, "Device.Reboot()", nil); err != nil {
		t.Fatalf("STOMP Operate Reboot failed: %v", err)
	}
	if sim.Reboots != 1 {
		t.Fatalf("expected simulator Reboots=1, got %d", sim.Reboots)
	}
}

func waitForAgent(t *testing.T, ctrl *usp.Controller, eid string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, ag := range ctrl.Status().Agents {
			if ag.EndpointID == eid && !strings.HasPrefix(ag.LastActivity.String(), "0001") {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for USP agent %q", eid)
}
