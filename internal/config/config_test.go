package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultValidates(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default() failed validation: %v", err)
	}
	if got := cfg.ACSURL(); got != "http://acs.miniacs.lab:7547/" {
		t.Fatalf("unexpected default ACSURL: %s", got)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"non-contiguous mask", func(c *Config) { c.Network.SubnetMask = "255.0.255.0" }},
		{"local IP in pool", func(c *Config) { c.Network.LocalIP = "192.168.77.150" }},
		{"pool start > end", func(c *Config) { c.DHCP.PoolStart = "192.168.77.210" }},
		{"pool outside subnet", func(c *Config) { c.DHCP.PoolEnd = "192.168.78.10" }},
		{"lease too short", func(c *Config) { c.DHCP.LeaseSeconds = 10 }},
		{"bad ACS port", func(c *Config) { c.ACS.Port = 70000 }},
		{"bad ACS path", func(c *Config) { c.ACS.Path = "cwmp" }},
		{"bad DNS hostname", func(c *Config) { c.DNS.ACSHostname = "bad host!" }},
		{"bad profile URL", func(c *Config) { c.Profiles[0].ACSURL = "ftp://acs.local" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestAtomicSaveAndDPAPIPasswordProtection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "MiniACS", "config.json")

	cfg := Default()
	secret := "ExampleLabPass123!"
	if err := cfg.Profiles[0].SetPassword(secret); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("plaintext password appeared in saved JSON:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), "password_dpapi") {
		t.Fatalf("expected password_dpapi field in saved JSON")
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, err := loaded.Profiles[0].GetPassword()
	if err != nil {
		t.Fatalf("GetPassword: %v", err)
	}
	if got != secret {
		t.Fatalf("password mismatch after Load: got %q, want %q", got, secret)
	}
}

func TestConnReqDPAPIRoundTripAndLegacyDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := Default()
	defPass := "DefaultCR-Secret!"
	devPass := "DeviceCR-Secret!"
	if err := cfg.ACS.SetDefaultConnReq("lab-default", defPass); err != nil {
		t.Fatalf("SetDefaultConnReq: %v", err)
	}
	if err := cfg.ACS.SetDeviceConnReq("001122-IGD-SN1", "dev-user", devPass); err != nil {
		t.Fatalf("SetDeviceConnReq: %v", err)
	}
	cfg.GUI.UIScale = 1.25
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), defPass) || strings.Contains(string(raw), devPass) {
		t.Fatalf("plaintext ConnectionRequest password leaked in JSON:\n%s", string(raw))
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	du, dp, err := loaded.ACS.DefaultConnReq()
	if err != nil || du != "lab-default" || dp != defPass {
		t.Fatalf("default ConnReq mismatch: u=%q p=%q err=%v", du, dp, err)
	}
	vu, vp, ok := loaded.ACS.DeviceConnReq("001122-IGD-SN1")
	if !ok || vu != "dev-user" || vp != devPass {
		t.Fatalf("device ConnReq mismatch: ok=%v u=%q p=%q", ok, vu, vp)
	}

	// Old config missing auto_summon, auto_discover_tree, and ui_scale should inherit defaults.
	legacyPath := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(legacyPath, []byte(`{"acs":{"port":7547,"path":"/","session_timeout_sec":30,"max_body_bytes":1048576},"gui":{"theme":"dark"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if !legacy.ACS.AutoSummon || !legacy.ACS.AutoDiscoverTree || legacy.GUI.UIScale != 1.0 {
		t.Fatalf("legacy config failed default inheritance: autoSummon=%v autoDiscover=%v scale=%v",
			legacy.ACS.AutoSummon, legacy.ACS.AutoDiscoverTree, legacy.GUI.UIScale)
	}

	if NormalizeUIScale(0) != 1.0 || NormalizeUIScale(0.3) != 0.7 || NormalizeUIScale(3.5) != 2.0 || NormalizeUIScale(1.15) != 1.15 {
		t.Fatal("NormalizeUIScale clamp failed")
	}
}

func TestPortDetectAndCatchAllDNSValidationAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := Default()
	cfg.DNS.CatchAll = true
	cfg.PortDetect.ProbePorts = "7547, 8000-8010"
	cfg.PortDetect.RawPortFilter = "7000-9000"
	cfg.PortDetect.Verbose = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.DNS.CatchAll || !loaded.PortDetect.Verbose || loaded.PortDetect.RawPortFilter != "7000-9000" {
		t.Fatalf("round-trip mismatch: dns=%+v portdetect=%+v", loaded.DNS, loaded.PortDetect)
	}

	// Bad probe range
	badRange := Default()
	badRange.PortDetect.ProbePorts = "9000-8000"
	if err := badRange.Validate(); err == nil {
		t.Fatal("expected Validate error for reversed port range")
	}

	// Exceeding MaxProbeListeners when EnableProbe=true
	tooMany := Default()
	tooMany.PortDetect.EnableProbe = true
	tooMany.PortDetect.ProbePorts = "1-3000"
	if err := tooMany.Validate(); err == nil {
		t.Fatal("expected Validate error when probe ports exceed MaxProbeListeners")
	}
}

func TestLabNetAndDNSForwardValidation(t *testing.T) {
	cfg := Default()
	cfg.DNS.ForwardEnabled = true
	cfg.DNS.UpstreamServer = "8.8.8.8:53"
	cfg.LabNet.NTPEnabled = true
	cfg.LabNet.NTPPort = 123
	cfg.LabNet.ICMPEnabled = true
	cfg.LabNet.ICMPTargets = "8.8.8.8, 1.1.1.1"
	cfg.LabNet.ProxyEnabled = true
	cfg.LabNet.ProxyRules = []ProxyRuleConfig{{ListenPort: 7547, TargetAddr: "10.0.0.5:7547", Enabled: true}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid LabNet/DNS forward config, got %v", err)
	}

	badICMP := Default()
	badICMP.LabNet.ICMPTargets = "not-an-ip"
	if err := badICMP.Validate(); err == nil {
		t.Fatal("expected error for invalid ICMP target")
	}

	badProxy := Default()
	badProxy.LabNet.ProxyRules = []ProxyRuleConfig{{ListenPort: 8080, TargetAddr: "missing-port", Enabled: true}}
	if err := badProxy.Validate(); err == nil {
		t.Fatal("expected error for invalid proxy target")
	}
}

func TestUSPConfigDPAPIAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := Default()
	cfg.USP.Enabled = true
	cfg.USP.WSAuthUser = "wsuser"
	if err := cfg.USP.SetWSAuthPass("ws-secret-pass"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.USP.SetMQTTAuthPass("mqtt-secret-pass"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.USP.SetSTOMPAuthPass("stomp-secret-pass"); err != nil {
		t.Fatal(err)
	}
	cfg.DHCP.USPDiscovery = true
	cfg.DHCP.USPDiscoveryMTP = "mqtt"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid USP config, got %v", err)
	}
	if got := cfg.USPControllerURL("ws"); got != "ws://acs.miniacs.lab:8088/usp" {
		t.Fatalf("unexpected WS URL: %s", got)
	}
	if got := cfg.USPControllerURL("mqtt"); got != "mqtt://acs.miniacs.lab:1883/usp/controller/miniacs" {
		t.Fatalf("unexpected MQTT URL: %s", got)
	}
	cfg.USP.TLSEnabled = true
	if got := cfg.USPControllerURL("ws"); got != "wss://acs.miniacs.lab:8088/usp" {
		t.Fatalf("unexpected WSS URL: %s", got)
	}

	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "ws-secret-pass") || strings.Contains(string(raw), "mqtt-secret-pass") || strings.Contains(string(raw), "stomp-secret-pass") {
		t.Fatalf("USP secret leaked into JSON:\n%s", string(raw))
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	wp, _ := loaded.USP.WSAuthPass()
	mp, _ := loaded.USP.MQTTAuthPass()
	sp, _ := loaded.USP.STOMPAuthPass()
	if wp != "ws-secret-pass" || mp != "mqtt-secret-pass" || sp != "stomp-secret-pass" {
		t.Fatalf("USP secrets round-trip mismatch: %q %q %q", wp, mp, sp)
	}

	badTLS := Default()
	badTLS.USP.TLSEnabled = true
	badTLS.USP.TLSMode = "custom"
	if err := badTLS.Validate(); err == nil {
		t.Fatal("expected error when custom TLS enabled without cert path")
	}
}
