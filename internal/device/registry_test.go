package device

import (
	"testing"
	"time"

	"miniacs/internal/security"
)

func TestRegistryUpsertAndSecretRedaction(t *testing.T) {
	reg := NewRegistry()
	now := time.Now()

	dev, isNew := reg.UpsertFromInform(InformInfo{
		Manufacturer:  "Acme",
		OUI:           "001122",
		ProductClass:  "IGD",
		SerialNumber:  "SN001",
		CWMPVersion:   "1.2",
		CWMPNamespace: "urn:dslforum-org:cwmp-1-2",
		IPAddress:     "192.168.77.100",
		Events:        []string{"0 BOOTSTRAP", "1 BOOT"},
		Params: []ParamUpdate{
			{Name: "InternetGatewayDevice.DeviceInfo.HardwareVersion", Value: "HW-1.0"},
			{Name: "InternetGatewayDevice.DeviceInfo.SoftwareVersion", Value: "SW-2.1"},
			{Name: "InternetGatewayDevice.ManagementServer.ConnectionRequestURL", Value: "http://192.168.77.100:7547/cr"},
			{Name: "InternetGatewayDevice.ManagementServer.Password", Value: "secret-cpe-pw"},
		},
		Now: now,
	})
	if !isNew {
		t.Fatalf("expected isNew=true")
	}
	if dev.DataModel != ModelTR098 {
		t.Fatalf("expected TR-098, got %s", dev.DataModel)
	}
	if dev.HardwareVersion != "HW-1.0" || dev.SoftwareVersion != "SW-2.1" {
		t.Fatalf("unexpected hw/sw versions: %+v", dev)
	}
	entry := dev.Params["InternetGatewayDevice.ManagementServer.Password"]
	if entry.Value != security.RedactedPlaceholder {
		t.Fatalf("password must be redacted by default, got %q", entry.Value)
	}
	if entry.DisplayValue(false) != security.RedactedPlaceholder {
		t.Fatalf("DisplayValue(false) must be redacted, got %q", entry.DisplayValue(false))
	}
	if entry.DisplayValue(true) != "secret-cpe-pw" {
		t.Fatalf("DisplayValue(true) must return raw value, got %q", entry.DisplayValue(true))
	}

	// Second Inform updates count and preserves FirstSeen.
	dev2, isNew2 := reg.UpsertFromInform(InformInfo{
		OUI:          "001122",
		ProductClass: "IGD",
		SerialNumber: "SN001",
		Events:       []string{"2 PERIODIC"},
		Now:          now.Add(10 * time.Second),
	})
	if isNew2 || dev2.InformCount != 2 || !dev2.FirstSeen.Equal(now) {
		t.Fatalf("unexpected second upsert: isNew=%v count=%d", isNew2, dev2.InformCount)
	}
}
