package cwmp

import (
	"errors"
	"strings"
	"testing"
)

func TestParseSOAPNamespacesAndVersions(t *testing.T) {
	versions := []struct {
		ns      string
		wantVer string
	}{
		{"urn:dslforum-org:cwmp-1-0", "1.0"},
		{"urn:dslforum-org:cwmp-1-1", "1.1"},
		{"urn:dslforum-org:cwmp-1-2", "1.2"},
		{"urn:dslforum-org:cwmp-1-3", "1.3"},
		{"urn:dslforum-org:cwmp-1-4", "1.4"},
	}
	for _, tc := range versions {
		xmlDoc := `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="` + tc.ns + `">
  <soapenv:Header>
    <cwmp:ID soapenv:mustUnderstand="1">1001</cwmp:ID>
  </soapenv:Header>
  <soapenv:Body>
    <cwmp:Inform>
      <DeviceId>
        <Manufacturer>Acme</Manufacturer>
        <OUI>001122</OUI>
        <ProductClass>Gateway</ProductClass>
        <SerialNumber>SN123</SerialNumber>
      </DeviceId>
      <Event>
        <EventStruct><EventCode>0 BOOTSTRAP</EventCode><CommandKey/></EventStruct>
      </Event>
      <MaxEnvelopes>1</MaxEnvelopes>
      <CurrentTime>2026-12-02T12:00:00Z</CurrentTime>
      <RetryCount>0</RetryCount>
      <ParameterList>
        <ParameterValueStruct><Name>Device.DeviceInfo.SoftwareVersion</Name><Value>1.0.0</Value></ParameterValueStruct>
      </ParameterList>
    </cwmp:Inform>
  </soapenv:Body>
</soapenv:Envelope>`

		env, err := ParseSOAP([]byte(xmlDoc))
		if err != nil {
			t.Fatalf("ParseSOAP(%s) failed: %v", tc.ns, err)
		}
		if env.CWMPVersion != tc.wantVer || env.CWMPNS != tc.ns {
			t.Fatalf("version mismatch: got (%s, %s), want (%s, %s)", env.CWMPVersion, env.CWMPNS, tc.wantVer, tc.ns)
		}
		if env.HeaderID != "1001" || env.Method != "Inform" || env.Inform == nil {
			t.Fatalf("unexpected parsed fields: %+v", env)
		}
		if env.Inform.DeviceId.SerialNumber != "SN123" || len(env.Inform.Event) != 1 || env.Inform.Event[0].EventCode != "0 BOOTSTRAP" {
			t.Fatalf("unexpected Inform body: %+v", env.Inform)
		}

		// Verify InformResponse preserves the CPE's CWMP namespace.
		resp := string(BuildInformResponse(env.CWMPNS, env.HeaderID, 1))
		if !strings.Contains(resp, tc.ns) || !strings.Contains(resp, `<cwmp:ID soap-env:mustUnderstand="1">1001</cwmp:ID>`) {
			t.Fatalf("InformResponse missing namespace or ID:\n%s", resp)
		}
	}
}

func TestParseSOAPRejectsDoctypeAndDeepXML(t *testing.T) {
	doctype := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "bar">]><Envelope><Body><Inform/></Body></Envelope>`
	_, err := ParseSOAP([]byte(doctype))
	if !errors.Is(err, ErrDirectiveForbidden) {
		t.Fatalf("expected ErrDirectiveForbidden, got %v", err)
	}

	deep := strings.Repeat("<a>", 70) + strings.Repeat("</a>", 70)
	_, err = ParseSOAP([]byte(deep))
	if !errors.Is(err, ErrXMLTooDeep) {
		t.Fatalf("expected ErrXMLTooDeep, got %v", err)
	}
}

func TestBuildSetParameterValuesAndFaultDecode(t *testing.T) {
	spv := string(BuildSetParameterValues("urn:dslforum-org:cwmp-1-2", "id-9", "miniacs-1", []SetParam{
		{Name: "Device.ManagementServer.URL", Value: "http://acs.example.local:7547/", Type: "xsd:string"},
		{Name: "Device.ManagementServer.PeriodicInformEnable", Value: "1", Type: "xsd:boolean"},
		{Name: "Device.ManagementServer.PeriodicInformInterval", Value: "300", Type: "xsd:unsignedInt"},
	}))
	if !strings.Contains(spv, `soap-enc:arrayType="cwmp:ParameterValueStruct[3]"`) {
		t.Fatalf("missing arrayType:\n%s", spv)
	}
	if !strings.Contains(spv, `xsi:type="xsd:boolean"`) {
		t.Fatalf("missing xsd:boolean type:\n%s", spv)
	}

	faultXML := `<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header><cwmp:ID>id-9</cwmp:ID></soap-env:Header>
  <soap-env:Body>
    <soap-env:Fault>
      <faultcode>Client</faultcode>
      <faultstring>CWMP fault</faultstring>
      <detail>
        <cwmp:Fault>
          <FaultCode>9008</FaultCode>
          <FaultString>Attempt to set a non-writable parameter</FaultString>
          <SetParameterValuesFault>
            <ParameterName>Device.ManagementServer.URL</ParameterName>
            <FaultCode>9008</FaultCode>
            <FaultString>Read-only</FaultString>
          </SetParameterValuesFault>
        </cwmp:Fault>
      </detail>
    </soap-env:Fault>
  </soap-env:Body>
</soap-env:Envelope>`

	env, err := ParseSOAP([]byte(faultXML))
	if err != nil {
		t.Fatalf("ParseSOAP fault failed: %v", err)
	}
	if env.Fault == nil || env.Fault.CWMPFaultCode != 9008 || len(env.Fault.SetParameterValuesFaults) != 1 {
		t.Fatalf("unexpected fault decode: %+v", env.Fault)
	}
}

func TestBuildAndParseAddDeleteRebootResetDownload(t *testing.T) {
	ns := "urn:dslforum-org:cwmp-1-2"

	addEnv, err := ParseSOAP(BuildAddObject(ns, "a1", "Device.Cellular.Interface.1.X_NRCellLocked.", "miniacs-1"))
	if err != nil || addEnv.AddObjectReq == nil || addEnv.AddObjectReq.ObjectName != "Device.Cellular.Interface.1.X_NRCellLocked." {
		t.Fatalf("AddObject roundtrip failed: env=%+v err=%v", addEnv, err)
	}

	delEnv, err := ParseSOAP(BuildDeleteObject(ns, "d1", "Device.Cellular.Interface.1.X_NRCellLocked.2.", "miniacs-2"))
	if err != nil || delEnv.DeleteObjectReq == nil || delEnv.DeleteObjectReq.ObjectName != "Device.Cellular.Interface.1.X_NRCellLocked.2." {
		t.Fatalf("DeleteObject roundtrip failed: env=%+v err=%v", delEnv, err)
	}

	rebEnv, err := ParseSOAP(BuildReboot(ns, "r1", "reboot-1"))
	if err != nil || rebEnv.RebootReq == nil || rebEnv.RebootReq.CommandKey != "reboot-1" {
		t.Fatalf("Reboot roundtrip failed: env=%+v err=%v", rebEnv, err)
	}

	rstEnv, err := ParseSOAP(BuildFactoryReset(ns, "f1"))
	if err != nil || rstEnv.Method != "FactoryReset" {
		t.Fatalf("FactoryReset roundtrip failed: env=%+v err=%v", rstEnv, err)
	}

	dlEnv, err := ParseSOAP(BuildDownload(ns, "dl1", DownloadRequest{
		CommandKey:     "dl-cmd",
		FileType:       "1 Firmware Upgrade Image",
		URL:            "http://192.168.77.1:7547/files/abc/fw.bin",
		FileSize:       1024,
		TargetFileName: "fw.bin",
	}))
	if err != nil || dlEnv.DownloadReq == nil || dlEnv.DownloadReq.FileSize != 1024 || dlEnv.DownloadReq.TargetFileName != "fw.bin" {
		t.Fatalf("Download roundtrip failed: env=%+v err=%v", dlEnv, err)
	}

	addRespXML := `<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="` + ns + `"><soap-env:Body><cwmp:AddObjectResponse><InstanceNumber>4</InstanceNumber><Status>0</Status></cwmp:AddObjectResponse></soap-env:Body></soap-env:Envelope>`
	addResp, err := ParseSOAP([]byte(addRespXML))
	if err != nil || addResp.AddObjectResp == nil || addResp.AddObjectResp.InstanceNumber != 4 {
		t.Fatalf("AddObjectResponse decode failed: env=%+v err=%v", addResp, err)
	}

	gpvXML := `<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:cwmp="` + ns + `">
  <soap-env:Body>
    <cwmp:GetParameterValuesResponse>
      <ParameterList>
        <ParameterValueStruct><Name>Device.ManagementServer.PeriodicInformInterval</Name><Value xsi:type="xsd:unsignedInt">300</Value></ParameterValueStruct>
        <ParameterValueStruct><Name>Device.ManagementServer.PeriodicInformEnable</Name><Value xsi:type="xsd:boolean">1</Value></ParameterValueStruct>
      </ParameterList>
    </cwmp:GetParameterValuesResponse>
  </soap-env:Body>
</soap-env:Envelope>`
	gpvEnv, err := ParseSOAP([]byte(gpvXML))
	if err != nil || gpvEnv.GetParameterValuesResp == nil || len(gpvEnv.GetParameterValuesResp.ParameterList) != 2 {
		t.Fatalf("GPV parse failed: env=%+v err=%v", gpvEnv, err)
	}
	if got := gpvEnv.GetParameterValuesResp.ParameterList[0]; got.Name != "Device.ManagementServer.PeriodicInformInterval" || got.Value != "300" || got.Type != "xsd:unsignedInt" {
		t.Fatalf("unexpected typed param 0: %+v", got)
	}
	if got := gpvEnv.GetParameterValuesResp.ParameterList[1]; got.Type != "xsd:boolean" || got.Value != "1" {
		t.Fatalf("unexpected typed param 1: %+v", got)
	}
}
