package security

import (
	"strings"
	"testing"
)

func TestIsSensitiveKey(t *testing.T) {
	cases := []struct {
		key  string
		want bool
	}{
		{"InternetGatewayDevice.ManagementServer.Password", true},
		{"Device.ManagementServer.ConnectionRequestPassword", true},
		{"Device.WiFi.AccessPoint.1.Security.KeyPassphrase", true},
		{"PreSharedKey", true},
		{"psk", true},
		{"WEPKey", true},
		{"AuthToken", true},
		{"Authorization", true},
		{"Device.ManagementServer.URL", false},
		{"Device.ManagementServer.Username", false},
		{"SerialNumber", false},
	}
	for _, tc := range cases {
		if got := IsSensitiveKey(tc.key); got != tc.want {
			t.Errorf("IsSensitiveKey(%q) = %v, want %v", tc.key, got, tc.want)
		}
	}
}

func TestRedactString(t *testing.T) {
	ClearSecrets()
	t.Cleanup(ClearSecrets)
	RegisterSecret("Sup3rS3cret!")

	in := "Authorization: Basic dXNlcjpwYXNz\nurl=http://acs.local password=mysecretpass\nbody has Sup3rS3cret! inside"
	out := RedactString(in)
	if strings.Contains(out, "dXNlcjpwYXNz") {
		t.Fatalf("authorization header leaked: %s", out)
	}
	if strings.Contains(out, "mysecretpass") {
		t.Fatalf("password kv leaked: %s", out)
	}
	if strings.Contains(out, "Sup3rS3cret!") {
		t.Fatalf("registered secret leaked: %s", out)
	}
	if strings.Count(out, RedactedPlaceholder) < 3 {
		t.Fatalf("expected 3 redaction placeholders, got: %s", out)
	}
}

func TestRedactXML(t *testing.T) {
	ClearSecrets()
	t.Cleanup(ClearSecrets)
	RegisterSecret("registered-lab-pw")

	xmlIn := `<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Body>
    <cwmp:SetParameterValues>
      <ParameterList>
        <ParameterValueStruct>
          <Name>Device.ManagementServer.URL</Name>
          <Value>http://acs.example.local:7547/</Value>
        </ParameterValueStruct>
        <ParameterValueStruct>
          <Name>Device.ManagementServer.Password</Name>
          <Value>example-password-123</Value>
        </ParameterValueStruct>
        <ParameterValueStruct>
          <Name>Device.WiFi.KeyPassphrase</Name>
          <Value>registered-lab-pw</Value>
        </ParameterValueStruct>
      </ParameterList>
    </cwmp:SetParameterValues>
  </soap-env:Body>
</soap-env:Envelope>`

	out := string(RedactXML([]byte(xmlIn)))
	if strings.Contains(out, "example-password-123") || strings.Contains(out, "registered-lab-pw") {
		t.Fatalf("password leaked in redacted XML:\n%s", out)
	}
	if !strings.Contains(out, "http://acs.example.local:7547/") {
		t.Fatalf("non-sensitive URL should remain intact:\n%s", out)
	}
	if strings.Count(out, RedactedPlaceholder) != 2 {
		t.Fatalf("expected 2 redacted values, got:\n%s", out)
	}
}

func TestRedactXMLMalformedFallback(t *testing.T) {
	in := `<ParameterValueStruct><Name>InternetGatewayDevice.ManagementServer.Password</Name><Value>badxmlpw</Value></ParameterValueStruct><unclosed>`
	out := string(RedactXML([]byte(in)))
	if strings.Contains(out, "badxmlpw") {
		t.Fatalf("malformed XML fallback leaked password: %s", out)
	}
}

func TestDPAPIRoundTrip(t *testing.T) {
	plain := "example-acs-secret-value"
	enc, err := ProtectString(plain)
	if err != nil {
		t.Fatalf("ProtectString failed: %v", err)
	}
	if enc == "" || enc == plain {
		t.Fatalf("unexpected encrypted output: %q", enc)
	}
	dec, err := UnprotectString(enc)
	if err != nil {
		t.Fatalf("UnprotectString failed: %v", err)
	}
	if dec != plain {
		t.Fatalf("round-trip mismatch: got %q, want %q", dec, plain)
	}
}

func TestRedactJSON(t *testing.T) {
	ClearSecrets()
	t.Cleanup(ClearSecrets)
	RegisterSecret("usp-reg-secret")

	raw := `{
		"version": "1.3",
		"from_id": "os::10E840-SN1",
		"params": {
			"Device.ManagementServer.Password": "top-secret-pw",
			"Device.WiFi.KeyPassphrase": "wifi-pass-value",
			"Device.DeviceInfo.SoftwareVersion": "1.2.3",
			"Note": "contains usp-reg-secret inside"
		}
	}`
	out := string(RedactJSON([]byte(raw)))
	if strings.Contains(out, "top-secret-pw") || strings.Contains(out, "wifi-pass-value") || strings.Contains(out, "usp-reg-secret") {
		t.Fatalf("secret leaked in RedactJSON:\n%s", out)
	}
	if !strings.Contains(out, "1.2.3") {
		t.Fatalf("non-sensitive field lost in RedactJSON:\n%s", out)
	}
	if strings.Count(out, RedactedPlaceholder) < 3 {
		t.Fatalf("expected 3 redaction placeholders, got:\n%s", out)
	}
}
