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
