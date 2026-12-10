package config

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"miniacs/internal/portdetect"
	"miniacs/internal/security"
)

// OperatingMode controls whether MiniACS performs read-only monitoring or allows
// approved configuration changes. Mode is runtime-only and always initializes to Monitor.
type OperatingMode string

const (
	ModeMonitor      OperatingMode = "monitor"
	ModeProvisioning OperatingMode = "provisioning"
)

const LoopbackAdapterName = "Loopback (test mode)"

// PortDetectConfig configures client port discovery (raw all-ports sniffer and TCP range probes).
type PortDetectConfig struct {
	AutoStart        bool   `json:"auto_start"`
	EnableRaw        bool   `json:"enable_raw"`
	OnlySubnet       bool   `json:"only_subnet"`
	RawPortFilter    string `json:"raw_port_filter"`
	EnableProbe      bool   `json:"enable_probe"`
	ProbePorts       string `json:"probe_ports"`
	RespondHTTPCheck bool   `json:"respond_http_check"`
	Verbose          bool   `json:"verbose"`
}

// ProxyRuleConfig defines a single selective TCP passthrough rule from the isolated interface.
type ProxyRuleConfig struct {
	ListenPort int    `json:"listen_port"`
	TargetAddr string `json:"target_addr"`
	Enabled    bool   `json:"enabled"`
}

// LabNetConfig configures offline WAN simulation (NTP, Npcap ICMP ping responder)
// and optional selective TCP passthrough proxy rules.
type LabNetConfig struct {
	AutoStart    bool              `json:"auto_start"`
	NTPEnabled   bool              `json:"ntp_enabled"`
	NTPPort      int               `json:"ntp_port"`
	ICMPEnabled  bool              `json:"icmp_enabled"`
	ICMPTargets  string            `json:"icmp_targets"`
	ProxyEnabled bool              `json:"proxy_enabled"`
	ProxyRules   []ProxyRuleConfig `json:"proxy_rules,omitempty"`
}

// USPConfig configures the TR-369 USP Controller and Message Transfer Protocols
// (WebSocket, built-in/external MQTT 3.1.1 & 5.0, STOMP 1.2) and optional TLS.
type USPConfig struct {
	Enabled              bool   `json:"enabled"`
	ControllerEndpointID string `json:"controller_endpoint_id"`

	WSEnabled       bool   `json:"ws_enabled"`
	WSPort          int    `json:"ws_port"`
	WSPath          string `json:"ws_path"`
	WSAuthUser      string `json:"ws_auth_user,omitempty"`
	WSAuthPassDPAPI string `json:"ws_auth_pass_dpapi,omitempty"`
	wsAuthPassPlain string `json:"-"`

	MQTTEnabled          bool   `json:"mqtt_enabled"`
	MQTTPort             int    `json:"mqtt_port"`
	MQTTUseExternal      bool   `json:"mqtt_use_external"`
	MQTTExternalAddr     string `json:"mqtt_external_addr,omitempty"`
	MQTTControllerTopic  string `json:"mqtt_controller_topic"`
	MQTTAgentTopicPrefix string `json:"mqtt_agent_topic_prefix"`
	MQTTAuthUser         string `json:"mqtt_auth_user,omitempty"`
	MQTTAuthPassDPAPI    string `json:"mqtt_auth_pass_dpapi,omitempty"`
	mqttAuthPassPlain    string `json:"-"`

	STOMPEnabled         bool   `json:"stomp_enabled"`
	STOMPPort            int    `json:"stomp_port"`
	STOMPControllerDest  string `json:"stomp_controller_dest"`
	STOMPAgentDestPrefix string `json:"stomp_agent_dest_prefix"`
	STOMPAuthUser        string `json:"stomp_auth_user,omitempty"`
	STOMPAuthPassDPAPI   string `json:"stomp_auth_pass_dpapi,omitempty"`
	stompAuthPassPlain   string `json:"-"`

	TLSEnabled           bool   `json:"tls_enabled"`
	TLSMode              string `json:"tls_mode"` // "auto" or "custom"
	TLSCertPath          string `json:"tls_cert_path,omitempty"`
	TLSKeyPath           string `json:"tls_key_path,omitempty"`
	TLSCAPath            string `json:"tls_ca_path,omitempty"`
	TLSRequireClientCert bool   `json:"tls_require_client_cert"`

	AutoDiscoverOnConnect bool `json:"auto_discover_on_connect"`
}

func setUSPSecret(plain string, dpapiDst *string, memDst *string) error {
	*memDst = plain
	if plain == "" {
		*dpapiDst = ""
		return nil
	}
	security.RegisterSecret(plain)
	enc, err := security.ProtectString(plain)
	if err != nil {
		return err
	}
	*dpapiDst = enc
	return nil
}

func getUSPSecret(dpapiSrc string, mem *string) (string, error) {
	if *mem != "" {
		return *mem, nil
	}
	if dpapiSrc == "" {
		return "", nil
	}
	plain, err := security.UnprotectString(dpapiSrc)
	if err != nil {
		return "", err
	}
	*mem = plain
	if plain != "" {
		security.RegisterSecret(plain)
	}
	return plain, nil
}

// SetWSAuthPass sets and DPAPI-encrypts the optional WebSocket Basic Auth password.
func (u *USPConfig) SetWSAuthPass(pass string) error {
	return setUSPSecret(pass, &u.WSAuthPassDPAPI, &u.wsAuthPassPlain)
}

// WSAuthPass returns the decrypted WebSocket Basic Auth password.
func (u *USPConfig) WSAuthPass() (string, error) {
	return getUSPSecret(u.WSAuthPassDPAPI, &u.wsAuthPassPlain)
}

// SetMQTTAuthPass sets and DPAPI-encrypts the optional MQTT auth password.
func (u *USPConfig) SetMQTTAuthPass(pass string) error {
	return setUSPSecret(pass, &u.MQTTAuthPassDPAPI, &u.mqttAuthPassPlain)
}

// MQTTAuthPass returns the decrypted MQTT auth password.
func (u *USPConfig) MQTTAuthPass() (string, error) {
	return getUSPSecret(u.MQTTAuthPassDPAPI, &u.mqttAuthPassPlain)
}

// SetSTOMPAuthPass sets and DPAPI-encrypts the optional STOMP auth passcode.
func (u *USPConfig) SetSTOMPAuthPass(pass string) error {
	return setUSPSecret(pass, &u.STOMPAuthPassDPAPI, &u.stompAuthPassPlain)
}

// STOMPAuthPass returns the decrypted STOMP auth passcode.
func (u *USPConfig) STOMPAuthPass() (string, error) {
	return getUSPSecret(u.STOMPAuthPassDPAPI, &u.stompAuthPassPlain)
}

// Config holds persistent application configuration.
type Config struct {
	Network    NetworkConfig    `json:"network"`
	DHCP       DHCPConfig       `json:"dhcp"`
	DNS        DNSConfig        `json:"dns"`
	PortDetect PortDetectConfig `json:"port_detect"`
	LabNet     LabNetConfig     `json:"lab_net"`
	ACS        ACSConfig        `json:"acs"`
	USP        USPConfig        `json:"usp"`
	Queue      QueueConfig      `json:"queue"`
	GUI        GUIConfig        `json:"gui"`
	Logging    LoggingConfig    `json:"logging"`
	Profiles   []ProfileConfig  `json:"profiles"`
}

type NetworkConfig struct {
	AdapterName         string `json:"adapter_name"`
	AdapterGUID         string `json:"adapter_guid"`
	LocalIP             string `json:"local_ip"`
	SubnetMask          string `json:"subnet_mask"`
	ConfigureAdapter    bool   `json:"configure_adapter"`
	CreateFirewallRules bool   `json:"create_firewall_rules"`
}

type DHCPConfig struct {
	Enabled             bool   `json:"enabled"`
	PoolStart           string `json:"pool_start"`
	PoolEnd             string `json:"pool_end"`
	LeaseSeconds        int    `json:"lease_seconds"`
	DomainName          string `json:"domain_name"`
	AdvertiseRouter     bool   `json:"advertise_router"`
	ACSDiscovery        bool   `json:"acs_discovery"`
	ACSDiscoveryAlways  bool   `json:"acs_discovery_always"`
	USPDiscovery        bool   `json:"usp_discovery"`
	USPDiscoveryAlways  bool   `json:"usp_discovery_always"`
	USPDiscoveryMTP     string `json:"usp_discovery_mtp"`
	USPProvisioningCode string `json:"usp_provisioning_code,omitempty"`
	UseDirectedBcast    bool   `json:"use_directed_broadcast"`
}

type DNSRecord struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	TTL      uint32 `json:"ttl"`
}

type DNSConfig struct {
	Enabled         bool        `json:"enabled"`
	Port            int         `json:"port"`
	ACSHostname     string      `json:"acs_hostname"`
	DefaultTTL      uint32      `json:"default_ttl"`
	DiagnosticMode  bool        `json:"diagnostic_mode"`
	RefuseUnknown   bool        `json:"refuse_unknown"`
	CatchAll        bool        `json:"catch_all"`
	ForwardEnabled  bool        `json:"forward_enabled"`
	UpstreamServer  string      `json:"upstream_server"`
	USPDNSSDEnabled bool        `json:"usp_dnssd_enabled"`
	Records         []DNSRecord `json:"records"`
}

// ConnReqCred stores per-device Connection Request credentials.
// Plaintext passwords are never marshaled to JSON; only DPAPI ciphertext is stored.
type ConnReqCred struct {
	Username      string `json:"username"`
	PasswordDPAPI string `json:"password_dpapi,omitempty"`
	passwordPlain string `json:"-"`
}

type ACSConfig struct {
	Enabled                  bool                   `json:"enabled"`
	Port                     int                    `json:"port"`
	Path                     string                 `json:"path"`
	SessionTimeoutSec        int                    `json:"session_timeout_sec"`
	MaxBodyBytes             int64                  `json:"max_body_bytes"`
	AutoReadManagementServer bool                   `json:"auto_read_management_server"`
	AutoSummon               bool                   `json:"auto_summon"`
	AutoDiscoverTree         bool                   `json:"auto_discover_tree"`
	DefaultConnReqUser       string                 `json:"default_connreq_user,omitempty"`
	DefaultConnReqPassDPAPI  string                 `json:"default_connreq_pass_dpapi,omitempty"`
	defaultConnReqPassPlain  string                 `json:"-"`
	ConnReqCreds             map[string]ConnReqCred `json:"connreq_creds,omitempty"`
	AllowListEnabled         bool                   `json:"allow_list_enabled"`
	AllowListSerials         []string               `json:"allow_list_serials"`
}

// SetDefaultConnReq sets default lab Connection Request credentials using DPAPI for the password.
func (a *ACSConfig) SetDefaultConnReq(user, pass string) error {
	a.DefaultConnReqUser = strings.TrimSpace(user)
	a.defaultConnReqPassPlain = pass
	if pass == "" {
		a.DefaultConnReqPassDPAPI = ""
		return nil
	}
	security.RegisterSecret(pass)
	enc, err := security.ProtectString(pass)
	if err != nil {
		return err
	}
	a.DefaultConnReqPassDPAPI = enc
	return nil
}

// DefaultConnReq returns the decrypted default lab Connection Request credentials.
func (a *ACSConfig) DefaultConnReq() (user, pass string, err error) {
	if a.defaultConnReqPassPlain != "" {
		return a.DefaultConnReqUser, a.defaultConnReqPassPlain, nil
	}
	if a.DefaultConnReqPassDPAPI == "" {
		return a.DefaultConnReqUser, "", nil
	}
	plain, err := security.UnprotectString(a.DefaultConnReqPassDPAPI)
	if err != nil {
		return a.DefaultConnReqUser, "", err
	}
	a.defaultConnReqPassPlain = plain
	if plain != "" {
		security.RegisterSecret(plain)
	}
	return a.DefaultConnReqUser, plain, nil
}

// SetDeviceConnReq stores per-device Connection Request credentials using DPAPI for the password.
func (a *ACSConfig) SetDeviceConnReq(key, user, pass string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return errors.New("device key required")
	}
	user = strings.TrimSpace(user)
	if user == "" && pass == "" {
		if a.ConnReqCreds != nil {
			delete(a.ConnReqCreds, key)
		}
		return nil
	}
	if a.ConnReqCreds == nil {
		a.ConnReqCreds = make(map[string]ConnReqCred)
	}
	cred := ConnReqCred{
		Username:      user,
		passwordPlain: pass,
	}
	if pass != "" {
		security.RegisterSecret(pass)
		enc, err := security.ProtectString(pass)
		if err != nil {
			return err
		}
		cred.PasswordDPAPI = enc
	}
	a.ConnReqCreds[key] = cred
	return nil
}

// DeviceConnReq returns decrypted per-device Connection Request credentials if configured.
func (a *ACSConfig) DeviceConnReq(key string) (user, pass string, ok bool) {
	if a.ConnReqCreds == nil {
		return "", "", false
	}
	cred, exists := a.ConnReqCreds[key]
	if !exists {
		return "", "", false
	}
	if cred.passwordPlain != "" {
		return cred.Username, cred.passwordPlain, true
	}
	if cred.PasswordDPAPI != "" {
		plain, err := security.UnprotectString(cred.PasswordDPAPI)
		if err == nil {
			cred.passwordPlain = plain
			if plain != "" {
				security.RegisterSecret(plain)
			}
			a.ConnReqCreds[key] = cred
			return cred.Username, plain, true
		}
	}
	return cred.Username, "", true
}

// NormalizeUIScale clamps UI scale to [0.7, 2.0], defaulting zero or negative to 1.0.
func NormalizeUIScale(s float64) float64 {
	if s <= 0 {
		return 1.0
	}
	if s < 0.7 {
		return 0.7
	}
	if s > 2.0 {
		return 2.0
	}
	return s
}

// Clone returns a deep copy of Config safe for concurrent modification.
func (c Config) Clone() Config {
	cp := c
	cp.DNS.Records = append([]DNSRecord(nil), c.DNS.Records...)
	cp.LabNet.ProxyRules = append([]ProxyRuleConfig(nil), c.LabNet.ProxyRules...)
	cp.ACS.AllowListSerials = append([]string(nil), c.ACS.AllowListSerials...)
	if c.ACS.ConnReqCreds != nil {
		cp.ACS.ConnReqCreds = make(map[string]ConnReqCred, len(c.ACS.ConnReqCreds))
		for k, v := range c.ACS.ConnReqCreds {
			cp.ACS.ConnReqCreds[k] = v
		}
	}
	cp.Profiles = append([]ProfileConfig(nil), c.Profiles...)
	return cp
}

type QueueConfig struct {
	ExpirationMinutes int `json:"expiration_minutes"`
	MaxRetries        int `json:"max_retries"`
}

type GUIConfig struct {
	Theme        string  `json:"theme"`
	UIScale      float64 `json:"ui_scale"`
	WindowWidth  int     `json:"window_width"`
	WindowHeight int     `json:"window_height"`
}

type LoggingConfig struct {
	Level       string `json:"level"`
	FileLogging bool   `json:"file_logging"`
	LogDir      string `json:"log_dir"`
}

// ProfileConfig defines a destination ACS configuration template.
// Plaintext passwords are never marshaled to JSON; only DPAPI ciphertext is stored.
type ProfileConfig struct {
	ID                     string `json:"id"`
	Name                   string `json:"name"`
	ACSURL                 string `json:"acs_url"`
	Username               string `json:"username"`
	PasswordDPAPI          string `json:"password_dpapi,omitempty"`
	passwordPlain          string `json:"-"`
	SetPeriodicInform      bool   `json:"set_periodic_inform"`
	PeriodicInformEnable   bool   `json:"periodic_inform_enable"`
	PeriodicInformInterval uint32 `json:"periodic_inform_interval"`
	Notes                  string `json:"notes"`
}

// SetPassword stores plaintext in memory and encrypts it with Windows DPAPI for persistence.
func (p *ProfileConfig) SetPassword(plain string) error {
	p.passwordPlain = plain
	if plain == "" {
		p.PasswordDPAPI = ""
		return nil
	}
	security.RegisterSecret(plain)
	enc, err := security.ProtectString(plain)
	if err != nil {
		return err
	}
	p.PasswordDPAPI = enc
	return nil
}

// GetPassword returns the decrypted password, unprotecting from PasswordDPAPI if needed.
func (p *ProfileConfig) GetPassword() (string, error) {
	if p.passwordPlain != "" {
		return p.passwordPlain, nil
	}
	if p.PasswordDPAPI == "" {
		return "", nil
	}
	plain, err := security.UnprotectString(p.PasswordDPAPI)
	if err != nil {
		return "", err
	}
	p.passwordPlain = plain
	if plain != "" {
		security.RegisterSecret(plain)
	}
	return plain, nil
}

// Default returns a Config populated with MiniACS's isolated lab defaults.
func Default() Config {
	return Config{
		Network: NetworkConfig{
			LocalIP:             "192.168.77.1",
			SubnetMask:          "255.255.255.0",
			ConfigureAdapter:    false,
			CreateFirewallRules: false,
		},
		DHCP: DHCPConfig{
			Enabled:            true,
			PoolStart:          "192.168.77.100",
			PoolEnd:            "192.168.77.200",
			LeaseSeconds:       300,
			DomainName:         "miniacs.lab",
			AdvertiseRouter:    false,
			ACSDiscovery:       true,
			ACSDiscoveryAlways: false,
			USPDiscovery:       false,
			USPDiscoveryAlways: false,
			USPDiscoveryMTP:    "ws",
		},
		DNS: DNSConfig{
			Enabled:         true,
			Port:            53,
			ACSHostname:     "acs.miniacs.lab",
			DefaultTTL:      60,
			DiagnosticMode:  true,
			CatchAll:        false,
			ForwardEnabled:  false,
			UpstreamServer:  "1.1.1.1:53",
			USPDNSSDEnabled: true,
		},
		PortDetect: PortDetectConfig{
			AutoStart:        false,
			EnableRaw:        true,
			OnlySubnet:       true,
			EnableProbe:      true,
			ProbePorts:       "80, 443, 1883, 7547, 8000-8010, 8080, 8081, 8088, 8443, 8883, 9090, 30005, 61613",
			RespondHTTPCheck: false,
			Verbose:          false,
		},
		LabNet: LabNetConfig{
			AutoStart:    false,
			NTPEnabled:   true,
			NTPPort:      123,
			ICMPEnabled:  false,
			ICMPTargets:  "8.8.8.8, 1.1.1.1",
			ProxyEnabled: false,
		},
		ACS: ACSConfig{
			Enabled:                  true,
			Port:                     7547,
			Path:                     "/",
			SessionTimeoutSec:        30,
			MaxBodyBytes:             4 << 20, // 4 MiB
			AutoReadManagementServer: true,
			AutoSummon:               true,
			AutoDiscoverTree:         true,
			AllowListEnabled:         false,
		},
		USP: USPConfig{
			Enabled:               false,
			ControllerEndpointID:  "proto::miniacs-controller",
			WSEnabled:             true,
			WSPort:                8088,
			WSPath:                "/usp",
			MQTTEnabled:           true,
			MQTTPort:              1883,
			MQTTUseExternal:       false,
			MQTTControllerTopic:   "usp/controller/miniacs",
			MQTTAgentTopicPrefix:  "usp/agent/",
			STOMPEnabled:          false,
			STOMPPort:             61613,
			STOMPControllerDest:   "/queue/usp/controller/miniacs",
			STOMPAgentDestPrefix:  "/queue/usp/agent/",
			TLSEnabled:            false,
			TLSMode:               "auto",
			AutoDiscoverOnConnect: true,
		},
		Queue: QueueConfig{
			ExpirationMinutes: 60,
			MaxRetries:        3,
		},
		GUI: GUIConfig{
			Theme:        "system",
			UIScale:      1.0,
			WindowWidth:  1024,
			WindowHeight: 680,
		},
		Logging: LoggingConfig{
			Level:       "INFO",
			FileLogging: false,
		},
		Profiles: []ProfileConfig{
			{
				ID:                     "example-lab",
				Name:                   "Example Target ACS",
				ACSURL:                 "http://acs.example.local:7547/",
				Username:               "lab-cpe",
				SetPeriodicInform:      true,
				PeriodicInformEnable:   true,
				PeriodicInformInterval: 300,
				Notes:                  "Template profile — replace URL and credentials before provisioning.",
			},
		},
	}
}

// DefaultPath returns %APPDATA%\MiniACS\config.json on Windows.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(dir, "MiniACS", "config.json"), nil
}

// Load reads JSON configuration from path, returning Default() if the file does not exist.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.GUI.UIScale = NormalizeUIScale(cfg.GUI.UIScale)
	_, _, _ = cfg.ACS.DefaultConnReq()
	for k := range cfg.ACS.ConnReqCreds {
		_, _, _ = cfg.ACS.DeviceConnReq(k)
	}
	_, _ = cfg.USP.WSAuthPass()
	_, _ = cfg.USP.MQTTAuthPass()
	_, _ = cfg.USP.STOMPAuthPass()
	for i := range cfg.Profiles {
		_, _ = cfg.Profiles[i].GetPassword()
	}
	return cfg, nil
}

// Save atomically writes cfg as indented JSON to path.
func Save(path string, cfg Config) error {
	cfg.GUI.UIScale = NormalizeUIScale(cfg.GUI.UIScale)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(filepath.Dir(path), "config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename config: %w", err)
	}
	cleanup = false
	return nil
}

// ACSURL returns the local MiniACS CWMP endpoint URL advertised to CPEs.
func (c Config) ACSURL() string {
	host := strings.TrimSpace(c.DNS.ACSHostname)
	if !c.DNS.Enabled || host == "" {
		host = c.EffectiveBindIP()
	}
	p := c.ACS.Path
	if p == "" || !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return fmt.Sprintf("http://%s:%d%s", host, c.ACS.Port, p)
}

// USPControllerURL returns the local or external USP Controller URL advertised via DHCP Option 125
// for the given MTP ("ws", "mqtt", or "stomp").
func (c Config) USPControllerURL(mtp string) string {
	host := strings.TrimSpace(c.DNS.ACSHostname)
	if !c.DNS.Enabled || host == "" {
		host = c.EffectiveBindIP()
	}
	switch strings.ToLower(strings.TrimSpace(mtp)) {
	case "mqtt":
		scheme := "mqtt"
		if c.USP.TLSEnabled {
			scheme = "mqtts"
		}
		if c.USP.MQTTUseExternal && strings.TrimSpace(c.USP.MQTTExternalAddr) != "" {
			topic := strings.TrimPrefix(strings.TrimSpace(c.USP.MQTTControllerTopic), "/")
			return fmt.Sprintf("%s://%s/%s", scheme, strings.TrimSpace(c.USP.MQTTExternalAddr), topic)
		}
		topic := strings.TrimPrefix(strings.TrimSpace(c.USP.MQTTControllerTopic), "/")
		return fmt.Sprintf("%s://%s:%d/%s", scheme, host, c.USP.MQTTPort, topic)
	case "stomp":
		scheme := "stomp"
		if c.USP.TLSEnabled {
			scheme = "stomp+tls"
		}
		dest := strings.TrimSpace(c.USP.STOMPControllerDest)
		if !strings.HasPrefix(dest, "/") {
			dest = "/" + dest
		}
		return fmt.Sprintf("%s://%s:%d%s", scheme, host, c.USP.STOMPPort, dest)
	default:
		scheme := "ws"
		if c.USP.TLSEnabled {
			scheme = "wss"
		}
		p := strings.TrimSpace(c.USP.WSPath)
		if p == "" || !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return fmt.Sprintf("%s://%s:%d%s", scheme, host, c.USP.WSPort, p)
	}
}

// EffectiveBindIP returns 127.0.0.1 when Loopback test mode is selected, otherwise LocalIP.
func (c Config) EffectiveBindIP() string {
	if c.Network.AdapterName == LoopbackAdapterName {
		return "127.0.0.1"
	}
	return strings.TrimSpace(c.Network.LocalIP)
}

var hostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.?$`)

// Validate checks all configuration fields before saving or starting services.
func (c Config) Validate() error {
	var errs []string

	localIP, err := parseIPv4(c.Network.LocalIP)
	if err != nil {
		errs = append(errs, fmt.Sprintf("invalid local IP %q", c.Network.LocalIP))
	}
	prefixLen, maskOK := ParseSubnetMask(c.Network.SubnetMask)
	if !maskOK || prefixLen < 8 || prefixLen > 30 {
		errs = append(errs, fmt.Sprintf("invalid or unsupported subnet mask %q (must be contiguous /8../30)", c.Network.SubnetMask))
	}

	if err == nil && maskOK && prefixLen <= 30 {
		prefix := netip.PrefixFrom(localIP, prefixLen).Masked()
		netAddr := ipToUint32(prefix.Addr())
		bcastAddr := netAddr | (^maskBits(prefixLen))
		localU := ipToUint32(localIP)
		if localU == netAddr || localU == bcastAddr {
			errs = append(errs, "local IP cannot be the network or broadcast address")
		}

		if c.DHCP.Enabled {
			startIP, errS := parseIPv4(c.DHCP.PoolStart)
			endIP, errE := parseIPv4(c.DHCP.PoolEnd)
			if errS != nil {
				errs = append(errs, fmt.Sprintf("invalid DHCP pool start %q", c.DHCP.PoolStart))
			}
			if errE != nil {
				errs = append(errs, fmt.Sprintf("invalid DHCP pool end %q", c.DHCP.PoolEnd))
			}
			if errS == nil && errE == nil {
				sU := ipToUint32(startIP)
				eU := ipToUint32(endIP)
				if sU > eU {
					errs = append(errs, "DHCP pool start must be <= pool end")
				}
				if !prefix.Contains(startIP) || !prefix.Contains(endIP) {
					errs = append(errs, "DHCP pool must fall within the configured subnet")
				}
				if sU <= netAddr || eU >= bcastAddr {
					errs = append(errs, "DHCP pool cannot include network or broadcast address")
				}
				if localU >= sU && localU <= eU {
					errs = append(errs, "local IP must not be inside the DHCP pool range")
				}
			}
		}
	}

	if c.DHCP.LeaseSeconds < 60 || c.DHCP.LeaseSeconds > 86400 {
		errs = append(errs, "DHCP lease duration must be between 60 and 86400 seconds")
	}

	if c.DNS.Port < 1 || c.DNS.Port > 65535 {
		errs = append(errs, "DNS port must be between 1 and 65535")
	}
	if strings.TrimSpace(c.DNS.ACSHostname) == "" || !hostnameRe.MatchString(strings.TrimSpace(c.DNS.ACSHostname)) {
		errs = append(errs, fmt.Sprintf("invalid DNS ACS hostname %q", c.DNS.ACSHostname))
	}
	for i, rec := range c.DNS.Records {
		if !hostnameRe.MatchString(strings.TrimSpace(rec.Hostname)) {
			errs = append(errs, fmt.Sprintf("DNS record %d has invalid hostname %q", i+1, rec.Hostname))
		}
		if _, err := parseIPv4(rec.IP); err != nil {
			errs = append(errs, fmt.Sprintf("DNS record %d has invalid IPv4 %q", i+1, rec.IP))
		}
	}
	if c.DNS.ForwardEnabled {
		up := strings.TrimSpace(c.DNS.UpstreamServer)
		if up == "" {
			errs = append(errs, "DNS upstream server cannot be empty when forwarding is enabled")
		} else if strings.Contains(up, ":") {
			if h, _, splitErr := net.SplitHostPort(up); splitErr != nil || strings.TrimSpace(h) == "" {
				errs = append(errs, fmt.Sprintf("invalid DNS upstream server %q", up))
			}
		} else if _, err := parseIPv4(up); err != nil && !hostnameRe.MatchString(up) {
			errs = append(errs, fmt.Sprintf("invalid DNS upstream server %q", up))
		}
	}

	if _, err := portdetect.ParsePortSpec(c.PortDetect.RawPortFilter); err != nil {
		errs = append(errs, fmt.Sprintf("invalid port detector raw filter %q: %v", c.PortDetect.RawPortFilter, err))
	}
	if ports, err := portdetect.ParsePortSpec(c.PortDetect.ProbePorts); err != nil {
		errs = append(errs, fmt.Sprintf("invalid probe ports/ranges %q: %v", c.PortDetect.ProbePorts, err))
	} else if c.PortDetect.EnableProbe && len(ports) > portdetect.MaxProbeListeners {
		errs = append(errs, fmt.Sprintf("probe port count %d exceeds maximum %d", len(ports), portdetect.MaxProbeListeners))
	}

	if c.LabNet.NTPPort < 1 || c.LabNet.NTPPort > 65535 {
		errs = append(errs, "NTP port must be between 1 and 65535")
	}
	if strings.TrimSpace(c.LabNet.ICMPTargets) != "" {
		fields := strings.FieldsFunc(c.LabNet.ICMPTargets, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t'
		})
		for _, tok := range fields {
			if _, err := parseIPv4(tok); err != nil {
				errs = append(errs, fmt.Sprintf("invalid ICMP ping target IP %q", tok))
			}
		}
	}
	for i, rule := range c.LabNet.ProxyRules {
		if rule.ListenPort < 1 || rule.ListenPort > 65535 {
			errs = append(errs, fmt.Sprintf("proxy rule %d listen port must be 1..65535", i+1))
		}
		if h, pStr, splitErr := net.SplitHostPort(strings.TrimSpace(rule.TargetAddr)); splitErr != nil || strings.TrimSpace(h) == "" || strings.TrimSpace(pStr) == "" {
			errs = append(errs, fmt.Sprintf("proxy rule %d target %q must be host:port", i+1, rule.TargetAddr))
		}
	}

	if c.ACS.Port < 1 || c.ACS.Port > 65535 {
		errs = append(errs, "ACS port must be between 1 and 65535")
	}
	if !strings.HasPrefix(c.ACS.Path, "/") {
		errs = append(errs, "ACS path must start with '/'")
	}
	if c.ACS.SessionTimeoutSec < 5 || c.ACS.SessionTimeoutSec > 600 {
		errs = append(errs, "ACS session timeout must be between 5 and 600 seconds")
	}
	if c.ACS.MaxBodyBytes < 4096 || c.ACS.MaxBodyBytes > 32<<20 {
		errs = append(errs, "ACS max body bytes must be between 4096 and 32 MiB")
	}
	if c.Queue.ExpirationMinutes < 1 || c.Queue.ExpirationMinutes > 10080 {
		errs = append(errs, "queue expiration must be between 1 and 10080 minutes")
	}
	if c.Queue.MaxRetries < 0 || c.Queue.MaxRetries > 20 {
		errs = append(errs, "queue max retries must be between 0 and 20")
	}

	switch strings.ToLower(strings.TrimSpace(c.DHCP.USPDiscoveryMTP)) {
	case "", "ws", "mqtt", "stomp":
	default:
		errs = append(errs, fmt.Sprintf("invalid DHCP USP discovery MTP %q (must be ws, mqtt, or stomp)", c.DHCP.USPDiscoveryMTP))
	}

	if strings.TrimSpace(c.USP.ControllerEndpointID) == "" {
		errs = append(errs, "USP controller endpoint ID cannot be empty")
	}
	if c.USP.WSPort < 1 || c.USP.WSPort > 65535 {
		errs = append(errs, "USP WebSocket port must be between 1 and 65535")
	}
	if p := strings.TrimSpace(c.USP.WSPath); p == "" || !strings.HasPrefix(p, "/") {
		errs = append(errs, "USP WebSocket path must start with '/'")
	}
	if c.USP.MQTTPort < 1 || c.USP.MQTTPort > 65535 {
		errs = append(errs, "USP MQTT port must be between 1 and 65535")
	}
	if c.USP.MQTTUseExternal && strings.TrimSpace(c.USP.MQTTExternalAddr) == "" {
		errs = append(errs, "USP external MQTT broker address required when external broker mode is enabled")
	}
	if strings.TrimSpace(c.USP.MQTTControllerTopic) == "" {
		errs = append(errs, "USP MQTT controller topic cannot be empty")
	}
	if c.USP.STOMPPort < 1 || c.USP.STOMPPort > 65535 {
		errs = append(errs, "USP STOMP port must be between 1 and 65535")
	}
	if strings.TrimSpace(c.USP.STOMPControllerDest) == "" {
		errs = append(errs, "USP STOMP controller destination cannot be empty")
	}
	switch strings.ToLower(strings.TrimSpace(c.USP.TLSMode)) {
	case "", "auto":
	case "custom":
		if c.USP.TLSEnabled && strings.TrimSpace(c.USP.TLSCertPath) == "" {
			errs = append(errs, "USP TLS custom certificate path is required when custom TLS mode is enabled")
		}
	default:
		errs = append(errs, fmt.Sprintf("invalid USP TLS mode %q (must be auto or custom)", c.USP.TLSMode))
	}

	for i, prof := range c.Profiles {
		if strings.TrimSpace(prof.Name) == "" {
			errs = append(errs, fmt.Sprintf("profile %d name cannot be empty", i+1))
		}
		u, err := url.Parse(strings.TrimSpace(prof.ACSURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Sprintf("profile %q must have a valid http:// or https:// ACS URL", prof.Name))
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ParseSubnetMask parses a dotted-decimal IPv4 subnet mask and verifies it is contiguous.
func ParseSubnetMask(s string) (int, bool) {
	ip, err := parseIPv4(s)
	if err != nil {
		return 0, false
	}
	m := ipToUint32(ip)
	if m == 0 {
		return 0, true
	}
	// Contiguous 1-bits followed by 0-bits iff bitwise inverted + 1 is a power of two.
	inv := ^m
	if inv&(inv+1) != 0 {
		return 0, false
	}
	ones := 0
	for i := 31; i >= 0; i-- {
		if (m & (1 << i)) != 0 {
			ones++
		} else {
			break
		}
	}
	return ones, true
}

func parseIPv4(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("not an IPv4 address: %q", s)
	}
	return addr, nil
}

func ipToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func maskBits(prefixLen int) uint32 {
	if prefixLen <= 0 {
		return 0
	}
	if prefixLen >= 32 {
		return 0xFFFFFFFF
	}
	return ^uint32(0) << (32 - prefixLen)
}
