package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"miniacs/internal/security"
)

// ErrNeedAdmin indicates that an interface or firewall modification requires elevated/root rights.
var ErrNeedAdmin = errors.New("administrator or root privileges required for network/firewall changes")

// PortDetectFirewallRuleName is the scoped inbound firewall rule used while TCP Port Detector probes run on Windows.
const PortDetectFirewallRuleName = "MiniACS-Temp-PortDetect"

// Runner abstracts external command execution (netsh / ip / ifconfig) for unit testing.
type Runner interface {
	Run(name string, args ...string) (string, error)
}

// ExecRunner invokes OS commands directly.
type ExecRunner struct{}

func (ExecRunner) Run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// RecoveryState captures an adapter's prior IPv4 configuration and temporary firewall rules
// so MiniACS can restore the system after stop or crash recovery.
type RecoveryState struct {
	AdapterIndex        uint32    `json:"adapter_index"`
	AdapterName         string    `json:"adapter_name"`
	AdapterGUID         string    `json:"adapter_guid"`
	OriginalDHCPEnabled bool      `json:"original_dhcp_enabled"`
	OriginalIPv4        []string  `json:"original_ipv4"`
	OriginalGateways    []string  `json:"original_gateways"`
	FirewallRules       []string  `json:"firewall_rules"`
	Timestamp           time.Time `json:"timestamp"`
	PID                 int       `json:"pid"`
}

// Configurator manages isolated adapter IPv4 assignment, temporary firewall rules, and recovery.
type Configurator struct {
	Runner       Runner
	Enumerate    func() ([]Adapter, error)
	IsElevated   func() bool
	RecoveryPath string
	PollTimeout  time.Duration
	PollInterval time.Duration
}

// DefaultRecoveryPath returns %APPDATA%\MiniACS\recovery.json on Windows or ~/.config/MiniACS/recovery.json on Unix.
func DefaultRecoveryPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "MiniACS", "recovery.json"), nil
}

// NewConfigurator returns a production Configurator backed by OS APIs and CLI helpers.
func NewConfigurator() *Configurator {
	recPath, _ := DefaultRecoveryPath()
	return &Configurator{
		Runner:       ExecRunner{},
		Enumerate:    EnumerateAdapters,
		IsElevated:   security.IsElevated,
		RecoveryPath: recPath,
		PollTimeout:  10 * time.Second,
		PollInterval: 300 * time.Millisecond,
	}
}

// PendingRecovery returns any saved recovery state left over from a running or crashed session.
func (c *Configurator) PendingRecovery() (*RecoveryState, error) {
	if c.RecoveryPath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(c.RecoveryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var st RecoveryState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *Configurator) isElevated() bool {
	if c.IsElevated == nil {
		return false
	}
	return c.IsElevated()
}

func (c *Configurator) waitForIP(adapterName, localIP string) error {
	if c.Enumerate == nil {
		return nil
	}
	target, err := netip.ParseAddr(localIP)
	if err != nil {
		return err
	}
	timeout := c.PollTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	interval := c.PollInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		adapters, err := c.Enumerate()
		if err == nil {
			for _, a := range adapters {
				if a.Name == adapterName {
					for _, p := range a.IPv4 {
						if p.Addr() == target {
							return nil
						}
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s to appear on %q", localIP, adapterName)
		}
		time.Sleep(interval)
	}
}

func (c *Configurator) saveRecovery(st *RecoveryState) error {
	if c.RecoveryPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.RecoveryPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.RecoveryPath), "recovery-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, c.RecoveryPath)
}

func prefixToMaskString(bits int) string {
	var m uint32
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", (m>>24)&0xFF, (m>>16)&0xFF, (m>>8)&0xFF, m&0xFF)
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
