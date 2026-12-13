//go:build !windows

package network

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"miniacs/internal/config"
)

// Apply saves recovery state and configures a static IPv4 address (with no default gateway)
// on Linux (`ip`) or macOS (`ifconfig`).
func (c *Configurator) Apply(adapter Adapter, localIP, mask string) error {
	return c.applyForOS(runtime.GOOS, adapter, localIP, mask)
}

func (c *Configurator) applyForOS(goos string, adapter Adapter, localIP, mask string) error {
	if adapter.Name == config.LoopbackAdapterName {
		return nil
	}
	if !c.isElevated() {
		return ErrNeedAdmin
	}
	if _, err := netip.ParseAddr(localIP); err != nil {
		return fmt.Errorf("invalid IP %q: %w", localIP, err)
	}
	plen, ok := config.ParseSubnetMask(mask)
	if !ok {
		return fmt.Errorf("invalid mask %q", mask)
	}

	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		st = &RecoveryState{
			AdapterIndex:        adapter.Index,
			AdapterName:         adapter.Name,
			AdapterGUID:         adapter.GUID,
			OriginalDHCPEnabled: adapter.DHCPEnabled,
			OriginalIPv4:        adapter.IPv4Strings(),
			OriginalGateways:    adapter.GatewayStrings(),
			Timestamp:           time.Now().UTC(),
			PID:                 os.Getpid(),
		}
		if err := c.saveRecovery(st); err != nil {
			return err
		}
	}

	switch goos {
	case "linux":
		if out, err := c.Runner.Run("ip", "addr", "flush", "dev", adapter.Name); err != nil {
			return fmt.Errorf("ip addr flush failed (%s): %w", out, err)
		}
		cidr := localIP + "/" + strconv.Itoa(plen)
		if out, err := c.Runner.Run("ip", "addr", "add", cidr, "dev", adapter.Name); err != nil {
			return fmt.Errorf("ip addr add failed (%s): %w", out, err)
		}
		if out, err := c.Runner.Run("ip", "link", "set", "dev", adapter.Name, "up"); err != nil {
			return fmt.Errorf("ip link up failed (%s): %w", out, err)
		}
	case "darwin":
		if out, err := c.Runner.Run("ifconfig", adapter.Name, "inet", localIP, "netmask", mask, "up"); err != nil {
			return fmt.Errorf("ifconfig set IPv4 failed (%s): %w", out, err)
		}
	default:
		return fmt.Errorf("static IPv4 configuration not supported on %s", goos)
	}

	if err := c.waitForIP(adapter.Name, localIP); err != nil {
		return err
	}
	return nil
}

// Restore restores the saved Unix adapter IPv4 addresses and removes recovery.json.
func (c *Configurator) Restore() error {
	return c.restoreForOS(runtime.GOOS)
}

func (c *Configurator) restoreForOS(goos string) error {
	st, err := c.PendingRecovery()
	if err != nil {
		return err
	}
	if st == nil {
		return nil
	}
	if !c.isElevated() {
		return ErrNeedAdmin
	}

	var errs []string
	if st.AdapterName != "" {
		switch goos {
		case "linux":
			if out, err := c.Runner.Run("ip", "addr", "flush", "dev", st.AdapterName); err != nil {
				errs = append(errs, fmt.Sprintf("ip flush (%s): %v", out, err))
			}
			for _, cidr := range st.OriginalIPv4 {
				if out, err := c.Runner.Run("ip", "addr", "add", cidr, "dev", st.AdapterName); err != nil {
					errs = append(errs, fmt.Sprintf("ip restore %s (%s): %v", cidr, out, err))
				}
			}
			if len(st.OriginalGateways) > 0 {
				_, _ = c.Runner.Run("ip", "route", "replace", "default", "via", st.OriginalGateways[0], "dev", st.AdapterName)
			}
		case "darwin":
			if st.OriginalDHCPEnabled {
				if out, err := c.Runner.Run("ipconfig", "set", st.AdapterName, "DHCP"); err != nil {
					errs = append(errs, fmt.Sprintf("ipconfig DHCP (%s): %v", out, err))
				}
			} else if len(st.OriginalIPv4) > 0 {
				for idx, cidr := range st.OriginalIPv4 {
					p, pErr := netip.ParsePrefix(cidr)
					if pErr != nil {
						continue
					}
					mask := prefixToMaskString(p.Bits())
					if idx == 0 {
						if out, err := c.Runner.Run("ifconfig", st.AdapterName, "inet", p.Addr().String(), "netmask", mask, "up"); err != nil {
							errs = append(errs, fmt.Sprintf("ifconfig restore (%s): %v", out, err))
						}
					} else {
						if out, err := c.Runner.Run("ifconfig", st.AdapterName, "inet", p.Addr().String(), "netmask", mask, "alias"); err != nil {
							errs = append(errs, fmt.Sprintf("ifconfig alias (%s): %v", out, err))
						}
					}
				}
			}
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	if c.RecoveryPath != "" {
		if err := os.Remove(c.RecoveryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove recovery file: %w", err)
		}
	}
	return nil
}

// AddFirewallRules is a no-op on Unix (Windows Firewall is Windows-only).
func (c *Configurator) AddFirewallRules(localIP, mask string, dhcp bool, dns bool, dnsPort int, acs bool, acsPort int) error {
	return nil
}

// AddPortDetectFirewallRule is a no-op on Unix.
func (c *Configurator) AddPortDetectFirewallRule(localIP, mask, localPorts string) error {
	return nil
}

// RemovePortDetectFirewallRule is a no-op on Unix.
func (c *Configurator) RemovePortDetectFirewallRule() error {
	return nil
}

// AddLabNetFirewallRules is a no-op on Unix.
func (c *Configurator) AddLabNetFirewallRules(localIP, mask string, allowICMP bool, ntpPort int, proxyPorts string) error {
	return nil
}

// RemoveLabNetFirewallRules is a no-op on Unix.
func (c *Configurator) RemoveLabNetFirewallRules() error {
	return nil
}

// AddUSPFirewallRules is a no-op on Unix.
func (c *Configurator) AddUSPFirewallRules(localIP, mask string, wsPort, mqttPort, stompPort int) error {
	return nil
}

// RemoveUSPFirewallRules is a no-op on Unix.
func (c *Configurator) RemoveUSPFirewallRules() error {
	return nil
}

// RemoveFirewallRules is a no-op on Unix.
func (c *Configurator) RemoveFirewallRules(names []string) error {
	return nil
}
