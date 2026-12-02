package network

import (
	"fmt"
	"net/netip"
	"strings"

	"miniacs/internal/config"
)

// IsolationReport summarizes safety checks before starting MiniACS network services.
type IsolationReport struct {
	OK       bool
	Errors   []string
	Warnings []string
}

// LoopbackTestAdapter returns the synthetic adapter entry used for local loopback testing.
func LoopbackTestAdapter() Adapter {
	return Adapter{
		Index:       0,
		Name:        config.LoopbackAdapterName,
		Description: "Localhost 127.0.0.1 testing only (DHCP disabled)",
		MAC:         "00:00:00:00:00:00",
		IPv4:        []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")},
		OperUp:      true,
		IfType:      24,
		IsVirtual:   true,
	}
}

// CheckIsolation verifies that the selected interface is isolated from production
// networks and matches the configured provisioning subnet.
func CheckIsolation(adapters []Adapter, selectedName, localIPStr, maskStr string, dhcpEnabled, requireAssignedIP bool) IsolationReport {
	var rep IsolationReport

	if strings.TrimSpace(selectedName) == "" {
		rep.Errors = append(rep.Errors, "no provisioning network adapter selected")
		return rep
	}

	if selectedName == config.LoopbackAdapterName {
		if dhcpEnabled {
			rep.Errors = append(rep.Errors, "DHCP service cannot run in Loopback (test mode); disable DHCP or select an isolated NIC")
		}
		rep.Warnings = append(rep.Warnings, "Loopback (test mode) active: bound to 127.0.0.1 for local simulator testing only")
		rep.OK = len(rep.Errors) == 0
		return rep
	}

	localIP, err := netip.ParseAddr(strings.TrimSpace(localIPStr))
	if err != nil || !localIP.Is4() {
		rep.Errors = append(rep.Errors, fmt.Sprintf("invalid local IPv4 address %q", localIPStr))
		return rep
	}
	prefixLen, maskOK := config.ParseSubnetMask(maskStr)
	if !maskOK || prefixLen < 8 || prefixLen > 30 {
		rep.Errors = append(rep.Errors, fmt.Sprintf("invalid subnet mask %q", maskStr))
		return rep
	}
	targetPrefix := netip.PrefixFrom(localIP, prefixLen).Masked()

	var selected *Adapter
	for i := range adapters {
		if adapters[i].Name == selectedName {
			selected = &adapters[i]
			break
		}
	}
	if selected == nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("selected adapter %q not found", selectedName))
		return rep
	}

	if !selected.OperUp {
		rep.Errors = append(rep.Errors, fmt.Sprintf("selected adapter %q is disconnected/down", selected.Name))
	}

	if len(selected.Gateways) > 0 {
		rep.Errors = append(rep.Errors, fmt.Sprintf("selected adapter %q has an IPv4 default gateway (%v); isolated provisioning interfaces must not carry a default gateway", selected.Name, selected.GatewayStrings()))
	}

	if requireAssignedIP {
		hasIP := false
		for _, p := range selected.IPv4 {
			if p.Addr() == localIP {
				hasIP = true
				break
			}
		}
		if !hasIP {
			rep.Errors = append(rep.Errors, fmt.Sprintf("local IP %s is not assigned to adapter %q (enable 'Configure adapter on start' or assign statically)", localIP, selected.Name))
		}
	}

	for _, other := range adapters {
		if other.Name == selected.Name {
			continue
		}
		for _, p := range other.IPv4 {
			if p.Masked().Overlaps(targetPrefix) {
				rep.Errors = append(rep.Errors, fmt.Sprintf("subnet conflict: adapter %q already uses %s overlapping %s", other.Name, p.String(), targetPrefix.String()))
			}
		}
	}

	if selected.IfType == 71 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("adapter %q is a Wi-Fi interface; a dedicated wired Ethernet NIC is strongly recommended", selected.Name))
	}
	if selected.IsVirtual {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("adapter %q appears to be a virtual/tunnel interface", selected.Name))
	}

	rep.OK = len(rep.Errors) == 0
	return rep
}
