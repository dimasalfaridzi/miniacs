package network

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	ifTypeEthernet = 6
	ifTypeWiFi     = 71
	ifTypeLoopback = 24
)

// Adapter describes a host network interface evaluated for isolated provisioning.
type Adapter struct {
	Index       uint32
	Name        string
	Description string
	GUID        string
	MAC         string
	IPv4        []netip.Prefix
	Gateways    []netip.Addr
	DHCPEnabled bool
	OperUp      bool
	IfType      uint32
	IsVirtual   bool
}

// TypeLabel returns a human-readable interface media category.
func (a Adapter) TypeLabel() string {
	switch {
	case a.IfType == ifTypeLoopback:
		return "Loopback"
	case a.IfType == ifTypeWiFi:
		return "Wi-Fi"
	case a.IsVirtual:
		return "Virtual"
	case a.IfType == ifTypeEthernet:
		return "Ethernet"
	default:
		return fmt.Sprintf("Type %d", a.IfType)
	}
}

// IPv4Strings formats all assigned IPv4 CIDR prefixes as strings.
func (a Adapter) IPv4Strings() []string {
	out := make([]string, 0, len(a.IPv4))
	for _, p := range a.IPv4 {
		out = append(out, p.String())
	}
	return out
}

// GatewayStrings formats all IPv4 default gateways as strings.
func (a Adapter) GatewayStrings() []string {
	out := make([]string, 0, len(a.Gateways))
	for _, g := range a.Gateways {
		out = append(out, g.String())
	}
	return out
}

func looksVirtualName(name, desc string) bool {
	combined := strings.ToLower(name + " " + desc)
	keywords := []string{
		"vmware",
		"hyper-v",
		"wireguard",
		"zerotier",
		"warp",
		"cloudflare",
		"virtualbox",
		"tap-",
		"tap ",
		"wintun",
		"loopback",
		"vethernet",
		"docker",
		"veth",
		"br-",
		"virbr",
		"utun",
		"awdl",
		"llw",
		"anpi",
	}
	for _, kw := range keywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}
