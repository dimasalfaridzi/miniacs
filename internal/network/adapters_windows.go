//go:build windows

package network

import (
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ifTypeEthernet         = 6
	ifTypeWiFi             = 71
	ifTypeLoopback         = 24
	ipAdapterDHCP          = 0x0004
	gaaFlagIncludeGateways = 0x0080
)

// Adapter describes a Windows network interface discovered via GetAdaptersAddresses.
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

// EnumerateAdapters queries Windows IP Helper APIs for all IPv4 network adapters.
func EnumerateAdapters() ([]Adapter, error) {
	flags := uint32(windows.GAA_FLAG_INCLUDE_PREFIX | gaaFlagIncludeGateways)
	size := uint32(16384)
	var buf []byte
	for attempt := 0; attempt < 5; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
	}

	var result []Adapter
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.IfType == ifTypeLoopback {
			continue
		}
		name := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		guid := windows.BytePtrToString((*byte)(unsafe.Pointer(aa.AdapterName)))

		var macParts []string
		if aa.PhysicalAddressLength > 0 && aa.PhysicalAddressLength <= 8 {
			for i := uint32(0); i < aa.PhysicalAddressLength; i++ {
				macParts = append(macParts, fmt.Sprintf("%02X", aa.PhysicalAddress[i]))
			}
		}

		var ips []netip.Prefix
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			addr, ok := sockaddrToIPv4(ua.Address.Sockaddr)
			if !ok {
				continue
			}
			plen := int(ua.OnLinkPrefixLength)
			if plen < 0 || plen > 32 {
				plen = 24
			}
			ips = append(ips, netip.PrefixFrom(addr, plen))
		}

		var gws []netip.Addr
		for ga := aa.FirstGatewayAddress; ga != nil; ga = ga.Next {
			addr, ok := sockaddrToIPv4(ga.Address.Sockaddr)
			if ok && !addr.IsUnspecified() {
				gws = append(gws, addr)
			}
		}

		result = append(result, Adapter{
			Index:       aa.IfIndex,
			Name:        name,
			Description: desc,
			GUID:        guid,
			MAC:         strings.Join(macParts, ":"),
			IPv4:        ips,
			Gateways:    gws,
			DHCPEnabled: (aa.Flags & ipAdapterDHCP) != 0,
			OperUp:      aa.OperStatus == windows.IfOperStatusUp,
			IfType:      aa.IfType,
			IsVirtual:   looksVirtual(name, desc),
		})
	}
	return result, nil
}

func sockaddrToIPv4(raw *syscall.RawSockaddrAny) (netip.Addr, bool) {
	if raw == nil || raw.Addr.Family != windows.AF_INET {
		return netip.Addr{}, false
	}
	sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(raw))
	return netip.AddrFrom4(sa.Addr), true
}

func looksVirtual(name, desc string) bool {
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
	}
	for _, kw := range keywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}
