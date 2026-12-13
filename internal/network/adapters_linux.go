//go:build linux

package network

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// EnumerateAdapters queries Linux interfaces and /proc/net/route for IPv4 addresses and gateways.
func EnumerateAdapters() ([]Adapter, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var gws map[string][]netip.Addr
	if routeData, err := os.ReadFile("/proc/net/route"); err == nil {
		gws = parseLinuxProcRoute(string(routeData))
	}

	result := make([]Adapter, 0, len(ifaces))
	for _, ifc := range ifaces {
		if (ifc.Flags & net.FlagLoopback) != 0 {
			continue
		}
		var ips []netip.Prefix
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				if !ok || ipn.IP == nil {
					continue
				}
				ip4 := ipn.IP.To4()
				if ip4 == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(ip4)
				if !ok {
					continue
				}
				ones, _ := ipn.Mask.Size()
				ips = append(ips, netip.PrefixFrom(addr, ones))
			}
		}

		isWiFi := false
		if _, err := os.Stat(filepath.Join("/sys/class/net", ifc.Name, "wireless")); err == nil {
			isWiFi = true
		}
		isVirt := looksVirtualName(ifc.Name, "")
		if target, err := os.Readlink(filepath.Join("/sys/class/net", ifc.Name)); err == nil && strings.Contains(target, "/virtual/") {
			isVirt = true
		}
		ifType := uint32(ifTypeEthernet)
		if isWiFi {
			ifType = ifTypeWiFi
		}

		result = append(result, Adapter{
			Index:       uint32(ifc.Index),
			Name:        ifc.Name,
			Description: ifc.Name,
			GUID:        ifc.Name,
			MAC:         strings.ToUpper(ifc.HardwareAddr.String()),
			IPv4:        ips,
			Gateways:    gws[ifc.Name],
			OperUp:      (ifc.Flags & net.FlagUp) != 0,
			IfType:      ifType,
			IsVirtual:   isVirt,
		})
	}
	return result, nil
}
