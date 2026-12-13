//go:build darwin

package network

import (
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

// EnumerateAdapters queries macOS network interfaces and default IPv4 gateways via netstat.
func EnumerateAdapters() ([]Adapter, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var gws map[string][]netip.Addr
	if out, err := exec.Command("netstat", "-rn", "-f", "inet").Output(); err == nil {
		gws = parseDarwinNetstatRoutes(string(out))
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

		result = append(result, Adapter{
			Index:       uint32(ifc.Index),
			Name:        ifc.Name,
			Description: ifc.Name,
			GUID:        ifc.Name,
			MAC:         strings.ToUpper(ifc.HardwareAddr.String()),
			IPv4:        ips,
			Gateways:    gws[ifc.Name],
			OperUp:      (ifc.Flags & net.FlagUp) != 0,
			IfType:      ifTypeEthernet,
			IsVirtual:   looksVirtualName(ifc.Name, ""),
		})
	}
	return result, nil
}
