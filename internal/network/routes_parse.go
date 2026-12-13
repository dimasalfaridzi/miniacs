package network

import (
	"net/netip"
	"strconv"
	"strings"
)

// parseLinuxProcRoute extracts default IPv4 gateways per interface from /proc/net/route contents.
func parseLinuxProcRoute(data string) map[string][]netip.Addr {
	out := make(map[string][]netip.Addr)
	lines := strings.Split(data, "\n")
	for i, ln := range lines {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(ln)
		if len(fields) < 8 {
			continue
		}
		iface := fields[0]
		dest := fields[1]
		gwHex := fields[2]
		mask := fields[7]
		if dest != "00000000" || mask != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(gwHex, 16, 32)
		if err != nil || v == 0 {
			continue
		}
		// /proc/net/route stores IPv4 addresses as host-endian (little-endian on x86_64/arm64) 32-bit hex.
		gw := netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
		if gw.Is4() && !gw.IsUnspecified() {
			out[iface] = appendAddrUnique(out[iface], gw)
		}
	}
	return out
}

// parseDarwinNetstatRoutes extracts default IPv4 gateways per interface from `netstat -rn -f inet`.
func parseDarwinNetstatRoutes(data string) map[string][]netip.Addr {
	out := make(map[string][]netip.Addr)
	for _, ln := range strings.Split(data, "\n") {
		fields := strings.Fields(ln)
		if len(fields) < 4 {
			continue
		}
		if fields[0] != "default" {
			continue
		}
		gw, err := netip.ParseAddr(fields[1])
		if err != nil || !gw.Is4() || gw.IsUnspecified() {
			continue
		}
		iface := strings.TrimSpace(fields[3])
		if iface != "" {
			out[iface] = appendAddrUnique(out[iface], gw)
		}
	}
	return out
}

func appendAddrUnique(list []netip.Addr, a netip.Addr) []netip.Addr {
	for _, cur := range list {
		if cur == a {
			return list
		}
	}
	return append(list, a)
}
