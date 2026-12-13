//go:build darwin

package dhcp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func listenDHCPPacketConn(ctx context.Context, bindIP netip.Addr, port int, ifaceName string, allowTestLoopback bool) (net.PacketConn, error) {
	bindAddr := fmt.Sprintf("%s:%d", bindIP.String(), port)
	var ifIdx int
	if !allowTestLoopback && ifaceName != "" {
		if ifc, err := net.InterfaceByName(ifaceName); err == nil && ifc.Index > 0 {
			ifIdx = ifc.Index
			bindAddr = fmt.Sprintf("0.0.0.0:%d", port)
		}
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1); err != nil {
					sockErr = err
					return
				}
				if ifIdx > 0 {
					if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIdx); err != nil {
						sockErr = err
						return
					}
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.ListenPacket(ctx, "udp4", bindAddr)
}
