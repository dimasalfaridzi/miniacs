//go:build linux

package dhcp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

func listenDHCPPacketConn(ctx context.Context, bindIP netip.Addr, port int, ifaceName string, allowTestLoopback bool) (net.PacketConn, error) {
	// On Linux, binding to a unicast IP drops limited-broadcast 255.255.255.255 DHCPDISCOVER
	// packets, so bind 0.0.0.0:port scoped strictly to ifaceName via SO_BINDTODEVICE.
	bindAddr := fmt.Sprintf("%s:%d", bindIP.String(), port)
	if !allowTestLoopback && ifaceName != "" {
		bindAddr = fmt.Sprintf("0.0.0.0:%d", port)
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); err != nil {
					sockErr = err
					return
				}
				if !allowTestLoopback && ifaceName != "" {
					if err := syscall.BindToDevice(int(fd), ifaceName); err != nil {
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
