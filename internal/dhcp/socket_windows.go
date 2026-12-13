//go:build windows

package dhcp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

func listenDHCPPacketConn(ctx context.Context, bindIP netip.Addr, port int, _ string, _ bool) (net.PacketConn, error) {
	bindAddr := fmt.Sprintf("%s:%d", bindIP.String(), port)
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.ListenPacket(ctx, "udp4", bindAddr)
}
