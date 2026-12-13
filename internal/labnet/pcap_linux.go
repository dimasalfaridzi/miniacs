//go:build linux

package labnet

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"miniacs/internal/security"
)

// NpcapAvailable reports true on Linux when running with CAP_NET_RAW / root
// because native AF_PACKET raw Ethernet sockets require no Npcap installation.
func NpcapAvailable() bool {
	return security.IsElevated()
}

type pcapHandle struct {
	fd      int
	ifIndex int
}

func htonsETH(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

func openPcapDevice(adapterName string) (*pcapHandle, error) {
	name := strings.TrimSpace(adapterName)
	if name == "" {
		return nil, errors.New("Linux ICMP responder requires an interface name")
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("lookup Linux interface %q: %w", name, err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htonsETH(0x0003))) // ETH_P_ALL
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET socket (root/CAP_NET_RAW required): %w", err)
	}
	tv := syscall.Timeval{Sec: 0, Usec: 250000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	sa := &syscall.SockaddrLinklayer{
		Protocol: htonsETH(0x0003),
		Ifindex:  ifc.Index,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("bind AF_PACKET on %q: %w", name, err)
	}
	return &pcapHandle{fd: fd, ifIndex: ifc.Index}, nil
}

func (h *pcapHandle) readPacket() ([]byte, bool, error) {
	buf := make([]byte, 2048)
	n, _, err := syscall.Recvfrom(h.fd, buf, 0)
	if err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if n <= 0 {
		return nil, false, nil
	}
	return buf[:n], true, nil
}

func (h *pcapHandle) sendPacket(frame []byte) error {
	sa := &syscall.SockaddrLinklayer{
		Ifindex: h.ifIndex,
		Halen:   6,
	}
	if len(frame) >= 6 {
		copy(sa.Addr[:6], frame[:6])
	}
	return syscall.Sendto(h.fd, frame, 0, sa)
}

func (h *pcapHandle) close() {
	if h.fd >= 0 {
		_ = syscall.Close(h.fd)
		h.fd = -1
	}
}
