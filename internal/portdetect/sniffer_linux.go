//go:build linux

package portdetect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

type rawHandle = int

const invalidRawHandle rawHandle = -1

func htons16(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

func openRawIPv4Socket(bindIP netip.Addr) (rawHandle, error) {
	if !bindIP.Is4() || bindIP.IsUnspecified() {
		return invalidRawHandle, fmt.Errorf("raw sniffer requires a specific IPv4 bind address (got %s)", bindIP)
	}
	ifc, err := findInterfaceByIPv4(bindIP)
	if err != nil {
		return invalidRawHandle, err
	}

	proto := int(htons16(0x0800)) // ETH_P_IP
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
	if err != nil {
		return invalidRawHandle, fmt.Errorf("open AF_PACKET raw socket (root or CAP_NET_RAW required): %w", err)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = syscall.Close(fd)
		}
	}()

	tv := syscall.Timeval{Sec: 0, Usec: 500000}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return invalidRawHandle, fmt.Errorf("set SO_RCVTIMEO: %w", err)
	}
	sa := &syscall.SockaddrLinklayer{
		Protocol: htons16(0x0800),
		Ifindex:  ifc.Index,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		return invalidRawHandle, fmt.Errorf("bind AF_PACKET on %s: %w", ifc.Name, err)
	}

	cleanup = false
	return fd, nil
}

func findInterfaceByIPv4(target netip.Addr) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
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
			if ok && addr == target {
				ifc := ifaces[i]
				return &ifc, nil
			}
		}
	}
	return nil, fmt.Errorf("no Linux interface currently owns %s", target)
}

func readRawPacket(fd rawHandle, buf []byte) (int, bool, error) {
	frame := make([]byte, len(buf)+32)
	n, _, err := syscall.Recvfrom(fd, frame, 0)
	if err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
			return 0, true, nil
		}
		return 0, false, err
	}
	if n < 14 {
		return 0, false, nil
	}
	ethType := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	if ethType == 0x8100 && n >= 18 {
		ethType = binary.BigEndian.Uint16(frame[16:18])
		off = 18
	}
	if ethType != 0x0800 || off >= n {
		return 0, false, nil
	}
	ipLen := n - off
	if ipLen > len(buf) {
		ipLen = len(buf)
	}
	copy(buf[:ipLen], frame[off:off+ipLen])
	return ipLen, false, nil
}

func closeRawSocket(fd rawHandle) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}
