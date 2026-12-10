//go:build windows

package portdetect

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sioRcvAll        = 0x98000001
	rcvAllOn         = uint32(1)
	invalidRawHandle = windows.InvalidHandle
)

type rawHandle = windows.Handle

func openRawIPv4Socket(bindIP netip.Addr) (windows.Handle, error) {
	if !bindIP.Is4() || bindIP.IsUnspecified() {
		return windows.InvalidHandle, fmt.Errorf("raw sniffer requires a specific IPv4 bind address (got %s)", bindIP)
	}

	var wsa windows.WSAData
	if err := windows.WSAStartup(0x0202, &wsa); err != nil {
		return windows.InvalidHandle, fmt.Errorf("WSAStartup: %w", err)
	}

	fd, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_IP)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open raw IPv4 socket (Administrator privileges required): %w", err)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = windows.Closesocket(fd)
		}
	}()

	sa := &windows.SockaddrInet4{
		Port: 0,
		Addr: bindIP.As4(),
	}
	if err := windows.Bind(fd, sa); err != nil {
		return windows.InvalidHandle, fmt.Errorf("bind raw socket to %s: %w", bindIP, err)
	}

	// 500ms receive timeout allows clean shutdown on context cancellation without closing races.
	if err := windows.SetsockoptInt(fd, windows.SOL_SOCKET, windows.SO_RCVTIMEO, 500); err != nil {
		return windows.InvalidHandle, fmt.Errorf("set SO_RCVTIMEO: %w", err)
	}

	inVal := rcvAllOn
	var bytesRet uint32
	if err := windows.WSAIoctl(
		fd,
		sioRcvAll,
		(*byte)(unsafe.Pointer(&inVal)),
		uint32(unsafe.Sizeof(inVal)),
		nil,
		0,
		&bytesRet,
		nil,
		0,
	); err != nil {
		return windows.InvalidHandle, fmt.Errorf("WSAIoctl(SIO_RCVALL) failed (Administrator privileges required): %w", err)
	}

	cleanup = false
	return fd, nil
}

func readRawPacket(fd windows.Handle, buf []byte) (int, bool, error) {
	n, _, err := windows.Recvfrom(fd, buf, 0)
	if err != nil {
		if err == windows.WSAETIMEDOUT {
			return 0, true, nil
		}
		return 0, false, err
	}
	return n, false, nil
}

func closeRawSocket(fd windows.Handle) {
	if fd != windows.InvalidHandle && fd != 0 {
		_ = windows.Closesocket(fd)
	}
}
