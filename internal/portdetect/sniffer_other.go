//go:build !windows

package portdetect

import (
	"errors"
	"net/netip"
)

type rawHandle = uintptr

const invalidRawHandle rawHandle = 0

func openRawIPv4Socket(bindIP netip.Addr) (rawHandle, error) {
	return invalidRawHandle, errors.New("SIO_RCVALL raw socket capture is only supported on Windows")
}

func readRawPacket(fd rawHandle, buf []byte) (int, bool, error) {
	return 0, false, errors.New("unsupported")
}

func closeRawSocket(fd rawHandle) {}
