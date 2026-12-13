//go:build !windows && !linux

package portdetect

import (
	"errors"
	"net/netip"
)

type rawHandle = uintptr

const invalidRawHandle rawHandle = 0

func openRawIPv4Socket(bindIP netip.Addr) (rawHandle, error) {
	return invalidRawHandle, errors.New("passive raw-socket capture requires Windows (SIO_RCVALL) or Linux (AF_PACKET); use TCP Probe Listeners on macOS")
}

func readRawPacket(fd rawHandle, buf []byte) (int, bool, error) {
	return 0, false, errors.New("unsupported")
}

func closeRawSocket(fd rawHandle) {}
