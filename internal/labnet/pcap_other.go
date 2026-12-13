//go:build !windows && !linux

package labnet

import "errors"

// NpcapAvailable reports whether Npcap / L2 raw Ethernet injection is available on this platform.
func NpcapAvailable() bool { return false }

type pcapHandle struct{}

func openPcapDevice(adapterGUID string) (*pcapHandle, error) {
	return nil, errors.New("Offline L2 ICMP responder is supported on Windows (Npcap) and Linux (AF_PACKET)")
}

func (h *pcapHandle) readPacket() ([]byte, bool, error) {
	return nil, false, errors.New("unsupported")
}

func (h *pcapHandle) sendPacket(frame []byte) error {
	return errors.New("unsupported")
}

func (h *pcapHandle) close() {}
