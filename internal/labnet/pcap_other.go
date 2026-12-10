//go:build !windows

package labnet

import "errors"

// NpcapAvailable reports whether Npcap is available on this platform.
func NpcapAvailable() bool { return false }

type pcapHandle struct{}

func openPcapDevice(adapterGUID string) (*pcapHandle, error) {
	return nil, errors.New("Npcap ICMP responder is only supported on Windows")
}

func (h *pcapHandle) readPacket() ([]byte, bool, error) {
	return nil, false, errors.New("unsupported")
}

func (h *pcapHandle) sendPacket(frame []byte) error {
	return errors.New("unsupported")
}

func (h *pcapHandle) close() {}
