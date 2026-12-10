//go:build windows

package labnet

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	pcapLoadOnce sync.Once
	pcapLoaded   bool
	wpcapDLL     *windows.LazyDLL
	procOpenLive *windows.LazyProc
	procNextEx   *windows.LazyProc
	procSendPkt  *windows.LazyProc
	procClose    *windows.LazyProc
)

type pcapPkthdr struct {
	TVSec  int32
	TVUsec int32
	CapLen uint32
	Len    uint32
}

func initPcap() {
	pcapLoadOnce.Do(func() {
		sysDir := os.Getenv("SystemRoot")
		if sysDir == "" {
			sysDir = `C:\Windows`
		}
		npcapDir := filepath.Join(sysDir, "System32", "Npcap")
		pktPath := filepath.Join(npcapDir, "Packet.dll")
		wpcapPath := filepath.Join(npcapDir, "wpcap.dll")
		if _, err := os.Stat(pktPath); err == nil {
			pkt := windows.NewLazyDLL(pktPath)
			_ = pkt.Load()
		}
		if _, err := os.Stat(wpcapPath); err == nil {
			wpcapDLL = windows.NewLazyDLL(wpcapPath)
		} else {
			wpcapDLL = windows.NewLazyDLL("wpcap.dll")
		}
		if err := wpcapDLL.Load(); err != nil {
			return
		}
		procOpenLive = wpcapDLL.NewProc("pcap_open_live")
		procNextEx = wpcapDLL.NewProc("pcap_next_ex")
		procSendPkt = wpcapDLL.NewProc("pcap_sendpacket")
		procClose = wpcapDLL.NewProc("pcap_close")
		if procOpenLive.Find() == nil && procNextEx.Find() == nil && procSendPkt.Find() == nil && procClose.Find() == nil {
			pcapLoaded = true
		}
	})
}

// NpcapAvailable reports whether Npcap / WinPcap (wpcap.dll) is available for lazy loading.
func NpcapAvailable() bool {
	initPcap()
	return pcapLoaded
}

type pcapHandle struct {
	ptr uintptr
}

func openPcapDevice(adapterGUID string) (*pcapHandle, error) {
	if !NpcapAvailable() {
		return nil, fmt.Errorf("wpcap.dll not found")
	}
	guid := strings.TrimSpace(adapterGUID)
	if !strings.HasPrefix(strings.ToUpper(guid), `\DEVICE\`) {
		guid = `\Device\NPF_` + guid
	}

	devBytes, err := windows.BytePtrFromString(guid)
	if err != nil {
		return nil, err
	}
	errBuf := make([]byte, 256)

	ptr, _, callErr := procOpenLive.Call(
		uintptr(unsafe.Pointer(devBytes)),
		uintptr(65535), // snaplen
		uintptr(1),     // promiscuous
		uintptr(200),   // read timeout ms
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if ptr == 0 {
		msg := strings.TrimRight(string(errBuf), "\x00 \r\n")
		if msg == "" && callErr != nil {
			msg = callErr.Error()
		}
		return nil, fmt.Errorf("pcap_open_live(%s): %s", guid, msg)
	}
	return &pcapHandle{ptr: ptr}, nil
}

func (h *pcapHandle) readPacket() ([]byte, bool, error) {
	var hdr *pcapPkthdr
	var data *byte
	r, _, _ := procNextEx.Call(
		h.ptr,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data)),
	)
	rc := int32(r)
	switch rc {
	case 1:
		if hdr == nil || data == nil || hdr.CapLen == 0 {
			return nil, true, nil
		}
		slice := unsafe.Slice(data, hdr.CapLen)
		cp := make([]byte, len(slice))
		copy(cp, slice)
		return cp, false, nil
	case 0: // timeout elapsed
		return nil, true, nil
	case -2: // EOF
		return nil, false, fmt.Errorf("pcap EOF")
	default:
		return nil, false, fmt.Errorf("pcap read error (rc=%d)", rc)
	}
}

func (h *pcapHandle) sendPacket(frame []byte) error {
	if len(frame) == 0 {
		return nil
	}
	r, _, callErr := procSendPkt.Call(
		h.ptr,
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
	)
	if int32(r) != 0 {
		return fmt.Errorf("pcap_sendpacket failed (rc=%d, %v)", int32(r), callErr)
	}
	return nil
}

func (h *pcapHandle) close() {
	if h != nil && h.ptr != 0 {
		_, _, _ = procClose.Call(h.ptr)
		h.ptr = 0
	}
}
