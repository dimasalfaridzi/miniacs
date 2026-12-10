package labnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/logging"
)

// ICMPEchoInfo describes a matched ICMP Echo Request packet.
type ICMPEchoInfo struct {
	SrcIP netip.Addr
	DstIP netip.Addr
	ID    uint16
	Seq   uint16
}

// BuildICMPEchoReplyFrame validates an Ethernet+IPv4+ICMP Echo Request frame and constructs
// a matching Echo Reply Ethernet frame strictly for packets from subnet whose destination IP
// is not localIP and (when targets is non-empty) matches targets.
func BuildICMPEchoReplyFrame(reqFrame []byte, subnet netip.Prefix, localIP netip.Addr, targets map[netip.Addr]struct{}) ([]byte, ICMPEchoInfo, bool) {
	if len(reqFrame) < 14+20+8 {
		return nil, ICMPEchoInfo{}, false
	}
	etherType := binary.BigEndian.Uint16(reqFrame[12:14])
	if etherType != 0x0800 { // IPv4
		return nil, ICMPEchoInfo{}, false
	}

	ipStart := 14
	ipHdr := reqFrame[ipStart:]
	if (ipHdr[0] >> 4) != 4 {
		return nil, ICMPEchoInfo{}, false
	}
	ihl := int(ipHdr[0]&0x0F) * 4
	if ihl < 20 || len(reqFrame) < ipStart+ihl+8 {
		return nil, ICMPEchoInfo{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(ipHdr[2:4]))
	if totalLen < ihl+8 || len(reqFrame) < ipStart+totalLen {
		return nil, ICMPEchoInfo{}, false
	}
	if ipHdr[9] != 1 { // ICMP
		return nil, ICMPEchoInfo{}, false
	}

	var src4, dst4 [4]byte
	copy(src4[:], ipHdr[12:16])
	copy(dst4[:], ipHdr[16:20])
	srcIP := netip.AddrFrom4(src4)
	dstIP := netip.AddrFrom4(dst4)

	if subnet.IsValid() && !subnet.Contains(srcIP) {
		return nil, ICMPEchoInfo{}, false
	}
	if localIP.Is4() && dstIP == localIP {
		return nil, ICMPEchoInfo{}, false
	}
	if dstIP == netip.IPv4Unspecified() || dstIP.IsMulticast() || dst4 == [4]byte{255, 255, 255, 255} {
		return nil, ICMPEchoInfo{}, false
	}
	if len(targets) > 0 {
		if _, ok := targets[dstIP]; !ok {
			return nil, ICMPEchoInfo{}, false
		}
	}

	icmpStart := ipStart + ihl
	icmpBytes := reqFrame[icmpStart : ipStart+totalLen]
	if icmpBytes[0] != 8 || icmpBytes[1] != 0 { // Echo Request type=8, code=0
		return nil, ICMPEchoInfo{}, false
	}

	info := ICMPEchoInfo{
		SrcIP: srcIP,
		DstIP: dstIP,
		ID:    binary.BigEndian.Uint16(icmpBytes[4:6]),
		Seq:   binary.BigEndian.Uint16(icmpBytes[6:8]),
	}

	frameLen := ipStart + totalLen
	reply := make([]byte, frameLen)
	copy(reply, reqFrame[:frameLen])

	// Swap Ethernet Src <-> Dst MACs
	copy(reply[0:6], reqFrame[6:12])
	copy(reply[6:12], reqFrame[0:6])

	// Swap IPv4 Src <-> Dst IPs, set TTL=64, zero and recompute IPv4 header checksum
	repIP := reply[ipStart : ipStart+ihl]
	copy(repIP[12:16], dst4[:])
	copy(repIP[16:20], src4[:])
	repIP[8] = 64
	repIP[10] = 0
	repIP[11] = 0
	binary.BigEndian.PutUint16(repIP[10:12], internetChecksum(repIP))

	// Change ICMP Type=0 (Echo Reply), zero and recompute ICMP checksum
	repICMP := reply[icmpStart:frameLen]
	repICMP[0] = 0
	repICMP[2] = 0
	repICMP[3] = 0
	binary.BigEndian.PutUint16(repICMP[2:4], internetChecksum(repICMP))

	return reply, info, true
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ParseIPv4List parses comma/whitespace-separated IPv4 addresses into a set.
func ParseIPv4List(spec string) (map[netip.Addr]struct{}, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	fields := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	out := make(map[netip.Addr]struct{}, len(fields))
	for _, f := range fields {
		ip, err := netip.ParseAddr(strings.TrimSpace(f))
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("invalid IPv4 ping target %q", f)
		}
		out[ip] = struct{}{}
	}
	return out, nil
}

// ICMPOptions configures the Npcap-backed offline ICMP Echo Responder.
type ICMPOptions struct {
	AdapterGUID  string
	SubnetPrefix netip.Prefix
	LocalIP      netip.Addr
	TargetSpec   string
	Logger       *logging.Logger
}

// ICMPResponder answers external IPv4 ping checks (e.g. 8.8.8.8) on the isolated adapter
// using lazily loaded Npcap without modifying Windows routing tables.
type ICMPResponder struct {
	mu         sync.RWMutex
	opts       ICMPOptions
	targets    map[netip.Addr]struct{}
	handle     *pcapHandle
	running    bool
	state      string
	replies    atomic.Uint64
	lastTarget string
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

// NewICMPResponder initializes an ICMPResponder.
func NewICMPResponder(opts ICMPOptions) *ICMPResponder {
	return &ICMPResponder{
		opts:  opts,
		state: "Stopped",
	}
}

// Start opens the Npcap capture/inject handle for AdapterGUID and starts responding to matching pings.
func (r *ICMPResponder) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return errors.New("ICMP responder already running")
	}
	if !NpcapAvailable() {
		r.state = "Npcap not installed"
		r.mu.Unlock()
		return errors.New("Npcap (wpcap.dll) is not installed on this machine")
	}
	targets, err := ParseIPv4List(r.opts.TargetSpec)
	if err != nil {
		r.state = err.Error()
		r.mu.Unlock()
		return err
	}
	if strings.TrimSpace(r.opts.AdapterGUID) == "" {
		err := errors.New("select a physical/Ethernet adapter GUID for Npcap ICMP responder (unavailable on Loopback)")
		r.state = err.Error()
		r.mu.Unlock()
		return err
	}
	h, err := openPcapDevice(r.opts.AdapterGUID)
	if err != nil {
		r.state = err.Error()
		r.mu.Unlock()
		return err
	}

	r.targets = targets
	r.handle = h
	r.running = true
	r.lastTarget = ""
	if len(targets) == 0 {
		r.state = "Running (Any External IPv4)"
	} else {
		r.state = fmt.Sprintf("Running (%d target IPs)", len(targets))
	}
	r.stopCh = make(chan struct{})
	stopCh := r.stopCh
	r.mu.Unlock()

	if r.opts.Logger != nil {
		r.opts.Logger.Info("ICMP ping responder started (Npcap)", "guid", r.opts.AdapterGUID, "targets", r.opts.TargetSpec)
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.loop(h, stopCh)
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = r.Stop(context.Background())
		case <-stopCh:
		}
	}()
	return nil
}

// Stop stops Npcap capture and closes the adapter handle.
func (r *ICMPResponder) Stop(ctx context.Context) error {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return nil
	}
	r.running = false
	close(r.stopCh)
	h := r.handle
	r.handle = nil
	r.mu.Unlock()

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}
	if h != nil {
		h.close()
	}

	r.mu.Lock()
	r.state = "Stopped"
	r.mu.Unlock()
	if r.opts.Logger != nil {
		r.opts.Logger.Info("ICMP ping responder stopped")
	}
	return nil
}

// Status returns live state, reply count, and the most recent simulated ping destination.
func (r *ICMPResponder) Status() (running bool, state string, replies uint64, lastTarget string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.running, r.state, r.replies.Load(), r.lastTarget
}

func (r *ICMPResponder) loop(h *pcapHandle, stopCh <-chan struct{}) {
	for {
		select {
		case <-stopCh:
			return
		default:
		}

		frame, timeout, err := h.readPacket()
		if timeout {
			continue
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			r.mu.Lock()
			r.state = "Capture error: " + err.Error()
			r.mu.Unlock()
			return
		}

		reply, info, ok := BuildICMPEchoReplyFrame(frame, r.opts.SubnetPrefix, r.opts.LocalIP, r.targets)
		if !ok {
			continue
		}
		if err := h.sendPacket(reply); err != nil {
			if r.opts.Logger != nil {
				r.opts.Logger.Warn("Npcap send ICMP reply failed", "dst", info.DstIP.String(), "error", err)
			}
			continue
		}

		cnt := r.replies.Add(1)
		r.mu.Lock()
		r.lastTarget = info.DstIP.String()
		r.mu.Unlock()
		if r.opts.Logger != nil && (cnt == 1 || cnt%25 == 0) {
			r.opts.Logger.Info("Simulated ICMP Echo Reply sent", "cpe", info.SrcIP.String(), "target", info.DstIP.String(), "seq", info.Seq, "replies", cnt)
		}
	}
}
