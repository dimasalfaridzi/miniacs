package portdetect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/logging"
)

// Options configures the hybrid passive port detector (raw socket sniffer + TCP range probe listeners).
type Options struct {
	BindIP           netip.Addr
	SubnetPrefix     netip.Prefix    // Isolated lab subnet for optional off-subnet/broadcast filtering
	OnlySubnet       bool            // When true, Raw sniffer drops off-subnet hosts and broadcast/multicast chatter
	SkipProbePorts   map[uint16]bool // MiniACS active TCP ports skipped by probe binding
	IgnoreRawPorts   map[uint16]bool // High-noise control-plane ports (e.g., DNS 53, DHCP 67/68) ignored by raw sniffer
	EnableRaw        bool
	RawPortFilter    string
	EnableProbe      bool
	ProbePortSpec    string
	RespondHTTPCheck bool // Reply HTTP 200/204 to GET/HEAD connectivity checks on Probe listeners
	Verbose          bool
	LookupRecentDNS  func(srcIP string, window time.Duration) string
	Logger           *logging.Logger
}

// ProgressSnapshot reports live binding progress, sniffer state, and packet counters for UI polling.
type ProgressSnapshot struct {
	Running           bool
	BindIP            string
	Verbose           bool
	OnlySubnet        bool
	RespondHTTPCheck  bool
	RawEnabled        bool
	RawState          string
	RawPacketsTotal   uint64
	RawPacketsMatched uint64
	ProbeEnabled      bool
	ProbeState        string
	ProbeTotal        int
	ProbeBound        int
	ProbeSkipped      int
	ProbeFailed       int
	ProbeProgress     float64
	ProbeConnsTotal   uint64
	DetectionsCount   int
}

// DetectedEntry aggregates observed client connection attempts to a destination port.
type DetectedEntry struct {
	Key       string
	FirstSeen time.Time
	LastSeen  time.Time
	SrcIP     string
	DstIP     string
	Port      uint16
	Proto     string
	Source    string // "Raw", "Probe", or "Raw+Probe"
	Hits      int
	DNSName   string
	HTTPPath  string
	Detail    string
}

const maxVerboseLogs = 500

// Service detects TCP/UDP destination ports attempted by connected CPEs/clients
// without forwarding any traffic.
type Service struct {
	mu          sync.RWMutex
	opts        Options
	rawFilter   PortFilter
	running     bool
	verbose     bool
	onlySubnet  bool
	respondHTTP bool
	rawState    string
	probeState  string
	probeTotal  int
	probeBound  int
	probeSkip   int
	probeFail   int
	probeProg   float64
	rawTotal    atomic.Uint64
	rawMatched  atomic.Uint64
	probeConns  atomic.Uint64
	detections  map[string]*DetectedEntry
	verboseLogs []string
	listeners   []net.Listener
	rawFD       rawHandle
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

// NewService constructs a configured Port Detector Service.
func NewService(opts Options) *Service {
	return &Service{
		opts:        opts,
		verbose:     opts.Verbose,
		onlySubnet:  opts.OnlySubnet,
		respondHTTP: opts.RespondHTTPCheck,
		rawState:    "Stopped",
		probeState:  "Stopped",
		detections:  make(map[string]*DetectedEntry),
		rawFD:       invalidRawHandle,
	}
}

// Start launches the raw all-port sniffer and/or asynchronous TCP range probe listeners.
func (s *Service) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("port detector already running")
	}
	if !s.opts.BindIP.Is4() || s.opts.BindIP.IsUnspecified() {
		s.mu.Unlock()
		return errors.New("port detector refuses to bind to 0.0.0.0 or invalid IPv4 address")
	}

	rawFilter, err := NewPortFilter(s.opts.RawPortFilter)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("invalid raw port filter: %w", err)
	}
	var probePorts []uint16
	if s.opts.EnableProbe {
		probePorts, err = ParsePortSpec(s.opts.ProbePortSpec)
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf("invalid probe ports/ranges: %w", err)
		}
		if len(probePorts) > MaxProbeListeners {
			s.mu.Unlock()
			return fmt.Errorf("probe port count %d exceeds maximum %d (use Raw Sniffer for wider scans)", len(probePorts), MaxProbeListeners)
		}
	}
	if !s.opts.EnableRaw && len(probePorts) == 0 {
		s.mu.Unlock()
		return errors.New("enable Raw Sniffer or specify at least one Probe port/range")
	}

	s.rawFilter = rawFilter
	s.stopCh = make(chan struct{})
	s.probeBound = 0
	s.probeSkip = 0
	s.probeFail = 0
	s.probeTotal = len(probePorts)
	s.probeProg = 0
	s.rawTotal.Store(0)
	s.rawMatched.Store(0)
	s.probeConns.Store(0)

	rawStarted := false
	if s.opts.EnableRaw {
		fd, rawErr := openRawIPv4Socket(s.opts.BindIP)
		if rawErr != nil {
			s.rawState = "Unavailable: " + conciseErr(rawErr)
			s.addVerboseLocked("RAW sniffer unavailable: " + rawErr.Error())
			if s.opts.Logger != nil {
				s.opts.Logger.Warn("Raw socket port detector unavailable", "bind", s.opts.BindIP.String(), "error", rawErr)
			}
			if len(probePorts) == 0 {
				s.mu.Unlock()
				return rawErr
			}
		} else {
			s.rawFD = fd
			rawStarted = true
			if strings.TrimSpace(s.opts.RawPortFilter) == "" {
				s.rawState = "Running (All 1-65535 TCP/UDP)"
			} else {
				s.rawState = "Running (Filtered)"
			}
			s.addVerboseLocked(fmt.Sprintf("RAW SIO_RCVALL sniffer active on %s", s.opts.BindIP))
		}
	} else {
		s.rawState = "Disabled"
	}

	if len(probePorts) > 0 {
		s.probeState = fmt.Sprintf("Binding 0/%d...", len(probePorts))
		s.addVerboseLocked(fmt.Sprintf("Starting TCP probe binding across %d port(s) on %s", len(probePorts), s.opts.BindIP))
	} else {
		s.probeState = "Disabled"
		s.probeProg = 1.0
	}

	s.running = true
	stopCh := s.stopCh
	s.mu.Unlock()

	if s.opts.Logger != nil {
		s.opts.Logger.Info("Port detector started", "bind", s.opts.BindIP.String(), "raw", rawStarted, "probe_ports", len(probePorts))
	}

	if rawStarted {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.runRawLoop(stopCh)
		}()
	}

	if len(probePorts) > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.bindAndServeProbes(probePorts, stopCh)
		}()
	}

	go func() {
		select {
		case <-ctx.Done():
			_ = s.Stop(context.Background())
		case <-stopCh:
		}
	}()

	return nil
}

// Stop shuts down raw capture and closes all active probe listeners cleanly.
func (s *Service) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	close(s.stopCh)
	lns := append([]net.Listener(nil), s.listeners...)
	s.listeners = nil
	fd := s.rawFD
	s.rawFD = invalidRawHandle
	s.mu.Unlock()

	for _, ln := range lns {
		_ = ln.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}

	if fd != invalidRawHandle {
		closeRawSocket(fd)
	}

	s.mu.Lock()
	s.rawState = "Stopped"
	s.probeState = "Stopped"
	s.addVerboseLocked("Port detector stopped")
	s.mu.Unlock()

	if s.opts.Logger != nil {
		s.opts.Logger.Info("Port detector stopped")
	}
	return nil
}

// SetVerbose updates verbose packet/progress logging at runtime.
func (s *Service) SetVerbose(v bool) {
	s.mu.Lock()
	prev := s.verbose
	s.verbose = v
	if prev != v {
		state := "disabled"
		if v {
			state = "enabled"
		}
		s.addVerboseLocked("Verbose logging " + state)
	}
	s.mu.Unlock()
}

// SetOnlySubnet updates subnet-only raw filtering at runtime.
func (s *Service) SetOnlySubnet(v bool) {
	s.mu.Lock()
	prev := s.onlySubnet
	s.onlySubnet = v
	if prev != v {
		state := "disabled (showing all LAN traffic)"
		if v {
			state = "enabled (lab subnet only, ignoring broadcasts)"
		}
		s.addVerboseLocked("Subnet-only filter " + state)
	}
	s.mu.Unlock()
}

// Clear empties detected port rows and verbose progress logs.
func (s *Service) Clear() {
	s.mu.Lock()
	s.detections = make(map[string]*DetectedEntry)
	s.verboseLogs = s.verboseLogs[:0]
	s.mu.Unlock()
}

// Progress returns live service status, progress ratio, and packet/connection counters.
func (s *Service) Progress() ProgressSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ProgressSnapshot{
		Running:           s.running,
		BindIP:            s.opts.BindIP.String(),
		Verbose:           s.verbose,
		OnlySubnet:        s.onlySubnet,
		RespondHTTPCheck:  s.respondHTTP,
		RawEnabled:        s.opts.EnableRaw,
		RawState:          s.rawState,
		RawPacketsTotal:   s.rawTotal.Load(),
		RawPacketsMatched: s.rawMatched.Load(),
		ProbeEnabled:      s.opts.EnableProbe,
		ProbeState:        s.probeState,
		ProbeTotal:        s.probeTotal,
		ProbeBound:        s.probeBound,
		ProbeSkipped:      s.probeSkip,
		ProbeFailed:       s.probeFail,
		ProbeProgress:     s.probeProg,
		ProbeConnsTotal:   s.probeConns.Load(),
		DetectionsCount:   len(s.detections),
	}
}

// Detections returns all detected client port attempts sorted newest first.
func (s *Service) Detections() []DetectedEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DetectedEntry, 0, len(s.detections))
	for _, d := range s.detections {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// VerboseLogs returns a copy of buffered port detector status/verbose lines.
func (s *Service) VerboseLogs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, len(s.verboseLogs))
	copy(out, s.verboseLogs)
	return out
}

func (s *Service) runRawLoop(stopCh <-chan struct{}) {
	buf := make([]byte, 65536)
	bindIP := s.opts.BindIP
	isLoopback := bindIP.IsLoopback()

	for {
		select {
		case <-stopCh:
			return
		default:
		}

		s.mu.RLock()
		fd := s.rawFD
		s.mu.RUnlock()
		if fd == invalidRawHandle {
			return
		}

		n, timeout, err := readRawPacket(fd, buf)
		if timeout {
			continue
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.Lock()
			s.rawState = "Stopped (read error)"
			s.addVerboseLocked(fmt.Sprintf("RAW read stopped: %v", err))
			s.mu.Unlock()
			return
		}

		s.rawTotal.Add(1)
		pkt, ok := ParseIPv4Packet(buf[:n])
		if !ok {
			continue
		}
		if !isLoopback && pkt.SrcIP == bindIP {
			continue
		}
		if s.isOnlySubnet() && s.opts.SubnetPrefix.IsValid() && !isAllowedBySubnet(pkt.SrcIP, pkt.DstIP, s.opts.SubnetPrefix) {
			continue
		}
		if pkt.Proto != "ICMP" {
			if s.opts.IgnoreRawPorts != nil && s.opts.IgnoreRawPorts[pkt.DstPort] {
				continue
			}
			if !s.rawFilter.Match(pkt.DstPort) {
				continue
			}
		} else if strings.TrimSpace(s.opts.RawPortFilter) != "" {
			continue
		}
		// For TCP, focus on connection initiation (SYN without ACK) to avoid ACK spam.
		if pkt.Proto == "TCP" && pkt.TCPFlags != "SYN" {
			continue
		}

		s.rawMatched.Add(1)
		detail := fmt.Sprintf("Flags: %s", pkt.TCPFlags)
		switch pkt.Proto {
		case "UDP":
			detail = fmt.Sprintf("UDP %d bytes", pkt.PayloadLen)
		case "ICMP":
			detail = "ICMP Echo Request (ping)"
		}
		s.recordDetection(pkt.SrcIP.String(), pkt.DstIP.String(), pkt.DstPort, pkt.Proto, "Raw", "", detail)
	}
}

func (s *Service) bindAndServeProbes(ports []uint16, stopCh <-chan struct{}) {
	bindIP := s.opts.BindIP.String()
	total := len(ports)

	for i, p := range ports {
		select {
		case <-stopCh:
			return
		default:
		}

		if s.opts.SkipProbePorts != nil && s.opts.SkipProbePorts[p] {
			s.mu.Lock()
			s.probeSkip++
			s.probeProg = float64(i+1) / float64(total)
			s.probeState = fmt.Sprintf("Binding %d/%d...", i+1, total)
			if s.verbose {
				s.addVerboseLocked(fmt.Sprintf("Skipped active MiniACS port :%d", p))
			}
			s.mu.Unlock()
			continue
		}

		addr := fmt.Sprintf("%s:%d", bindIP, p)
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			s.mu.Lock()
			s.probeFail++
			s.probeProg = float64(i+1) / float64(total)
			s.probeState = fmt.Sprintf("Binding %d/%d...", i+1, total)
			if s.verbose {
				s.addVerboseLocked(fmt.Sprintf("Failed bind TCP :%d (%v)", p, err))
			}
			s.mu.Unlock()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = ln.Close()
			return
		}
		s.listeners = append(s.listeners, ln)
		s.probeBound++
		s.probeProg = float64(i+1) / float64(total)
		s.probeState = fmt.Sprintf("Binding %d/%d...", i+1, total)
		if s.verbose && (i+1 == total || s.probeBound <= 25 || (i+1)%50 == 0) {
			s.addVerboseLocked(fmt.Sprintf("Probe bound TCP :%d (%d/%d)", p, i+1, total))
		}
		s.mu.Unlock()

		port := p
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptLoop(ln, port, stopCh)
		}()
	}

	s.mu.Lock()
	if s.running {
		s.probeProg = 1.0
		s.probeState = fmt.Sprintf("Running (%d bound, %d skipped, %d failed)", s.probeBound, s.probeSkip, s.probeFail)
		s.addVerboseLocked(fmt.Sprintf("Probe binding complete: %d bound, %d skipped, %d failed", s.probeBound, s.probeSkip, s.probeFail))
	}
	s.mu.Unlock()
}

func (s *Service) acceptLoop(ln net.Listener, port uint16, stopCh <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		s.probeConns.Add(1)
		go s.handleProbeConn(conn, port)
	}
}

func (s *Service) handleProbeConn(conn net.Conn, port uint16) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) && n == 0 {
		// Still record connection attempt even if CPE waited silently.
		n = 0
	}
	peek := PeekTCPPayload(buf[:n])
	if s.isRespondHTTP() && (peek.Proto == "HTTP" || peek.Proto == "HTTP/CWMP") &&
		(strings.HasPrefix(peek.Detail, "GET ") || strings.HasPrefix(peek.Detail, "HEAD ")) {
		if strings.Contains(peek.HTTPPath, "204") {
			_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			peek.Detail += " [replied 204]"
		} else {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
			peek.Detail += " [replied 200]"
		}
	}
	srcIP := hostPart(conn.RemoteAddr())
	dstIP := hostPart(conn.LocalAddr())
	s.recordDetection(srcIP, dstIP, port, peek.Proto, "Probe", peek.HTTPPath, peek.Detail)
}

func (s *Service) recordDetection(srcIP, dstIP string, port uint16, proto, source, httpPath, detail string) {
	now := time.Now()
	baseProto := "TCP"
	switch proto {
	case "UDP", "ICMP":
		baseProto = proto
	}
	key := fmt.Sprintf("%s|%s|%d|%s", srcIP, dstIP, port, baseProto)

	var dnsName string
	if s.opts.LookupRecentDNS != nil {
		dnsName = s.opts.LookupRecentDNS(srcIP, 30*time.Second)
	}

	s.mu.Lock()
	entry, exists := s.detections[key]
	if !exists {
		entry = &DetectedEntry{
			Key:       key,
			FirstSeen: now,
			LastSeen:  now,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			Port:      port,
			Proto:     proto,
			Source:    source,
			Hits:      1,
			DNSName:   dnsName,
			HTTPPath:  httpPath,
			Detail:    detail,
		}
		s.detections[key] = entry
	} else {
		entry.LastSeen = now
		entry.Hits++
		if entry.Source != source && entry.Source != "Raw+Probe" {
			entry.Source = "Raw+Probe"
		}
		// Preserve richer Probe protocol/path details over raw SYN flags.
		if source == "Probe" || entry.Proto == "TCP" || entry.Proto == "UDP" {
			if proto != "" {
				entry.Proto = proto
			}
			if detail != "" {
				entry.Detail = detail
			}
		}
		if httpPath != "" {
			entry.HTTPPath = httpPath
		}
		if dnsName != "" {
			entry.DNSName = dnsName
		}
	}

	if !exists || s.verbose {
		msg := fmt.Sprintf("[%s] %s -> %s:%d (%s) hits=%d", source, srcIP, dstIP, port, proto, entry.Hits)
		if dnsName != "" {
			msg += " dns=" + dnsName
		}
		if detail != "" {
			msg += " | " + detail
		}
		s.addVerboseLocked(msg)
	}
	s.mu.Unlock()

	if s.opts.Logger != nil && (!exists || s.verbose) {
		s.opts.Logger.Info("Client port detected",
			"source", source, "src", srcIP, "dst", dstIP, "port", port, "proto", proto, "dns", dnsName, "detail", detail)
	}
}

func (s *Service) addVerboseLocked(msg string) {
	line := fmt.Sprintf("%s %s", time.Now().Format("15:04:05.000"), msg)
	if len(s.verboseLogs) >= maxVerboseLogs {
		drop := maxVerboseLogs / 10
		copy(s.verboseLogs, s.verboseLogs[drop:])
		s.verboseLogs = s.verboseLogs[:len(s.verboseLogs)-drop]
	}
	s.verboseLogs = append(s.verboseLogs, line)
}

// SetRespondHTTPCheck toggles HTTP 200/204 connectivity-check replies on TCP Probe listeners.
func (s *Service) SetRespondHTTPCheck(v bool) {
	s.mu.Lock()
	prev := s.respondHTTP
	s.respondHTTP = v
	if prev != v {
		state := "disabled"
		if v {
			state = "enabled (200/204 on GET/HEAD)"
		}
		s.addVerboseLocked("HTTP connectivity check responder " + state)
	}
	s.mu.Unlock()
}

func (s *Service) isRespondHTTP() bool {
	s.mu.RLock()
	v := s.respondHTTP
	s.mu.RUnlock()
	return v
}

func (s *Service) isOnlySubnet() bool {
	s.mu.RLock()
	v := s.onlySubnet
	s.mu.RUnlock()
	return v
}

// isAllowedBySubnet accepts packets originating from prefix and aimed at a unicast IPv4
// destination (local MiniACS IP or external IP routed via Option 3), filtering off-subnet
// hosts and global/subnet broadcast/multicast chatter.
func isAllowedBySubnet(srcIP, dstIP netip.Addr, prefix netip.Prefix) bool {
	if !prefix.IsValid() || !prefix.Contains(srcIP) {
		return false
	}
	if !dstIP.Is4() || dstIP == netip.IPv4Unspecified() || dstIP.IsMulticast() {
		return false
	}
	b := dstIP.As4()
	if b == [4]byte{255, 255, 255, 255} {
		return false
	}
	addr4 := prefix.Addr().As4()
	netInt := uint32(addr4[0])<<24 | uint32(addr4[1])<<16 | uint32(addr4[2])<<8 | uint32(addr4[3])
	bits := prefix.Bits()
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	bcastInt := (netInt & mask) | (^mask)
	dstInt := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return dstInt != bcastInt
}

func hostPart(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return h
}

func conciseErr(err error) string {
	s := err.Error()
	if strings.Contains(strings.ToLower(s), "administrator") {
		return "Run as Administrator"
	}
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}
