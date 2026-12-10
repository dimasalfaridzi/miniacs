package portdetect

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParsePortSpecAndFilter(t *testing.T) {
	ports, err := ParsePortSpec("8080, 80, 8000-8003, 80, 443")
	if err != nil {
		t.Fatalf("ParsePortSpec failed: %v", err)
	}
	want := []uint16{80, 443, 8000, 8001, 8002, 8003, 8080}
	if len(ports) != len(want) {
		t.Fatalf("len=%d, got %v, want %v", len(ports), ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("idx %d got %d, want %d", i, ports[i], want[i])
		}
	}

	if empty, err := ParsePortSpec("   "); err != nil || len(empty) != 0 {
		t.Fatalf("empty spec mismatch: %v %v", empty, err)
	}

	for _, bad := range []string{"0", "65536", "9000-8000", "abc", "80-", "-443"} {
		if _, err := ParsePortSpec(bad); err == nil {
			t.Fatalf("expected error for invalid spec %q", bad)
		}
	}

	allF, err := NewPortFilter("")
	if err != nil || !allF.Match(12345) {
		t.Fatal("empty PortFilter should match any port")
	}
	rangeF, err := NewPortFilter("7547, 8080-8082")
	if err != nil || !rangeF.Match(8081) || rangeF.Match(443) {
		t.Fatal("range PortFilter match mismatch")
	}
}

func TestParseIPv4Packet(t *testing.T) {
	// 20-byte IPv4 header + 20-byte TCP SYN header
	pkt := make([]byte, 40)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	pkt[9] = 6    // TCP
	copy(pkt[12:16], []byte{192, 168, 77, 100})
	copy(pkt[16:20], []byte{192, 168, 77, 1})
	binary.BigEndian.PutUint16(pkt[20:22], 51234)
	binary.BigEndian.PutUint16(pkt[22:24], 7547)
	pkt[32] = 0x50 // DataOffset=5 (20 bytes)
	pkt[33] = 0x02 // SYN

	info, ok := ParseIPv4Packet(pkt)
	if !ok {
		t.Fatal("expected ParseIPv4Packet ok")
	}
	if info.SrcIP.String() != "192.168.77.100" || info.DstIP.String() != "192.168.77.1" || info.DstPort != 7547 || info.TCPFlags != "SYN" {
		t.Fatalf("unexpected TCP packet parse: %+v", info)
	}

	// UDP packet
	upkt := make([]byte, 28)
	upkt[0] = 0x45
	upkt[9] = 17
	copy(upkt[12:16], []byte{192, 168, 77, 100})
	copy(upkt[16:20], []byte{192, 168, 77, 1})
	binary.BigEndian.PutUint16(upkt[20:22], 40000)
	binary.BigEndian.PutUint16(upkt[22:24], 5683)
	uinfo, ok := ParseIPv4Packet(upkt)
	if !ok || uinfo.Proto != "UDP" || uinfo.DstPort != 5683 {
		t.Fatalf("unexpected UDP packet parse: %+v ok=%v", uinfo, ok)
	}

	// ICMP Echo Request packet
	ipkt := make([]byte, 28)
	ipkt[0] = 0x45
	ipkt[9] = 1
	copy(ipkt[12:16], []byte{192, 168, 77, 100})
	copy(ipkt[16:20], []byte{8, 8, 8, 8})
	ipkt[20] = 8 // Echo Request
	iinfo, ok := ParseIPv4Packet(ipkt)
	if !ok || iinfo.Proto != "ICMP" || iinfo.DstIP.String() != "8.8.8.8" || iinfo.TCPFlags != "Echo Request" {
		t.Fatalf("unexpected ICMP packet parse: %+v ok=%v", iinfo, ok)
	}
}

func buildTestTLSClientHello(serverName string) []byte {
	nameBytes := []byte(serverName)
	extDataLen := 2 + 1 + 2 + len(nameBytes)
	extBlockLen := 4 + extDataLen

	// Handshake body: version(2) + random(32) + sessIDLen(1) + cipherLen(2) + cipher(2) + compLen(1) + comp(1) + extTotal(2) + ext
	bodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extBlockLen
	hsLen := 4 + bodyLen
	rec := make([]byte, 5+hsLen)

	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(hsLen))

	rec[5] = 0x01 // ClientHello
	rec[6] = byte(bodyLen >> 16)
	rec[7] = byte(bodyLen >> 8)
	rec[8] = byte(bodyLen)

	p := 9
	rec[p] = 0x03
	rec[p+1] = 0x03 // TLS 1.2
	p += 2 + 32     // random zeros
	rec[p] = 0      // session id len
	p++
	binary.BigEndian.PutUint16(rec[p:p+2], 2)
	p += 2
	binary.BigEndian.PutUint16(rec[p:p+2], 0x1301)
	p += 2
	rec[p] = 1 // comp len
	rec[p+1] = 0
	p += 2
	binary.BigEndian.PutUint16(rec[p:p+2], uint16(extBlockLen))
	p += 2
	binary.BigEndian.PutUint16(rec[p:p+2], 0x0000) // server_name
	binary.BigEndian.PutUint16(rec[p+2:p+4], uint16(extDataLen))
	binary.BigEndian.PutUint16(rec[p+4:p+6], uint16(1+2+len(nameBytes)))
	rec[p+6] = 0x00 // host_name
	binary.BigEndian.PutUint16(rec[p+7:p+9], uint16(len(nameBytes)))
	copy(rec[p+9:], nameBytes)
	return rec
}

func TestPeekTCPPayload(t *testing.T) {
	httpReq := []byte("POST /tr069/acs HTTP/1.1\r\nHost: acs.isp.example:8080\r\nAuthorization: Basic c2VjcmV0\r\nSOAPAction: \"\"\r\n\r\n")
	resHTTP := PeekTCPPayload(httpReq)
	if resHTTP.Proto != "HTTP/CWMP" || resHTTP.HTTPPath != "/tr069/acs" || resHTTP.Host != "acs.isp.example:8080" {
		t.Fatalf("unexpected HTTP peek: %+v", resHTTP)
	}
	if strings.Contains(resHTTP.Detail, "c2VjcmV0") || strings.Contains(resHTTP.Detail, "Authorization") {
		t.Fatalf("Authorization leaked in HTTP peek detail: %s", resHTTP.Detail)
	}

	tlsHello := buildTestTLSClientHello("acs-tls.isp.example")
	resTLS := PeekTCPPayload(tlsHello)
	if resTLS.Proto != "TLS/HTTPS" || resTLS.Host != "acs-tls.isp.example" || !strings.Contains(resTLS.Detail, "acs-tls.isp.example") {
		t.Fatalf("unexpected TLS SNI peek: %+v", resTLS)
	}

	wsUSP := []byte("GET /usp HTTP/1.1\r\nHost: acs.miniacs.lab:8088\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: v1.usp, v1.usp.bbf.org\r\n\r\n")
	if resWS := PeekTCPPayload(wsUSP); resWS.Proto != "WebSocket/USP" || resWS.HTTPPath != "/usp" {
		t.Fatalf("unexpected WebSocket/USP peek: %+v", resWS)
	}

	// MQTT 5.0 CONNECT (protocol="MQTT", level=5, flags=0x02, keepalive=30, props=0, client="os::agent1")
	mqttPkt := []byte{
		0x10, 21,
		0x00, 0x04, 'M', 'Q', 'T', 'T',
		0x05, 0x02, 0x00, 30,
		0x00,
		0x00, 10, 'o', 's', ':', ':', 'a', 'g', 'e', 'n', 't', '1',
	}
	if resMQ := PeekTCPPayload(mqttPkt); resMQ.Proto != "MQTT/USP" || !strings.Contains(resMQ.Detail, "MQTT 5.0 CONNECT") || !strings.Contains(resMQ.Detail, "os::agent1") {
		t.Fatalf("unexpected MQTT peek: %+v", resMQ)
	}

	stompPkt := []byte("CONNECT\naccept-version:1.2\nhost:acs.miniacs.lab\nendpoint-id:os::usp\n\n\x00")
	if resST := PeekTCPPayload(stompPkt); resST.Proto != "STOMP/USP" {
		t.Fatalf("unexpected STOMP peek: %+v", resST)
	}
}

func TestServiceProbeRangeAndProgressOnLoopback(t *testing.T) {
	// Find 2 consecutive free ports on 127.0.0.1.
	var basePort int
	for cand := 16200; cand < 16400; cand++ {
		l1, e1 := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
		if e1 != nil {
			continue
		}
		l2, e2 := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand+1))
		_ = l1.Close()
		if e2 == nil {
			_ = l2.Close()
			basePort = cand
			break
		}
	}
	if basePort == 0 {
		t.Fatal("could not find 2 consecutive free loopback TCP ports")
	}

	svc := NewService(Options{
		BindIP:        netip.MustParseAddr("127.0.0.1"),
		EnableRaw:     false,
		EnableProbe:   true,
		ProbePortSpec: fmt.Sprintf("%d-%d", basePort, basePort+1),
		Verbose:       false,
		LookupRecentDNS: func(srcIP string, window time.Duration) string {
			return "acs.cpe-test.example"
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Service.Start: %v", err)
	}
	defer svc.Stop(context.Background())

	// Wait for binding progress to hit 1.0
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p := svc.Progress()
		if p.ProbeProgress >= 1.0 && p.ProbeBound == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if p := svc.Progress(); p.ProbeBound != 2 || p.ProbeProgress < 1.0 {
		t.Fatalf("unexpected probe binding progress: %+v", p)
	}

	// Runtime verbose toggle
	svc.SetVerbose(true)
	if !svc.Progress().Verbose {
		t.Fatal("expected Verbose=true after SetVerbose(true)")
	}

	// Connect to port 1 with HTTP POST, port 2 with TLS ClientHello
	c1, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", basePort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial port 1: %v", err)
	}
	_, _ = c1.Write([]byte("POST /cwmp HTTP/1.1\r\nHost: acs.cpe-test.example\r\n\r\n"))
	_ = c1.Close()

	c2, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", basePort+1), 2*time.Second)
	if err != nil {
		t.Fatalf("dial port 2: %v", err)
	}
	_, _ = c2.Write(buildTestTLSClientHello("acs-ssl.cpe-test.example"))
	_ = c2.Close()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(svc.Detections()) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	dets := svc.Detections()
	if len(dets) != 2 {
		t.Fatalf("expected 2 detections, got %d (%+v)", len(dets), dets)
	}
	if len(svc.VerboseLogs()) == 0 {
		t.Fatal("expected verbose logs recorded")
	}

	byPort := make(map[uint16]DetectedEntry)
	for _, d := range dets {
		byPort[d.Port] = d
	}
	if d1 := byPort[uint16(basePort)]; d1.HTTPPath != "/cwmp" || d1.DNSName != "acs.cpe-test.example" || d1.Hits != 1 {
		t.Fatalf("unexpected detection on port 1: %+v", d1)
	}
	if d2 := byPort[uint16(basePort+1)]; d2.Proto != "TLS/HTTPS" || !strings.Contains(d2.Detail, "acs-ssl.cpe-test.example") {
		t.Fatalf("unexpected detection on port 2: %+v", d2)
	}
}

func TestFormatPortSpecAndSubnetFilter(t *testing.T) {
	got := FormatPortSpec([]uint16{8080, 80, 8001, 8000, 8002, 443, 80})
	if got != "80,443,8000-8002,8080" {
		t.Fatalf("FormatPortSpec got %q, want %q", got, "80,443,8000-8002,8080")
	}

	pfx := netip.MustParsePrefix("192.168.77.0/24")
	allowCases := [][2]string{
		{"192.168.77.100", "192.168.77.1"},
		{"192.168.77.100", "203.0.113.50"},
	}
	for _, tc := range allowCases {
		if !isAllowedBySubnet(netip.MustParseAddr(tc[0]), netip.MustParseAddr(tc[1]), pfx) {
			t.Fatalf("expected %s -> %s allowed in %s", tc[0], tc[1], pfx)
		}
	}

	blockCases := [][2]string{
		{"192.168.88.103", "255.255.255.255"},
		{"192.168.192.57", "192.168.192.255"},
		{"192.168.77.100", "192.168.77.255"},
		{"192.168.77.100", "224.0.0.251"},
	}
	for _, tc := range blockCases {
		if isAllowedBySubnet(netip.MustParseAddr(tc[0]), netip.MustParseAddr(tc[1]), pfx) {
			t.Fatalf("expected %s -> %s blocked by %s filter", tc[0], tc[1], pfx)
		}
	}
}

func TestProbeHTTPCheckResponderOnLoopback(t *testing.T) {
	var freePort int
	for cand := 16700; cand < 16900; cand++ {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
		if err == nil {
			_ = ln.Close()
			freePort = cand
			break
		}
	}
	if freePort == 0 {
		t.Fatal("could not find free loopback port")
	}

	svc := NewService(Options{
		BindIP:           netip.MustParseAddr("127.0.0.1"),
		EnableRaw:        false,
		EnableProbe:      true,
		ProbePortSpec:    fmt.Sprintf("%d", freePort),
		RespondHTTPCheck: true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop(context.Background())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if svc.Progress().ProbeBound == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	c1, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", freePort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write([]byte("GET / HTTP/1.1\r\nHost: foid.telemiles.co\r\n\r\n"))
	buf1 := make([]byte, 256)
	n1, _ := c1.Read(buf1)
	_ = c1.Close()
	if !strings.Contains(string(buf1[:n1]), "200 OK") {
		t.Fatalf("expected 200 OK response, got %q", string(buf1[:n1]))
	}

	c2, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", freePort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte("GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n"))
	buf2 := make([]byte, 256)
	n2, _ := c2.Read(buf2)
	_ = c2.Close()
	if !strings.Contains(string(buf2[:n2]), "204 No Content") {
		t.Fatalf("expected 204 No Content response, got %q", string(buf2[:n2]))
	}
}
