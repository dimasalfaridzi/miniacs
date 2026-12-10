package labnet

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestBuildNTPReplyAndLoopbackServer(t *testing.T) {
	req := make([]byte, 48)
	req[0] = (0 << 6) | (4 << 3) | 3 // NTPv4 client
	req[2] = 6
	txToken := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	copy(req[40:48], txToken)

	now := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)
	resp, ok := BuildNTPReply(req, now)
	if !ok || len(resp) != 48 {
		t.Fatalf("BuildNTPReply failed: ok=%v len=%d", ok, len(resp))
	}
	if resp[0]&0x07 != 4 || resp[1] != 2 || string(resp[12:16]) != "LOCL" {
		t.Fatalf("unexpected NTP header: mode=%d stratum=%d ref=%q", resp[0]&0x07, resp[1], string(resp[12:16]))
	}
	if string(resp[24:32]) != string(txToken) {
		t.Fatal("NTP Originate timestamp did not echo client Transmit timestamp")
	}

	// Find free UDP port for loopback test.
	var udpPort int
	for cand := 16900; cand < 17100; cand++ {
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", cand))
		if err == nil {
			_ = pc.Close()
			udpPort = cand
			break
		}
	}
	if udpPort == 0 {
		t.Fatal("failed to allocate loopback UDP port")
	}

	srv := NewNTPServer(NTPOptions{
		BindIP: netip.MustParseAddr("127.0.0.1"),
		Port:   udpPort,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("NTPServer.Start: %v", err)
	}
	defer srv.Stop(context.Background())

	c, err := net.DialTimeout("udp4", fmt.Sprintf("127.0.0.1:%d", udpPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	rb := make([]byte, 64)
	n, err := c.Read(rb)
	if err != nil || n != 48 {
		t.Fatalf("NTP read failed: n=%d err=%v", n, err)
	}
	if rb[0]&0x07 != 4 {
		t.Fatalf("expected server mode 4, got %d", rb[0]&0x07)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	var running bool
	var replies uint64
	for time.Now().Before(deadline) {
		running, _, replies, _ = srv.Status()
		if running && replies >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !running || replies < 1 {
		t.Fatalf("unexpected NTP status: running=%v replies=%d", running, replies)
	}
}

func makeICMPEchoFrame(srcMAC, dstMAC [6]byte, srcIP, dstIP [4]byte, id, seq uint16) []byte {
	frame := make([]byte, 14+20+12)
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)

	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 20+12)
	ip[8] = 64
	ip[9] = 1
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])
	binary.BigEndian.PutUint16(ip[10:12], internetChecksum(ip))

	icmp := frame[34:46]
	icmp[0] = 8 // Echo Request
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:12], []byte("PING"))
	binary.BigEndian.PutUint16(icmp[2:4], internetChecksum(icmp))
	return frame
}

func TestBuildICMPEchoReplyFrame(t *testing.T) {
	srcMAC := [6]byte{0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33}
	dstMAC := [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	subnet := netip.MustParsePrefix("192.168.77.0/24")
	localIP := netip.MustParseAddr("192.168.77.1")
	targets, err := ParseIPv4List("8.8.8.8, 1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}

	req := makeICMPEchoFrame(srcMAC, dstMAC, [4]byte{192, 168, 77, 100}, [4]byte{8, 8, 8, 8}, 0x1234, 7)
	rep, info, ok := BuildICMPEchoReplyFrame(req, subnet, localIP, targets)
	if !ok {
		t.Fatal("expected BuildICMPEchoReplyFrame ok")
	}
	if info.SrcIP.String() != "192.168.77.100" || info.DstIP.String() != "8.8.8.8" || info.Seq != 7 {
		t.Fatalf("unexpected info: %+v", info)
	}
	if string(rep[0:6]) != string(srcMAC[:]) || string(rep[6:12]) != string(dstMAC[:]) {
		t.Fatal("MAC addresses not swapped")
	}
	if internetChecksum(rep[14:34]) != 0 {
		t.Fatal("invalid IPv4 header checksum on reply")
	}
	if rep[34] != 0 || internetChecksum(rep[34:]) != 0 {
		t.Fatal("invalid ICMP Echo Reply type or checksum")
	}

	// Must ignore ping to MiniACS's own local IP (Windows stack handles it directly).
	reqLocal := makeICMPEchoFrame(srcMAC, dstMAC, [4]byte{192, 168, 77, 100}, [4]byte{192, 168, 77, 1}, 1, 1)
	if _, _, ok := BuildICMPEchoReplyFrame(reqLocal, subnet, localIP, nil); ok {
		t.Fatal("should ignore ICMP aimed at localIP")
	}

	// Must ignore off-subnet source and non-matching target.
	reqOff := makeICMPEchoFrame(srcMAC, dstMAC, [4]byte{10, 0, 0, 5}, [4]byte{8, 8, 8, 8}, 1, 1)
	if _, _, ok := BuildICMPEchoReplyFrame(reqOff, subnet, localIP, targets); ok {
		t.Fatal("should reject off-subnet source")
	}
	reqOtherTarget := makeICMPEchoFrame(srcMAC, dstMAC, [4]byte{192, 168, 77, 100}, [4]byte{9, 9, 9, 9}, 1, 1)
	if _, _, ok := BuildICMPEchoReplyFrame(reqOtherTarget, subnet, localIP, targets); ok {
		t.Fatal("should reject IP outside targets list")
	}
}

func TestTCPProxyOnLoopback(t *testing.T) {
	// Target echo server
	targetLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, e := targetLn.Accept()
			if e != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var listenPort uint16
	for cand := 17100; cand < 17300; cand++ {
		ln, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
		if e == nil {
			_ = ln.Close()
			listenPort = uint16(cand)
			break
		}
	}
	if listenPort == 0 {
		t.Fatal("could not find loopback proxy listen port")
	}

	proxy := NewTCPProxy(ProxyOptions{
		BindIP:       netip.MustParseAddr("127.0.0.1"),
		SubnetPrefix: netip.MustParsePrefix("127.0.0.0/8"),
		Rules: []ProxyRule{
			{ListenPort: listenPort, TargetAddr: targetLn.Addr().String(), Enabled: true},
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("TCPProxy.Start: %v", err)
	}
	defer proxy.Stop(context.Background())

	cli, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", listenPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_, _ = cli.Write([]byte("hello-cwmp-proxy"))
	if tc, ok := cli.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	resp, err := io.ReadAll(cli)
	if err != nil || string(resp) != "hello-cwmp-proxy" {
		t.Fatalf("unexpected proxy echo: %q err=%v", string(resp), err)
	}
}
