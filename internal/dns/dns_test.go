package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestBuildReply(t *testing.T) {
	recs := map[string]RecordEntry{
		"acs.miniacs.lab.": {
			Hostname: "acs.miniacs.lab.",
			IP:       netip.MustParseAddr("192.168.77.1"),
			TTL:      60,
		},
	}

	// Known A query (case-insensitive)
	qA := new(mdns.Msg)
	qA.SetQuestion("ACS.MiniACS.Lab.", mdns.TypeA)
	resp, rcode, ans := BuildReply(qA, recs, false)
	if rcode != "NOERROR" || len(resp.Answer) != 1 || ans != "192.168.77.1" {
		t.Fatalf("unexpected A reply: rcode=%s ans=%s len=%d", rcode, ans, len(resp.Answer))
	}
	if resp.RecursionAvailable {
		t.Fatalf("RecursionAvailable must be false")
	}

	// Known AAAA query -> NOERROR empty answer
	qAAAA := new(mdns.Msg)
	qAAAA.SetQuestion("acs.miniacs.lab.", mdns.TypeAAAA)
	respAAAA, rcodeAAAA, _ := BuildReply(qAAAA, recs, false)
	if rcodeAAAA != "NOERROR" || len(respAAAA.Answer) != 0 {
		t.Fatalf("expected NOERROR empty answer for AAAA, got rcode=%s len=%d", rcodeAAAA, len(respAAAA.Answer))
	}

	// Unknown query -> NXDOMAIN (or REFUSED)
	qUnk := new(mdns.Msg)
	qUnk.SetQuestion("unknown.example.com.", mdns.TypeA)
	_, rcodeUnk, _ := BuildReply(qUnk, recs, false)
	if rcodeUnk != "NXDOMAIN" {
		t.Fatalf("expected NXDOMAIN, got %s", rcodeUnk)
	}
	_, rcodeRef, _ := BuildReply(qUnk, recs, true)
	if rcodeRef != "REFUSED" {
		t.Fatalf("expected REFUSED, got %s", rcodeRef)
	}
}

func TestServiceUDPTCPOnLoopback(t *testing.T) {
	// Find a port free for both UDP and TCP on 127.0.0.1 (avoids Windows excluded UDP ranges).
	var port int
	for i := 0; i < 20; i++ {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		cand := pc.LocalAddr().(*net.UDPAddr).Port
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
		_ = pc.Close()
		if err == nil {
			_ = ln.Close()
			port = cand
			break
		}
	}
	if port == 0 {
		for cand := 15653; cand < 15853; cand++ {
			addr := fmt.Sprintf("127.0.0.1:%d", cand)
			pc, err := net.ListenPacket("udp4", addr)
			if err != nil {
				continue
			}
			ln, err := net.Listen("tcp4", addr)
			_ = pc.Close()
			if err == nil {
				_ = ln.Close()
				port = cand
				break
			}
		}
	}
	if port == 0 {
		t.Fatal("failed to find free dual UDP+TCP port on 127.0.0.1")
	}

	svc := NewService(Options{
		BindIP:         netip.MustParseAddr("127.0.0.1"),
		Port:           port,
		ACSHostname:    "acs.miniacs.lab",
		ACSIP:          netip.MustParseAddr("192.168.77.1"),
		DefaultTTL:     60,
		DiagnosticMode: true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("DNS Start: %v", err)
	}
	defer svc.Stop(context.Background())

	addr := svc.Status().Addr
	for _, netProto := range []string{"udp", "tcp"} {
		c := &mdns.Client{Net: netProto, Timeout: 2 * time.Second}
		m := new(mdns.Msg)
		m.SetQuestion("acs.miniacs.lab.", mdns.TypeA)
		r, _, err := c.Exchange(m, addr)
		if err != nil {
			t.Fatalf("%s exchange failed: %v", netProto, err)
		}
		if r.Rcode != mdns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("%s unexpected reply: %+v", netProto, r)
		}
	}

	if len(svc.QueryLog()) < 2 {
		t.Fatalf("expected at least 2 query log entries, got %d", len(svc.QueryLog()))
	}
}

func TestBuildReplyCatchAllAndServiceToggle(t *testing.T) {
	recs := map[string]RecordEntry{
		"acs.miniacs.lab.": {
			Hostname: "acs.miniacs.lab.",
			IP:       netip.MustParseAddr("192.168.77.1"),
			TTL:      60,
		},
	}

	q := new(mdns.Msg)
	q.SetQuestion("random.isp.example.", mdns.TypeA)

	// Catch-all disabled -> NXDOMAIN
	_, rcodeOff, _ := BuildReplyWithCatchAll(q, recs, false, false, netip.MustParseAddr("192.168.77.1"), 60)
	if rcodeOff != "NXDOMAIN" {
		t.Fatalf("expected NXDOMAIN when catchAll=false, got %s", rcodeOff)
	}

	// Catch-all enabled -> NOERROR with catch-all IP
	respOn, rcodeOn, ansOn := BuildReplyWithCatchAll(q, recs, false, true, netip.MustParseAddr("192.168.77.1"), 45)
	if rcodeOn != "NOERROR" || len(respOn.Answer) != 1 || ansOn != "192.168.77.1 (catch-all)" {
		t.Fatalf("unexpected catch-all A reply: rcode=%s len=%d ans=%q", rcodeOn, len(respOn.Answer), ansOn)
	}

	// Non-A query with catch-all enabled -> NOERROR nodata
	qAAAA := new(mdns.Msg)
	qAAAA.SetQuestion("random.isp.example.", mdns.TypeAAAA)
	respAAAA, rcodeAAAA, ansAAAA := BuildReplyWithCatchAll(qAAAA, recs, false, true, netip.MustParseAddr("192.168.77.1"), 45)
	if rcodeAAAA != "NOERROR" || len(respAAAA.Answer) != 0 || ansAAAA != "(nodata)" {
		t.Fatalf("unexpected catch-all AAAA reply: rcode=%s len=%d ans=%q", rcodeAAAA, len(respAAAA.Answer), ansAAAA)
	}
}

func TestServiceForwardingWithLocalOverride(t *testing.T) {
	// Mock upstream DNS server on 127.0.0.1
	upPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upAddr := upPC.LocalAddr().String()
	muxUp := mdns.NewServeMux()
	muxUp.HandleFunc(".", func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeA {
			m.Answer = append(m.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
				A:   net.ParseIP("203.0.113.77"),
			})
		}
		_ = w.WriteMsg(m)
	})
	upSrv := &mdns.Server{PacketConn: upPC, Handler: muxUp}
	go func() { _ = upSrv.ActivateAndServe() }()
	defer upSrv.Shutdown()

	// Find dual port for MiniACS DNS service
	var port int
	for cand := 15860; cand < 16050; cand++ {
		addr := fmt.Sprintf("127.0.0.1:%d", cand)
		pc, e1 := net.ListenPacket("udp4", addr)
		if e1 != nil {
			continue
		}
		ln, e2 := net.Listen("tcp4", addr)
		_ = pc.Close()
		if e2 == nil {
			_ = ln.Close()
			port = cand
			break
		}
	}
	if port == 0 {
		t.Fatal("failed to find free dual port")
	}

	svc := NewService(Options{
		BindIP:         netip.MustParseAddr("127.0.0.1"),
		Port:           port,
		ACSHostname:    "acs.miniacs.lab",
		ACSIP:          netip.MustParseAddr("192.168.77.1"),
		ForwardEnabled: true,
		UpstreamServer: upAddr,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop(context.Background())

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}

	// Local override wins even when forwarding is enabled
	mLocal := new(mdns.Msg)
	mLocal.SetQuestion("acs.miniacs.lab.", mdns.TypeA)
	rLocal, _, err := c.Exchange(mLocal, svc.Status().Addr)
	if err != nil || len(rLocal.Answer) != 1 || rLocal.Answer[0].(*mdns.A).A.String() != "192.168.77.1" {
		t.Fatalf("local override failed: r=%+v err=%v", rLocal, err)
	}

	// Unknown query forwards to upstream mock
	mFwd := new(mdns.Msg)
	mFwd.SetQuestion("genieacs.remote.example.", mdns.TypeA)
	rFwd, _, err := c.Exchange(mFwd, svc.Status().Addr)
	if err != nil || len(rFwd.Answer) != 1 || rFwd.Answer[0].(*mdns.A).A.String() != "203.0.113.77" {
		t.Fatalf("upstream forwarding failed: r=%+v err=%v", rFwd, err)
	}
}

func TestUSPDNSSDRecords(t *testing.T) {
	sdCfg := USPDNSSDConfig{
		Enabled:       true,
		Domain:        "miniacs.lab",
		TargetHost:    "acs.miniacs.lab",
		TargetIP:      netip.MustParseAddr("192.168.77.1"),
		ControllerEID: "proto::miniacs-controller",
		TTL:           60,
		WSEnabled:     true,
		WSPort:        8088,
		WSPath:        "/usp",
		WSTLS:         true,
		MQTTEnabled:   true,
		MQTTPort:      1883,
		MQTTTopic:     "usp/controller/miniacs",
		STOMPEnabled:  true,
		STOMPPort:     61613,
		STOMPDest:     "/queue/usp/controller/miniacs",
	}

	// PTR _usp-ctr-ws._tcp.miniacs.lab.
	qPTR := new(mdns.Msg)
	qPTR.SetQuestion("_usp-ctr-ws._tcp.miniacs.lab.", mdns.TypePTR)
	resp, rcode, _, matched := BuildUSPDNSSDReply(qPTR, sdCfg)
	if !matched || rcode != "NOERROR" || len(resp.Answer) != 1 {
		t.Fatalf("PTR failed: matched=%v rcode=%s len=%d", matched, rcode, len(resp.Answer))
	}
	if ptr, ok := resp.Answer[0].(*mdns.PTR); !ok || ptr.Ptr != "miniacs._usp-ctr-ws._tcp.miniacs.lab." {
		t.Fatalf("unexpected PTR answer: %+v", resp.Answer[0])
	}
	if len(resp.Extra) < 3 {
		t.Fatalf("expected SRV+TXT+A extra records, got %d", len(resp.Extra))
	}

	// SRV _usp-ctr-mqtt._tcp.miniacs.lab.
	qSRV := new(mdns.Msg)
	qSRV.SetQuestion("miniacs._usp-ctr-mqtt._tcp.miniacs.lab.", mdns.TypeSRV)
	respSRV, _, _, matchedSRV := BuildUSPDNSSDReply(qSRV, sdCfg)
	if !matchedSRV || len(respSRV.Answer) != 1 {
		t.Fatalf("SRV failed: matched=%v", matchedSRV)
	}
	if srv, ok := respSRV.Answer[0].(*mdns.SRV); !ok || srv.Port != 1883 || srv.Target != "acs.miniacs.lab." {
		t.Fatalf("unexpected SRV answer: %+v", respSRV.Answer[0])
	}

	// TXT _usp-ctr-stomp._tcp.local.
	qTXT := new(mdns.Msg)
	qTXT.SetQuestion("miniacs._usp-ctr-stomp._tcp.local.", mdns.TypeTXT)
	respTXT, _, _, matchedTXT := BuildUSPDNSSDReply(qTXT, sdCfg)
	if !matchedTXT || len(respTXT.Answer) != 1 {
		t.Fatalf("TXT failed: matched=%v", matchedTXT)
	}
	txt := respTXT.Answer[0].(*mdns.TXT)
	joined := fmt.Sprintf("%v", txt.Txt)
	if len(txt.Txt) < 3 || txt.Txt[0] != "path=/queue/usp/controller/miniacs" {
		t.Fatalf("unexpected TXT records: %s", joined)
	}
}
