package dhcp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

func testHandler() *Handler {
	srvIP := netip.MustParseAddr("192.168.77.1")
	start := netip.MustParseAddr("192.168.77.100")
	end := netip.MustParseAddr("192.168.77.102")
	alloc := NewAllocator(start, end, 300*time.Second, 60*time.Second)
	return &Handler{
		Cfg: HandlerConfig{
			ServerIP:      srvIP,
			SubnetPrefix:  netip.MustParsePrefix("192.168.77.0/24"),
			SubnetMask:    net.CIDRMask(24, 32),
			LeaseDuration: 300 * time.Second,
			DomainName:    "miniacs.lab",
			ACSDiscovery:  true,
			ACSURL:        "http://acs.miniacs.lab:7547/",
		},
		Allocator: alloc,
	}
}

func TestAllocatorAndDORA(t *testing.T) {
	h := testHandler()
	now := time.Now()
	mac, _ := net.ParseMAC("00:11:22:33:44:55")

	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	discover.UpdateOption(dhcpv4.OptClassIdentifier("dslforum.org"))
	discover.UpdateOption(dhcpv4.OptHostName("lab-cpe-1"))

	res, err := h.Handle(discover, now)
	if err != nil || res == nil || res.Response == nil {
		t.Fatalf("DISCOVER failed: res=%+v err=%v", res, err)
	}
	if res.Response.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("expected OFFER, got %v", res.Response.MessageType())
	}
	offeredIP := res.Response.YourIPAddr.String()
	if offeredIP != "192.168.77.100" {
		t.Fatalf("unexpected offered IP: %s", offeredIP)
	}
	opt43 := res.Response.Options.Get(dhcpv4.OptionVendorSpecificInformation)
	if len(opt43) < 2 || string(opt43[2:]) != "http://acs.miniacs.lab:7547/" {
		t.Fatalf("unexpected TR-069 option 43: %x", opt43)
	}

	req, err := dhcpv4.NewRequestFromOffer(res.Response)
	if err != nil {
		t.Fatal(err)
	}
	req.UpdateOption(dhcpv4.OptClassIdentifier("dslforum.org"))
	ackRes, err := h.Handle(req, now.Add(time.Second))
	if err != nil || ackRes == nil || ackRes.Response == nil {
		t.Fatalf("REQUEST failed: %v", err)
	}
	if ackRes.Response.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("expected ACK, got %v", ackRes.Response.MessageType())
	}
	if len(h.Allocator.Snapshot()) != 1 || h.Allocator.Snapshot()[0].State != StateLeased {
		t.Fatalf("expected 1 leased entry, got %+v", h.Allocator.Snapshot())
	}

	// Off-subnet request must produce NAK.
	badReq, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("10.0.0.50"))),
	)
	nakRes, err := h.Handle(badReq, now.Add(2*time.Second))
	if err != nil || nakRes.Response.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("expected NAK for off-subnet request, got %+v err=%v", nakRes, err)
	}

	// Release clears lease.
	rel, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRelease),
	)
	if _, err := h.Handle(rel, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(h.Allocator.Snapshot()) != 0 {
		t.Fatalf("expected 0 leases after RELEASE")
	}
}

func TestOption125AndInform(t *testing.T) {
	h := testHandler()
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	// Enterprise 3561 (0x00000DE9), len=16, sub1(OUI)="001122", sub2(Serial)="SN1234"
	opt125 := []byte{
		0x00, 0x00, 0x0d, 0xe9, 16,
		1, 6, '0', '0', '1', '1', '2', '2',
		2, 6, 'S', 'N', '1', '2', '3', '4',
	}
	oui, serial, _ := parseOption125DSLForum(opt125)
	if oui != "001122" || serial != "SN1234" {
		t.Fatalf("unexpected option 125 parse: oui=%q serial=%q", oui, serial)
	}

	inform, _ := dhcpv4.NewInform(mac, net.ParseIP("192.168.77.150"))
	res, err := h.Handle(inform, time.Now())
	if err != nil || res.Response == nil || res.Response.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("INFORM failed: %+v err=%v", res, err)
	}
	if res.Response.IPAddressLeaseTime(0) != 0 {
		t.Fatalf("INFORM ACK must not include lease time")
	}
}

func TestServiceLoopbackDORA(t *testing.T) {
	clientConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	clientAddr := clientConn.LocalAddr().(*net.UDPAddr)

	// Pick free UDP port for DHCP server.
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvPort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	srvIP := netip.MustParseAddr("192.168.77.1")
	svc := NewService(Options{
		BindIP:            netip.MustParseAddr("127.0.0.1"),
		Port:              srvPort,
		AllowTestLoopback: true,
		PoolStart:         netip.MustParseAddr("192.168.77.100"),
		PoolEnd:           netip.MustParseAddr("192.168.77.110"),
		HandlerConfig: HandlerConfig{
			ServerIP:      srvIP,
			SubnetPrefix:  netip.MustParsePrefix("192.168.77.0/24"),
			SubnetMask:    net.CIDRMask(24, 32),
			LeaseDuration: 300 * time.Second,
			ACSDiscovery:  true,
			ACSURL:        "http://acs.miniacs.lab:7547/",
		},
		OverrideReplyAddress: clientAddr,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("DHCP service start: %v", err)
	}
	defer svc.Stop(context.Background())

	mac, _ := net.ParseMAC("02:00:00:00:00:99")
	disc, _ := dhcpv4.NewDiscovery(mac)
	disc.UpdateOption(dhcpv4.OptClassIdentifier("dslforum.org"))
	srvUDP := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: srvPort}
	if _, err := clientConn.WriteTo(disc.ToBytes(), srvUDP); err != nil {
		t.Fatal(err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := clientConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read OFFER: %v", err)
	}
	offer, err := dhcpv4.FromBytes(buf[:n])
	if err != nil || offer.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("invalid OFFER: %v", err)
	}
}

func TestTR369USPDHCPOption124And125(t *testing.T) {
	h := testHandler()
	h.Cfg.USPDiscovery = true
	h.Cfg.USPControllerURL = "ws://acs.miniacs.lab:8088/usp"
	h.Cfg.USPControllerEID = "proto::miniacs-controller"
	h.Cfg.USPProvisioningCode = "LAB-PROV"

	mac, _ := net.ParseMAC("02:11:22:33:44:77")
	disc, _ := dhcpv4.NewDiscovery(mac)
	// Option 124: Enterprise 3561 + len=3 + "usp"
	opt124 := []byte{0x00, 0x00, 0x0d, 0xe9, 3, 'u', 's', 'p'}
	disc.UpdateOption(dhcpv4.OptGeneric(dhcpv4.GenericOptionCode(124), opt124))

	res, err := h.Handle(disc, time.Now())
	if err != nil || res == nil || res.Response == nil {
		t.Fatalf("DISCOVER failed: %v", err)
	}
	if !res.Meta.USPVendor {
		t.Fatalf("expected USPVendor=true from Option 124")
	}
	opt125 := res.Response.Options.Get(dhcpv4.GenericOptionCode(125))
	if len(opt125) < 10 {
		t.Fatalf("expected DHCP Option 125 for USP discovery, got %x", opt125)
	}
	// Verify Enterprise 3561 (0x00000DE9) and sub-options 25, 26, 29.
	if opt125[0] != 0 || opt125[1] != 0 || opt125[2] != 0x0d || opt125[3] != 0xe9 {
		t.Fatalf("wrong enterprise ID in Option 125: %x", opt125[:4])
	}
	subs := map[byte]string{}
	block := opt125[5 : 5+int(opt125[4])]
	for pos := 0; pos+2 <= len(block); {
		code := block[pos]
		slen := int(block[pos+1])
		pos += 2
		subs[code] = string(block[pos : pos+slen])
		pos += slen
	}
	if subs[25] != "ws://acs.miniacs.lab:8088/usp" || subs[26] != "LAB-PROV" || subs[29] != "proto::miniacs-controller" {
		t.Fatalf("unexpected Option 125 USP sub-options: %+v", subs)
	}

	// Verify Always flag sends Option 125 even without Option 124/60.
	h.Cfg.USPDiscoveryAlways = true
	mac2, _ := net.ParseMAC("02:11:22:33:44:88")
	disc2, _ := dhcpv4.NewDiscovery(mac2)
	res2, err := h.Handle(disc2, time.Now())
	if err != nil || len(res2.Response.Options.Get(dhcpv4.GenericOptionCode(125))) == 0 {
		t.Fatalf("expected Option 125 when USPDiscoveryAlways=true")
	}
}
