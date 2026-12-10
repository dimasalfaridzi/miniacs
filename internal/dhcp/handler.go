package dhcp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// HandlerConfig defines DHCP server behavior and option values.
type HandlerConfig struct {
	ServerIP             netip.Addr
	SubnetPrefix         netip.Prefix
	SubnetMask           net.IPMask
	LeaseDuration        time.Duration
	DomainName           string
	AdvertiseRouter      bool
	ACSDiscovery         bool
	ACSDiscoveryAlways   bool
	ACSURL               string
	UseDirectedBroadcast bool
	USPDiscovery         bool
	USPDiscoveryAlways   bool
	USPControllerURL     string
	USPControllerEID     string
	USPProvisioningCode  string
}

// Handler processes decoded DHCPv4 requests and produces responses and destinations.
type Handler struct {
	Cfg       HandlerConfig
	Allocator *Allocator
}

// HandleResult captures the outcome of handling a single DHCPv4 packet.
type HandleResult struct {
	Response *dhcpv4.DHCPv4
	Dest     *net.UDPAddr
	Event    string
	MAC      string
	IP       netip.Addr
	Meta     ClientMeta
}

// Handle evaluates req and returns the DHCPv4 reply (if any) and target UDP destination.
func (h *Handler) Handle(req *dhcpv4.DHCPv4, now time.Time) (*HandleResult, error) {
	if req == nil || req.OpCode != dhcpv4.OpcodeBootRequest {
		return nil, nil
	}

	mac := normalizeMAC(req.ClientHWAddr.String())
	meta := extractMeta(req)
	msgType := req.MessageType()

	switch msgType {
	case dhcpv4.MessageTypeDiscover:
		var reqIP netip.Addr
		if p := req.RequestedIPAddress(); p != nil {
			if a, ok := netip.AddrFromSlice(p.To4()); ok {
				reqIP = a
			}
		}
		lease, ok := h.Allocator.AllocateOffer(mac, reqIP, meta, now)
		if !ok {
			return &HandleResult{Event: "pool-exhausted", MAC: mac, Meta: meta}, nil
		}
		resp, err := h.buildReply(req, dhcpv4.MessageTypeOffer, lease.IP, meta, true)
		if err != nil {
			return nil, err
		}
		return &HandleResult{
			Response: resp,
			Dest:     h.resolveDest(req, false),
			Event:    "DHCPOFFER",
			MAC:      mac,
			IP:       lease.IP,
			Meta:     meta,
		}, nil

	case dhcpv4.MessageTypeRequest:
		// If client included Server Identifier (Option 54) for another server, drop offer and ignore.
		if sid := req.ServerIdentifier(); sid != nil && !sid.IsUnspecified() {
			if sidAddr, ok := netip.AddrFromSlice(sid.To4()); ok && sidAddr != h.Cfg.ServerIP {
				h.Allocator.ReleaseOffer(mac)
				return &HandleResult{Event: "ignored-other-server", MAC: mac, Meta: meta}, nil
			}
		}

		reqIP := requestedOrClientIP(req)
		if !reqIP.Is4() || reqIP.IsUnspecified() || !h.Cfg.SubnetPrefix.Contains(reqIP) {
			resp, err := h.buildNAK(req)
			if err != nil {
				return nil, err
			}
			return &HandleResult{
				Response: resp,
				Dest:     h.resolveDest(req, true),
				Event:    "DHCPNAK",
				MAC:      mac,
				IP:       reqIP,
				Meta:     meta,
			}, nil
		}

		lease, ok := h.Allocator.CommitRequest(mac, reqIP, meta, now)
		if !ok {
			resp, err := h.buildNAK(req)
			if err != nil {
				return nil, err
			}
			return &HandleResult{
				Response: resp,
				Dest:     h.resolveDest(req, true),
				Event:    "DHCPNAK",
				MAC:      mac,
				IP:       reqIP,
				Meta:     meta,
			}, nil
		}

		resp, err := h.buildReply(req, dhcpv4.MessageTypeAck, lease.IP, meta, true)
		if err != nil {
			return nil, err
		}
		return &HandleResult{
			Response: resp,
			Dest:     h.resolveDest(req, false),
			Event:    "DHCPACK",
			MAC:      mac,
			IP:       lease.IP,
			Meta:     meta,
		}, nil

	case dhcpv4.MessageTypeRelease:
		h.Allocator.Release(mac)
		return &HandleResult{Event: "DHCPRELEASE", MAC: mac, Meta: meta}, nil

	case dhcpv4.MessageTypeDecline:
		reqIP := requestedOrClientIP(req)
		h.Allocator.Decline(mac, reqIP, now)
		return &HandleResult{Event: "DHCPDECLINE", MAC: mac, IP: reqIP, Meta: meta}, nil

	case dhcpv4.MessageTypeInform:
		resp, err := h.buildReply(req, dhcpv4.MessageTypeAck, netip.Addr{}, meta, false)
		if err != nil {
			return nil, err
		}
		return &HandleResult{
			Response: resp,
			Dest:     h.resolveDest(req, false),
			Event:    "DHCPINFORM-ACK",
			MAC:      mac,
			Meta:     meta,
		}, nil

	default:
		return nil, nil
	}
}

func (h *Handler) buildReply(req *dhcpv4.DHCPv4, mtype dhcpv4.MessageType, yiaddr netip.Addr, meta ClientMeta, includeLease bool) (*dhcpv4.DHCPv4, error) {
	resp, err := dhcpv4.NewReplyFromRequest(req)
	if err != nil {
		return nil, fmt.Errorf("new dhcp reply: %w", err)
	}
	srvNetIP := net.IP(h.Cfg.ServerIP.AsSlice())
	resp.ServerIPAddr = srvNetIP
	if yiaddr.Is4() {
		resp.YourIPAddr = net.IP(yiaddr.AsSlice())
	} else {
		resp.YourIPAddr = net.IPv4zero
	}

	resp.UpdateOption(dhcpv4.OptMessageType(mtype))
	resp.UpdateOption(dhcpv4.OptServerIdentifier(srvNetIP))
	resp.UpdateOption(dhcpv4.OptSubnetMask(h.Cfg.SubnetMask))
	resp.UpdateOption(dhcpv4.OptDNS(srvNetIP))

	if h.Cfg.AdvertiseRouter {
		resp.UpdateOption(dhcpv4.OptRouter(srvNetIP))
	}
	if strings.TrimSpace(h.Cfg.DomainName) != "" {
		resp.UpdateOption(dhcpv4.OptDomainName(strings.TrimSpace(h.Cfg.DomainName)))
	}

	if includeLease {
		lt := h.Cfg.LeaseDuration
		if lt <= 0 {
			lt = 300 * time.Second
		}
		resp.UpdateOption(dhcpv4.OptIPAddressLeaseTime(lt))
		resp.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionRenewTimeValue, durationU32Bytes(lt/2)))
		resp.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionRebindingTimeValue, durationU32Bytes(lt*7/8)))
	}

	if h.shouldSendOption43(meta.VendorClass) && h.Cfg.ACSURL != "" {
		opt43 := encodeTR069Option43(h.Cfg.ACSURL)
		if len(opt43) > 0 {
			resp.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionVendorSpecificInformation, opt43))
		}
	}

	if h.shouldSendOption125USP(req, meta) && strings.TrimSpace(h.Cfg.USPControllerURL) != "" {
		opt125 := encodeTR369Option125(h.Cfg.USPControllerURL, h.Cfg.USPProvisioningCode, h.Cfg.USPControllerEID)
		if len(opt125) > 0 {
			resp.UpdateOption(dhcpv4.OptGeneric(dhcpv4.GenericOptionCode(125), opt125))
		}
	}

	return resp, nil
}

func (h *Handler) buildNAK(req *dhcpv4.DHCPv4) (*dhcpv4.DHCPv4, error) {
	resp, err := dhcpv4.NewReplyFromRequest(req)
	if err != nil {
		return nil, fmt.Errorf("new dhcp nak: %w", err)
	}
	srvNetIP := net.IP(h.Cfg.ServerIP.AsSlice())
	resp.YourIPAddr = net.IPv4zero
	resp.ClientIPAddr = net.IPv4zero
	resp.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeNak))
	resp.UpdateOption(dhcpv4.OptServerIdentifier(srvNetIP))
	resp.UpdateOption(dhcpv4.OptMessage("Address not valid for isolated MiniACS subnet"))
	return resp, nil
}

func (h *Handler) shouldSendOption43(vendorClass string) bool {
	if !h.Cfg.ACSDiscovery {
		return false
	}
	if h.Cfg.ACSDiscoveryAlways {
		return true
	}
	return strings.Contains(strings.ToLower(vendorClass), "dslforum.org")
}

func (h *Handler) shouldSendOption125USP(req *dhcpv4.DHCPv4, meta ClientMeta) bool {
	if !h.Cfg.USPDiscovery {
		return false
	}
	if h.Cfg.USPDiscoveryAlways || meta.USPVendor {
		return true
	}
	if prl := req.ParameterRequestList(); len(prl) > 0 {
		for _, code := range prl {
			if code == dhcpv4.GenericOptionCode(125) {
				return true
			}
		}
	}
	return false
}

// resolveDest determines the safe Windows UDP destination without relying on raw
// sockets or unicast-to-yiaddr (which fails without an ARP entry on Windows).
func (h *Handler) resolveDest(req *dhcpv4.DHCPv4, isNAK bool) *net.UDPAddr {
	if req.GatewayIPAddr != nil && !req.GatewayIPAddr.IsUnspecified() {
		return &net.UDPAddr{IP: req.GatewayIPAddr.To4(), Port: dhcpv4.ServerPort}
	}
	if !isNAK && req.ClientIPAddr != nil && !req.ClientIPAddr.IsUnspecified() {
		return &net.UDPAddr{IP: req.ClientIPAddr.To4(), Port: dhcpv4.ClientPort}
	}
	if h.Cfg.UseDirectedBroadcast && h.Cfg.SubnetPrefix.IsValid() {
		bcast := subnetBroadcast(h.Cfg.SubnetPrefix)
		return &net.UDPAddr{IP: net.IP(bcast.AsSlice()), Port: dhcpv4.ClientPort}
	}
	return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
}

func requestedOrClientIP(req *dhcpv4.DHCPv4) netip.Addr {
	if p := req.RequestedIPAddress(); p != nil && !p.IsUnspecified() {
		if a, ok := netip.AddrFromSlice(p.To4()); ok {
			return a
		}
	}
	if req.ClientIPAddr != nil && !req.ClientIPAddr.IsUnspecified() {
		if a, ok := netip.AddrFromSlice(req.ClientIPAddr.To4()); ok {
			return a
		}
	}
	return netip.Addr{}
}

func extractMeta(req *dhcpv4.DHCPv4) ClientMeta {
	var m ClientMeta
	m.Hostname = strings.TrimRight(req.HostName(), "\x00")
	m.VendorClass = strings.TrimRight(req.ClassIdentifier(), "\x00")
	if cid := req.Options.Get(dhcpv4.OptionClientIdentifier); len(cid) > 0 {
		m.ClientID = hex.EncodeToString(cid)
	}
	if opt124 := req.Options.Get(dhcpv4.GenericOptionCode(124)); len(opt124) > 0 {
		if parseOption124USP(opt124) {
			m.USPVendor = true
		}
	}
	if strings.Contains(strings.ToLower(m.VendorClass), "usp") {
		m.USPVendor = true
	}
	if opt125 := req.Options.Get(dhcpv4.GenericOptionCode(125)); len(opt125) > 0 {
		m.OUI, m.Serial, m.ProductClass = parseOption125DSLForum(opt125)
	}
	return m
}

// encodeTR369Option125 encodes Broadband Forum Enterprise 3561 sub-options for TR-369 USP discovery:
// sub-option 25 (Controller URL), optional sub-option 26 (Provisioning Code), optional sub-option 29 (Endpoint ID).
func encodeTR369Option125(controllerURL, provCode, controllerEID string) []byte {
	var sub []byte
	appendTLV := func(code byte, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		b := []byte(val)
		if len(b) > 250 {
			b = b[:250]
		}
		sub = append(sub, code, byte(len(b)))
		sub = append(sub, b...)
	}
	appendTLV(25, controllerURL)
	appendTLV(26, provCode)
	appendTLV(29, controllerEID)
	if len(sub) == 0 || len(sub) > 250 {
		return nil
	}
	out := make([]byte, 5+len(sub))
	binary.BigEndian.PutUint32(out[0:4], 3561)
	out[4] = byte(len(sub))
	copy(out[5:], sub)
	return out
}

// parseOption124USP detects Broadband Forum Enterprise 3561 carrying "usp" in DHCP Option 124.
func parseOption124USP(data []byte) bool {
	pos := 0
	for pos+5 <= len(data) {
		ent := binary.BigEndian.Uint32(data[pos : pos+4])
		dlen := int(data[pos+4])
		pos += 5
		if pos+dlen > len(data) {
			break
		}
		block := string(data[pos : pos+dlen])
		pos += dlen
		if ent == 3561 && strings.Contains(strings.ToLower(block), "usp") {
			return true
		}
	}
	return false
}

// encodeTR069Option43 encodes TR-069 sub-option 1 (ACS URL) per Broadband Forum TR-069 Annex F.
func encodeTR069Option43(acsURL string) []byte {
	b := []byte(acsURL)
	if len(b) == 0 || len(b) > 253 {
		return nil
	}
	out := make([]byte, 2+len(b))
	out[0] = 1 // Sub-option 1: ACS URL
	out[1] = byte(len(b))
	copy(out[2:], b)
	return out
}

// parseOption125DSLForum parses BBF Enterprise 3561 sub-options (1=OUI, 2=Serial, 3=ProductClass).
func parseOption125DSLForum(data []byte) (oui, serial, productClass string) {
	pos := 0
	for pos+5 <= len(data) {
		ent := binary.BigEndian.Uint32(data[pos : pos+4])
		dataLen := int(data[pos+4])
		pos += 5
		if pos+dataLen > len(data) {
			break
		}
		block := data[pos : pos+dataLen]
		pos += dataLen
		if ent != 3561 {
			continue
		}
		subPos := 0
		for subPos+2 <= len(block) {
			code := block[subPos]
			slen := int(block[subPos+1])
			subPos += 2
			if subPos+slen > len(block) {
				break
			}
			val := string(block[subPos : subPos+slen])
			subPos += slen
			switch code {
			case 1:
				oui = val
			case 2:
				serial = val
			case 3:
				productClass = val
			}
		}
	}
	return oui, serial, productClass
}

func durationU32Bytes(d time.Duration) []byte {
	sec := uint32(d.Seconds())
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], sec)
	return b[:]
}

func subnetBroadcast(p netip.Prefix) netip.Addr {
	m := p.Masked()
	base := addrToU32(m.Addr())
	var mask uint32
	if m.Bits() > 0 {
		mask = ^uint32(0) << (32 - m.Bits())
	}
	return u32ToAddr(base | ^mask)
}
