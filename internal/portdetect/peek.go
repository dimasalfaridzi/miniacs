package portdetect

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"miniacs/internal/security"
)

// PacketInfo summarizes decoded IPv4/TCP/UDP metadata from a raw packet.
type PacketInfo struct {
	SrcIP      netip.Addr
	DstIP      netip.Addr
	Proto      string
	SrcPort    uint16
	DstPort    uint16
	TCPFlags   string
	PayloadLen int
}

// ParseIPv4Packet decodes IPv4 TCP/UDP port numbers and TCP flags from a raw IP packet.
func ParseIPv4Packet(pkt []byte) (PacketInfo, bool) {
	if len(pkt) < 20 {
		return PacketInfo{}, false
	}
	ver := pkt[0] >> 4
	if ver != 4 {
		return PacketInfo{}, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return PacketInfo{}, false
	}

	var src4, dst4 [4]byte
	copy(src4[:], pkt[12:16])
	copy(dst4[:], pkt[16:20])
	info := PacketInfo{
		SrcIP: netip.AddrFrom4(src4),
		DstIP: netip.AddrFrom4(dst4),
	}

	proto := pkt[9]
	l4 := pkt[ihl:]
	switch proto {
	case 1: // ICMP
		if len(l4) < 8 {
			return PacketInfo{}, false
		}
		if l4[0] != 8 { // Echo Request only
			return PacketInfo{}, false
		}
		info.Proto = "ICMP"
		info.DstPort = 0
		info.TCPFlags = "Echo Request"
		info.PayloadLen = len(l4) - 8
		return info, true
	case 6: // TCP
		if len(l4) < 20 {
			return PacketInfo{}, false
		}
		info.Proto = "TCP"
		info.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		info.DstPort = binary.BigEndian.Uint16(l4[2:4])
		dataOff := int(l4[12]>>4) * 4
		if dataOff >= 20 && len(l4) >= dataOff {
			info.PayloadLen = len(l4) - dataOff
		}
		info.TCPFlags = formatTCPFlags(l4[13])
		return info, true
	case 17: // UDP
		if len(l4) < 8 {
			return PacketInfo{}, false
		}
		info.Proto = "UDP"
		info.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		info.DstPort = binary.BigEndian.Uint16(l4[2:4])
		info.PayloadLen = len(l4) - 8
		return info, true
	default:
		return PacketInfo{}, false
	}
}

func formatTCPFlags(b byte) string {
	var flags []string
	if b&0x02 != 0 {
		flags = append(flags, "SYN")
	}
	if b&0x10 != 0 {
		flags = append(flags, "ACK")
	}
	if b&0x01 != 0 {
		flags = append(flags, "FIN")
	}
	if b&0x04 != 0 {
		flags = append(flags, "RST")
	}
	if b&0x08 != 0 {
		flags = append(flags, "PSH")
	}
	return strings.Join(flags, ",")
}

// PeekResult describes protocol clues extracted from an initial TCP probe payload.
type PeekResult struct {
	Proto    string
	Detail   string
	HTTPPath string
	Host     string
}

var httpMethods = []string{"POST ", "GET ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "PATCH "}

// PeekTCPPayload inspects initial client bytes on a probe socket to identify HTTP URL paths,
// TLS ClientHello SNI hostnames, or raw TCP traffic, redacting sensitive headers cleanly.
func PeekTCPPayload(buf []byte) PeekResult {
	if len(buf) == 0 {
		return PeekResult{
			Proto:  "TCP",
			Detail: "TCP connect (no data)",
		}
	}

	// TLS Record Layer: ContentType=Handshake(22 / 0x16), LegacyVersion=0x03xx, HandshakeType=ClientHello(1)
	if len(buf) >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01 {
		sni := extractTLSSNI(buf)
		if sni != "" {
			sni = security.RedactString(sni)
			return PeekResult{
				Proto:  "TLS/HTTPS",
				Detail: "TLS ClientHello SNI: " + sni,
				Host:   sni,
			}
		}
		return PeekResult{
			Proto:  "TLS/HTTPS",
			Detail: "TLS ClientHello",
		}
	}

	rawStr := string(buf)
	for _, m := range httpMethods {
		if strings.HasPrefix(rawStr, m) {
			lines := strings.Split(strings.ReplaceAll(rawStr, "\r\n", "\n"), "\n")
			reqLine := strings.TrimSpace(lines[0])
			parts := strings.SplitN(reqLine, " ", 3)
			method := strings.TrimSpace(m)
			reqPath := ""
			if len(parts) >= 2 {
				reqPath = strings.TrimSpace(parts[1])
			}
			var host string
			for _, ln := range lines[1:] {
				colon := strings.IndexByte(ln, ':')
				if colon <= 0 {
					continue
				}
				hdrName := strings.TrimSpace(ln[:colon])
				if strings.EqualFold(hdrName, "Host") {
					host = strings.TrimSpace(ln[colon+1:])
					break
				}
				// Never extract or display Authorization / Cookie headers.
			}
			low := strings.ToLower(rawStr)
			proto := "HTTP"
			if strings.Contains(low, "soapaction") || strings.Contains(low, "cwmp") || strings.Contains(low, "envelope") {
				proto = "HTTP/CWMP"
			}
			detail := fmt.Sprintf("%s %s", method, security.RedactString(reqPath))
			if host != "" {
				detail += fmt.Sprintf(" (Host: %s)", security.RedactString(host))
			}
			return PeekResult{
				Proto:    proto,
				Detail:   strings.TrimSpace(detail),
				HTTPPath: security.RedactString(reqPath),
				Host:     security.RedactString(host),
			}
		}
	}

	return PeekResult{
		Proto:  "TCP",
		Detail: fmt.Sprintf("%d bytes received", len(buf)),
	}
}

// extractTLSSNI parses a TLS ClientHello packet to extract the server_name extension (type 0x0000).
func extractTLSSNI(pkt []byte) string {
	if len(pkt) < 5 || pkt[0] != 0x16 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(pkt[3:5]))
	end := 5 + recLen
	if end > len(pkt) {
		end = len(pkt)
	}
	if end < 43 || pkt[5] != 0x01 {
		return ""
	}
	// Handshake header: type(1) + len(3) + version(2) + random(32) = 38 bytes after index 5 -> idx 43
	pos := 5 + 1 + 3 + 2 + 32
	if pos >= end {
		return ""
	}
	// SessionID length
	sessIDLen := int(pkt[pos])
	pos += 1 + sessIDLen
	if pos+2 > end {
		return ""
	}
	// CipherSuites length
	csLen := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2 + csLen
	if pos >= end {
		return ""
	}
	// CompressionMethods length
	cmLen := int(pkt[pos])
	pos += 1 + cmLen
	if pos+2 > end {
		return ""
	}
	// Extensions total length
	extTotal := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		extEnd = end
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(pkt[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := pkt[p]
				nameLen := int(binary.BigEndian.Uint16(pkt[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 {
					return string(pkt[p : p+nameLen])
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}
