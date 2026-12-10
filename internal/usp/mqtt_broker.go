package usp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MQTT packet types.
const (
	mqttCONNECT     = 1
	mqttCONNACK     = 2
	mqttPUBLISH     = 3
	mqttPUBACK      = 4
	mqttSUBSCRIBE   = 8
	mqttSUBACK      = 9
	mqttUNSUBSCRIBE = 10
	mqttUNSUBACK    = 11
	mqttPINGREQ     = 12
	mqttPINGRESP    = 13
	mqttDISCONNECT  = 14
)

// MQTT 5.0 property IDs used by USP TR-369 (obuspa compatible).
const (
	mqttPropContentType   byte = 0x03
	mqttPropResponseTopic byte = 0x08
)

type mqttPublishedMsg struct {
	Topic         string
	Payload       []byte
	ResponseTopic string
	ContentType   string
	Peer          string
	ProtoLevel    byte
}

type mqttBrokerClient struct {
	conn       net.Conn
	writeMu    sync.Mutex
	clientID   string
	protoLevel byte // 4 = 3.1.1, 5 = 5.0
	subs       map[string]byte
	remote     string
}

func (c *mqttBrokerClient) writePacket(packet []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(packet)
	return err
}

// mqttBroker embeds a lightweight pure-Go MQTT 3.1.1 & 5.0 broker strictly bound to bindIP.
type mqttBroker struct {
	bindIP   netip.Addr
	port     int
	authUser string
	authPass string
	tlsCfg   *tls.Config

	ln        net.Listener
	mu        sync.RWMutex
	clients   map[*mqttBrokerClient]struct{}
	localSubs []string
	onPublish func(msg mqttPublishedMsg)
	onClose   func(clientID string)
	pktSeq    atomic.Uint32
}

func newMQTTBroker(bindIP netip.Addr, port int, authUser, authPass string, tlsCfg *tls.Config,
	localSubs []string, onPublish func(mqttPublishedMsg), onClose func(string)) *mqttBroker {
	return &mqttBroker{
		bindIP:    bindIP,
		port:      port,
		authUser:  authUser,
		authPass:  authPass,
		tlsCfg:    tlsCfg,
		clients:   make(map[*mqttBrokerClient]struct{}),
		localSubs: localSubs,
		onPublish: onPublish,
		onClose:   onClose,
	}
}

func (b *mqttBroker) start(ctx context.Context) (string, error) {
	addr := fmt.Sprintf("%s:%d", b.bindIP.String(), b.port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return "", fmt.Errorf("bind USP MQTT broker %s: %w", addr, err)
	}
	if b.tlsCfg != nil {
		ln = tls.NewListener(ln, b.tlsCfg)
	}
	b.ln = ln

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go b.serveConn(conn)
		}
	}()
	go func() {
		<-ctx.Done()
		b.stop()
	}()
	return ln.Addr().String(), nil
}

func (b *mqttBroker) stop() {
	if b.ln != nil {
		_ = b.ln.Close()
	}
	b.mu.Lock()
	list := make([]*mqttBrokerClient, 0, len(b.clients))
	for c := range b.clients {
		list = append(list, c)
	}
	b.clients = make(map[*mqttBrokerClient]struct{})
	b.mu.Unlock()
	for _, c := range list {
		_ = c.conn.Close()
	}
}

func (b *mqttBroker) publishFromController(topic string, payload []byte, responseTopic string, preferV5 bool) error {
	b.mu.RLock()
	targets := make([]*mqttBrokerClient, 0, len(b.clients))
	for c := range b.clients {
		for sub := range c.subs {
			if mqttTopicMatch(sub, topic) {
				targets = append(targets, c)
				break
			}
		}
	}
	b.mu.RUnlock()

	if len(targets) == 0 {
		return fmt.Errorf("no MQTT subscriber for topic %q", topic)
	}

	var firstErr error
	delivered := 0
	for _, c := range targets {
		useV5 := c.protoLevel == 5 || (c.protoLevel == 0 && preferV5)
		wireTopic := topic
		if !useV5 && responseTopic != "" && !strings.Contains(wireTopic, "/reply-to=") {
			wireTopic = strings.TrimRight(wireTopic, "/") + "/reply-to=" + url.QueryEscape(responseTopic)
		}
		pkt := buildMQTTPublishPacket(wireTopic, payload, 0, 0, responseTopic, "usp.msg", useV5)
		if err := c.writePacket(pkt); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		delivered++
	}
	if delivered == 0 && firstErr != nil {
		return firstErr
	}
	return nil
}

func (b *mqttBroker) serveConn(conn net.Conn) {
	br := bufio.NewReader(conn)
	cli := &mqttBrokerClient{
		conn:   conn,
		subs:   make(map[string]byte),
		remote: conn.RemoteAddr().String(),
	}

	defer func() {
		b.mu.Lock()
		delete(b.clients, cli)
		b.mu.Unlock()
		_ = conn.Close()
		if cli.clientID != "" && b.onClose != nil {
			b.onClose(cli.clientID)
		}
	}()

	// Expect CONNECT first.
	ptype, _, body, err := readMQTTPacket(br)
	if err != nil || ptype != mqttCONNECT {
		return
	}
	protoLevel, clientID, user, pass, ok := parseMQTTConnect(body)
	if !ok {
		return
	}
	if b.authUser != "" || b.authPass != "" {
		if user != b.authUser || (b.authPass != "" && pass != b.authPass) {
			_ = cli.writePacket(buildMQTTConnack(protoLevel, 0x05)) // Not authorized
			return
		}
	}
	cli.protoLevel = protoLevel
	cli.clientID = clientID
	if err := cli.writePacket(buildMQTTConnack(protoLevel, 0x00)); err != nil {
		return
	}

	b.mu.Lock()
	b.clients[cli] = struct{}{}
	b.mu.Unlock()

	for {
		ptype, flags, body, err := readMQTTPacket(br)
		if err != nil {
			return
		}
		switch ptype {
		case mqttPINGREQ:
			_ = cli.writePacket([]byte{mqttPINGRESP << 4, 0})
		case mqttDISCONNECT:
			return
		case mqttSUBSCRIBE:
			pktID, topics, qoss, ok := parseMQTTSubscribe(body, cli.protoLevel)
			if !ok {
				return
			}
			b.mu.Lock()
			granted := make([]byte, len(topics))
			for i, t := range topics {
				q := qoss[i]
				if q > 1 {
					q = 1
				}
				cli.subs[t] = q
				granted[i] = q
			}
			b.mu.Unlock()
			_ = cli.writePacket(buildMQTTSuback(cli.protoLevel, pktID, granted))
		case mqttUNSUBSCRIBE:
			pktID, topics, ok := parseMQTTUnsubscribe(body, cli.protoLevel)
			if !ok {
				return
			}
			b.mu.Lock()
			for _, t := range topics {
				delete(cli.subs, t)
			}
			b.mu.Unlock()
			_ = cli.writePacket(buildMQTTUnsuback(cli.protoLevel, pktID))
		case mqttPUBLISH:
			qos := (flags >> 1) & 0x03
			topic, pktID, payload, respTopic, contentType, ok := parseMQTTPublish(body, qos, cli.protoLevel)
			if !ok {
				return
			}
			if qos == 1 {
				_ = cli.writePacket(buildMQTTPuback(cli.protoLevel, pktID))
			}

			// Extract OBUSPA MQTT 3.1.1 /reply-to=<url-encoded> suffix if present.
			baseTopic := topic
			if idx := strings.Index(topic, "/reply-to="); idx >= 0 {
				baseTopic = topic[:idx]
				rawReply := topic[idx+len("/reply-to="):]
				if respTopic == "" {
					if unesc, uErr := url.QueryUnescape(rawReply); uErr == nil {
						respTopic = unesc
					} else {
						respTopic = rawReply
					}
				}
			}

			// Route to controller if topic matches any local controller subscription.
			deliverLocal := false
			for _, ls := range b.localSubs {
				if mqttTopicMatch(ls, baseTopic) || mqttTopicMatch(ls, topic) {
					deliverLocal = true
					break
				}
			}
			if deliverLocal && b.onPublish != nil {
				b.onPublish(mqttPublishedMsg{
					Topic:         baseTopic,
					Payload:       payload,
					ResponseTopic: respTopic,
					ContentType:   contentType,
					Peer:          cli.remote,
					ProtoLevel:    cli.protoLevel,
				})
			}

			// Also fan out to any remote client subscribers.
			b.mu.RLock()
			var others []*mqttBrokerClient
			for c := range b.clients {
				if c == cli {
					continue
				}
				for sub := range c.subs {
					if mqttTopicMatch(sub, topic) || mqttTopicMatch(sub, baseTopic) {
						others = append(others, c)
						break
					}
				}
			}
			b.mu.RUnlock()
			for _, c := range others {
				outPkt := buildMQTTPublishPacket(topic, payload, 0, 0, respTopic, contentType, c.protoLevel == 5)
				_ = c.writePacket(outPkt)
			}
		}
	}
}

// MQTTClient provides a minimal MQTT 3.1.1 / 5.0 client for external-broker mode and simulator tests.
type MQTTClient struct {
	conn       net.Conn
	br         *bufio.Reader
	protoLevel byte
	writeMu    sync.Mutex
	pktSeq     atomic.Uint32
	onMessage  func(topic string, payload []byte, responseTopic string)
	closed     atomic.Bool
}

// DialMQTT connects to an MQTT 3.1.1 (protoLevel=4) or MQTT 5.0 (protoLevel=5) broker.
func DialMQTT(ctx context.Context, addr, clientID, username, password string, protoLevel byte, tlsCfg *tls.Config,
	onMessage func(topic string, payload []byte, responseTopic string)) (*MQTTClient, error) {
	if protoLevel != 4 && protoLevel != 5 {
		protoLevel = 5
	}
	var conn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if tlsCfg != nil {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsCfg}).DialContext(ctx, "tcp4", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp4", addr)
	}
	if err != nil {
		return nil, err
	}

	pkt := buildMQTTConnectPacket(clientID, username, password, protoLevel, 30)
	if _, err := conn.Write(pkt); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	ptype, _, body, err := readMQTTPacket(br)
	if err != nil || ptype != mqttCONNACK {
		_ = conn.Close()
		return nil, fmt.Errorf("expected CONNACK, got type=%d err=%v", ptype, err)
	}
	if len(body) < 2 || body[1] != 0 {
		_ = conn.Close()
		code := byte(0xff)
		if len(body) >= 2 {
			code = body[1]
		}
		return nil, fmt.Errorf("MQTT CONNACK rejected code=0x%02x", code)
	}

	mc := &MQTTClient{
		conn:       conn,
		br:         br,
		protoLevel: protoLevel,
		onMessage:  onMessage,
	}
	go mc.readLoop()
	return mc, nil
}

func (c *MQTTClient) readLoop() {
	for {
		ptype, flags, body, err := readMQTTPacket(c.br)
		if err != nil {
			c.closed.Store(true)
			return
		}
		switch ptype {
		case mqttPUBLISH:
			qos := (flags >> 1) & 0x03
			topic, pktID, payload, respTopic, _, ok := parseMQTTPublish(body, qos, c.protoLevel)
			if !ok {
				continue
			}
			if qos == 1 {
				c.writeMu.Lock()
				_, _ = c.conn.Write(buildMQTTPuback(c.protoLevel, pktID))
				c.writeMu.Unlock()
			}
			if idx := strings.Index(topic, "/reply-to="); idx >= 0 && respTopic == "" {
				rawReply := topic[idx+len("/reply-to="):]
				if unesc, err := url.QueryUnescape(rawReply); err == nil {
					respTopic = unesc
				} else {
					respTopic = rawReply
				}
				topic = topic[:idx]
			}
			if c.onMessage != nil {
				c.onMessage(topic, payload, respTopic)
			}
		}
	}
}

// Subscribe subscribes to topic filter at QoS 1.
func (c *MQTTClient) Subscribe(topic string) error {
	pktID := uint16(c.pktSeq.Add(1))
	if pktID == 0 {
		pktID = 1
	}
	pkt := buildMQTTSubscribePacket(pktID, topic, 1, c.protoLevel)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.conn.Write(pkt)
	return err
}

// Publish publishes a USP payload to topic with optional responseTopic.
func (c *MQTTClient) Publish(topic string, payload []byte, responseTopic string) error {
	wireTopic := topic
	if c.protoLevel == 4 && responseTopic != "" && !strings.Contains(wireTopic, "/reply-to=") {
		wireTopic = strings.TrimRight(wireTopic, "/") + "/reply-to=" + url.QueryEscape(responseTopic)
	}
	pkt := buildMQTTPublishPacket(wireTopic, payload, 0, 0, responseTopic, "usp.msg", c.protoLevel == 5)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.conn.Write(pkt)
	return err
}

// Close sends DISCONNECT and closes the underlying TCP/TLS socket.
func (c *MQTTClient) Close() error {
	c.closed.Store(true)
	c.writeMu.Lock()
	_, _ = c.conn.Write([]byte{mqttDISCONNECT << 4, 0})
	c.writeMu.Unlock()
	return c.conn.Close()
}

// --- MQTT Wire Helpers ---

func readMQTTPacket(br *bufio.Reader) (ptype byte, flags byte, body []byte, err error) {
	h, err := br.ReadByte()
	if err != nil {
		return 0, 0, nil, err
	}
	ptype = h >> 4
	flags = h & 0x0F

	var remLen int
	mult := 1
	for i := 0; i < 4; i++ {
		b, err := br.ReadByte()
		if err != nil {
			return 0, 0, nil, err
		}
		remLen += int(b&0x7F) * mult
		if (b & 0x80) == 0 {
			break
		}
		mult *= 128
	}
	if remLen > 4<<20 {
		return 0, 0, nil, errors.New("mqtt packet exceeds 4 MiB")
	}
	if remLen > 0 {
		body = make([]byte, remLen)
		if _, err := io.ReadFull(br, body); err != nil {
			return 0, 0, nil, err
		}
	}
	return ptype, flags, body, nil
}

func appendMQTTRemainingLen(dst []byte, n int) []byte {
	for {
		enc := byte(n % 128)
		n /= 128
		if n > 0 {
			enc |= 0x80
		}
		dst = append(dst, enc)
		if n == 0 {
			break
		}
	}
	return dst
}

func readMQTTString(b []byte) (string, []byte, bool) {
	if len(b) < 2 {
		return "", nil, false
	}
	l := int(binary.BigEndian.Uint16(b[:2]))
	if len(b) < 2+l {
		return "", nil, false
	}
	return string(b[2 : 2+l]), b[2+l:], true
}

func appendMQTTString(b []byte, s string) []byte {
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(s)))
	b = append(b, lb[:]...)
	return append(b, s...)
}

func consumeMQTTVarint(b []byte) (int, []byte, bool) {
	var v, mult int = 0, 1
	for i := 0; i < len(b) && i < 4; i++ {
		c := b[i]
		v += int(c&0x7F) * mult
		if (c & 0x80) == 0 {
			return v, b[i+1:], true
		}
		mult *= 128
	}
	return 0, nil, false
}

func parseMQTTConnect(b []byte) (protoLevel byte, clientID, user, pass string, ok bool) {
	protoName, rest, ok := readMQTTString(b)
	if !ok || (protoName != "MQTT" && protoName != "MQIsdp") || len(rest) < 4 {
		return 0, "", "", "", false
	}
	protoLevel = rest[0]
	flags := rest[1]
	rest = rest[4:] // skip level, flags, keepalive(2)

	if protoLevel == 5 {
		propLen, r2, ok2 := consumeMQTTVarint(rest)
		if !ok2 || len(r2) < propLen {
			return 0, "", "", "", false
		}
		rest = r2[propLen:]
	}

	clientID, rest, ok = readMQTTString(rest)
	if !ok {
		return 0, "", "", "", false
	}
	// Will flag
	if (flags & 0x04) != 0 {
		if protoLevel == 5 {
			wpLen, r2, ok2 := consumeMQTTVarint(rest)
			if !ok2 || len(r2) < wpLen {
				return 0, "", "", "", false
			}
			rest = r2[wpLen:]
		}
		if _, rest, ok = readMQTTString(rest); !ok {
			return 0, "", "", "", false
		}
		if _, rest, ok = readMQTTString(rest); !ok {
			return 0, "", "", "", false
		}
	}
	if (flags & 0x80) != 0 {
		if user, rest, ok = readMQTTString(rest); !ok {
			return 0, "", "", "", false
		}
	}
	if (flags & 0x40) != 0 {
		if pass, rest, ok = readMQTTString(rest); !ok {
			return 0, "", "", "", false
		}
	}
	return protoLevel, clientID, user, pass, true
}

func buildMQTTConnack(protoLevel byte, reason byte) []byte {
	var body []byte
	body = append(body, 0x00, reason)
	if protoLevel == 5 {
		body = append(body, 0x00) // empty properties
	}
	out := []byte{mqttCONNACK << 4}
	out = appendMQTTRemainingLen(out, len(body))
	return append(out, body...)
}

func parseMQTTSubscribe(b []byte, protoLevel byte) (uint16, []string, []byte, bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	pktID := binary.BigEndian.Uint16(b[:2])
	rest := b[2:]
	if protoLevel == 5 {
		plen, r2, ok := consumeMQTTVarint(rest)
		if !ok || len(r2) < plen {
			return 0, nil, nil, false
		}
		rest = r2[plen:]
	}
	var topics []string
	var qoss []byte
	for len(rest) > 0 {
		t, r2, ok := readMQTTString(rest)
		if !ok || len(r2) < 1 {
			return 0, nil, nil, false
		}
		topics = append(topics, t)
		qoss = append(qoss, r2[0]&0x03)
		rest = r2[1:]
	}
	return pktID, topics, qoss, len(topics) > 0
}

func buildMQTTSuback(protoLevel byte, pktID uint16, granted []byte) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, pktID)
	if protoLevel == 5 {
		body.WriteByte(0x00)
	}
	body.Write(granted)
	out := []byte{mqttSUBACK << 4}
	out = appendMQTTRemainingLen(out, body.Len())
	return append(out, body.Bytes()...)
}

func parseMQTTUnsubscribe(b []byte, protoLevel byte) (uint16, []string, bool) {
	if len(b) < 2 {
		return 0, nil, false
	}
	pktID := binary.BigEndian.Uint16(b[:2])
	rest := b[2:]
	if protoLevel == 5 {
		plen, r2, ok := consumeMQTTVarint(rest)
		if !ok || len(r2) < plen {
			return 0, nil, false
		}
		rest = r2[plen:]
	}
	var topics []string
	for len(rest) > 0 {
		t, r2, ok := readMQTTString(rest)
		if !ok {
			return 0, nil, false
		}
		topics = append(topics, t)
		rest = r2
	}
	return pktID, topics, true
}

func buildMQTTUnsuback(protoLevel byte, pktID uint16) []byte {
	var body [4]byte
	binary.BigEndian.PutUint16(body[0:2], pktID)
	if protoLevel == 5 {
		body[2] = 0x00
		return []byte{mqttUNSUBACK << 4, 3, body[0], body[1], 0x00}
	}
	return []byte{mqttUNSUBACK << 4, 2, body[0], body[1]}
}

func buildMQTTPuback(protoLevel byte, pktID uint16) []byte {
	var id [2]byte
	binary.BigEndian.PutUint16(id[:], pktID)
	return []byte{mqttPUBACK << 4, 2, id[0], id[1]}
}

func parseMQTTPublish(b []byte, qos byte, protoLevel byte) (topic string, pktID uint16, payload []byte, responseTopic string, contentType string, ok bool) {
	var rest []byte
	topic, rest, ok = readMQTTString(b)
	if !ok {
		return "", 0, nil, "", "", false
	}
	if qos > 0 {
		if len(rest) < 2 {
			return "", 0, nil, "", "", false
		}
		pktID = binary.BigEndian.Uint16(rest[:2])
		rest = rest[2:]
	}
	if protoLevel == 5 {
		plen, r2, ok2 := consumeMQTTVarint(rest)
		if !ok2 || len(r2) < plen {
			return "", 0, nil, "", "", false
		}
		props := r2[:plen]
		rest = r2[plen:]
		for len(props) > 0 {
			pid := props[0]
			props = props[1:]
			switch pid {
			case mqttPropContentType:
				var okS bool
				contentType, props, okS = readMQTTString(props)
				if !okS {
					props = nil
				}
			case mqttPropResponseTopic:
				var okS bool
				responseTopic, props, okS = readMQTTString(props)
				if !okS {
					props = nil
				}
			case 0x01, 0x17, 0x19, 0x24, 0x25, 0x28, 0x29, 0x2A: // 1-byte
				if len(props) < 1 {
					props = nil
				} else {
					props = props[1:]
				}
			case 0x21, 0x22, 0x23: // 2-byte
				if len(props) < 2 {
					props = nil
				} else {
					props = props[2:]
				}
			case 0x02, 0x11: // 4-byte
				if len(props) < 4 {
					props = nil
				} else {
					props = props[4:]
				}
			case 0x09: // binary
				if _, p2, okB := readMQTTString(props); okB {
					props = p2
				} else {
					props = nil
				}
			case 0x0B: // varint
				if _, p2, okV := consumeMQTTVarint(props); okV {
					props = p2
				} else {
					props = nil
				}
			case 0x26: // user property string pair
				if _, p2, okK := readMQTTString(props); okK {
					if _, p3, okV := readMQTTString(p2); okV {
						props = p3
					} else {
						props = nil
					}
				} else {
					props = nil
				}
			default:
				props = nil
			}
		}
	}
	payload = append([]byte(nil), rest...)
	return topic, pktID, payload, responseTopic, contentType, true
}

func buildMQTTPublishPacket(topic string, payload []byte, qos byte, pktID uint16, responseTopic, contentType string, v5 bool) []byte {
	var body []byte
	body = appendMQTTString(body, topic)
	if qos > 0 {
		var id [2]byte
		binary.BigEndian.PutUint16(id[:], pktID)
		body = append(body, id[:]...)
	}
	if v5 {
		var props []byte
		if contentType != "" {
			props = append(props, mqttPropContentType)
			props = appendMQTTString(props, contentType)
		}
		if responseTopic != "" {
			props = append(props, mqttPropResponseTopic)
			props = appendMQTTString(props, responseTopic)
		}
		body = appendMQTTRemainingLen(body, len(props))
		body = append(body, props...)
	}
	body = append(body, payload...)

	hdr := byte(mqttPUBLISH<<4) | ((qos & 0x03) << 1)
	out := []byte{hdr}
	out = appendMQTTRemainingLen(out, len(body))
	return append(out, body...)
}

func buildMQTTConnectPacket(clientID, username, password string, protoLevel byte, keepAliveSec uint16) []byte {
	var body []byte
	body = appendMQTTString(body, "MQTT")
	body = append(body, protoLevel)
	flags := byte(0x02) // CleanStart / CleanSession
	if username != "" {
		flags |= 0x80
	}
	if password != "" {
		flags |= 0x40
	}
	body = append(body, flags)
	var ka [2]byte
	binary.BigEndian.PutUint16(ka[:], keepAliveSec)
	body = append(body, ka[:]...)
	if protoLevel == 5 {
		body = append(body, 0x00) // empty CONNECT properties
	}
	body = appendMQTTString(body, clientID)
	if username != "" {
		body = appendMQTTString(body, username)
	}
	if password != "" {
		body = appendMQTTString(body, password)
	}
	out := []byte{mqttCONNECT << 4}
	out = appendMQTTRemainingLen(out, len(body))
	return append(out, body...)
}

func buildMQTTSubscribePacket(pktID uint16, topic string, qos byte, protoLevel byte) []byte {
	var body []byte
	var id [2]byte
	binary.BigEndian.PutUint16(id[:], pktID)
	body = append(body, id[:]...)
	if protoLevel == 5 {
		body = append(body, 0x00)
	}
	body = appendMQTTString(body, topic)
	body = append(body, qos)
	out := []byte{(mqttSUBSCRIBE << 4) | 0x02}
	out = appendMQTTRemainingLen(out, len(body))
	return append(out, body...)
}

func mqttTopicMatch(filter, topic string) bool {
	if filter == topic || filter == "#" {
		return true
	}
	fParts := strings.Split(filter, "/")
	tParts := strings.Split(topic, "/")
	for i := 0; i < len(fParts); i++ {
		f := fParts[i]
		if f == "#" {
			return true
		}
		if i >= len(tParts) {
			return false
		}
		if f != "+" && f != tParts[i] {
			return false
		}
	}
	return len(fParts) == len(tParts)
}
