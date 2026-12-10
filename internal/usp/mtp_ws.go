package usp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WebSocket opcodes per RFC 6455.
const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

const maxWSFrameBytes = 4 << 20 // 4 MiB

var wsExtEIDRe = regexp.MustCompile(`(?i)\beid\s*=\s*"([^"]+)"|\beid\s*=\s*([^\s;,]+)`)

// parseWSExtensionEID extracts the TR-369 R-WS.10a eid from Sec-WebSocket-Extensions: bbf-usp-protocol; eid="...".
func parseWSExtensionEID(hdr string) string {
	if !strings.Contains(strings.ToLower(hdr), "bbf-usp-protocol") {
		return ""
	}
	m := wsExtEIDRe.FindStringSubmatch(hdr)
	if len(m) >= 2 && m[1] != "" {
		return strings.TrimSpace(m[1])
	}
	if len(m) >= 3 && m[2] != "" {
		return strings.TrimSpace(m[2])
	}
	return ""
}

type wsClientConn struct {
	conn     net.Conn
	br       *bufio.Reader
	writeMu  sync.Mutex
	agentEID string
	remote   string
}

func (c *wsClientConn) sendFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return writeWSFrame(c.conn, false, opcode, payload)
}

func (c *wsClientConn) close() {
	_ = c.sendFrame(wsOpClose, nil)
	_ = c.conn.Close()
}

type wsServer struct {
	bindIP   netip.Addr
	port     int
	path     string
	ctrlEID  string
	authUser string
	authPass string
	tlsCfg   *tls.Config

	ln       net.Listener
	httpSrv  *http.Server
	mu       sync.RWMutex
	conns    map[*wsClientConn]struct{}
	byEID    map[string]*wsClientConn
	onRecord func(raw []byte, peer string, conn *wsClientConn, hintEID string)
	onClose  func(eid string, conn *wsClientConn)
}

func newWSServer(bindIP netip.Addr, port int, path, ctrlEID, authUser, authPass string, tlsCfg *tls.Config,
	onRecord func(raw []byte, peer string, conn *wsClientConn, hintEID string),
	onClose func(eid string, conn *wsClientConn)) *wsServer {
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return &wsServer{
		bindIP:   bindIP,
		port:     port,
		path:     path,
		ctrlEID:  ctrlEID,
		authUser: authUser,
		authPass: authPass,
		tlsCfg:   tlsCfg,
		conns:    make(map[*wsClientConn]struct{}),
		byEID:    make(map[string]*wsClientConn),
		onRecord: onRecord,
		onClose:  onClose,
	}
}

func (s *wsServer) start(ctx context.Context) (string, error) {
	addr := fmt.Sprintf("%s:%d", s.bindIP.String(), s.port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return "", fmt.Errorf("bind USP WebSocket %s: %w", addr, err)
	}
	if s.tlsCfg != nil {
		ln = tls.NewListener(ln, s.tlsCfg)
	}
	s.ln = ln

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleUpgrade)
	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	go func() {
		<-ctx.Done()
		s.stop()
	}()
	return ln.Addr().String(), nil
}

func (s *wsServer) stop() {
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Lock()
	list := make([]*wsClientConn, 0, len(s.conns))
	for c := range s.conns {
		list = append(list, c)
	}
	s.conns = make(map[*wsClientConn]struct{})
	s.byEID = make(map[string]*wsClientConn)
	s.mu.Unlock()
	for _, c := range list {
		c.close()
	}
}

func (s *wsServer) sendTo(eid string, payload []byte) error {
	s.mu.RLock()
	c := s.byEID[eid]
	s.mu.RUnlock()
	if c == nil {
		return fmt.Errorf("no active WebSocket session for %q", eid)
	}
	return c.sendFrame(wsOpBinary, payload)
}

func (s *wsServer) setEID(c *wsClientConn, eid string) {
	eid = strings.TrimSpace(eid)
	if eid == "" {
		return
	}
	s.mu.Lock()
	c.agentEID = eid
	s.byEID[eid] = c
	s.mu.Unlock()
}

func (s *wsServer) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != s.path && s.path != "/" {
		http.NotFound(w, r)
		return
	}
	if s.authUser != "" || s.authPass != "" {
		u, p, ok := r.BasicAuth()
		if !ok || u != s.authUser || (s.authPass != "" && p != s.authPass) {
			w.Header().Set("WWW-Authenticate", `Basic realm="MiniACS USP"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
	}

	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		http.Error(w, "WebSocket Upgrade Required", http.StatusUpgradeRequired)
		return
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		http.Error(w, "Missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}

	// Negotiate Broadband Forum USP subprotocol (R-WS.9: "v1.usp" in obuspa, also allow "v1.usp.bbf.org").
	chosenProto := ""
	if protoHdr := r.Header.Get("Sec-WebSocket-Protocol"); protoHdr != "" {
		for _, p := range strings.Split(protoHdr, ",") {
			pt := strings.TrimSpace(p)
			if pt == "v1.usp" || pt == "v1.usp.bbf.org" {
				chosenProto = pt
				break
			}
		}
	}

	extHdr := r.Header.Get("Sec-WebSocket-Extensions")
	hintEID := parseWSExtensionEID(extHdr)
	if hintEID == "" {
		hintEID = strings.TrimSpace(r.URL.Query().Get("eid"))
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	netConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}

	accept := computeWSAccept(wsKey)
	var resp strings.Builder
	resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	resp.WriteString("Upgrade: websocket\r\n")
	resp.WriteString("Connection: Upgrade\r\n")
	resp.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n")
	if chosenProto != "" {
		resp.WriteString("Sec-WebSocket-Protocol: " + chosenProto + "\r\n")
	}
	if strings.Contains(strings.ToLower(extHdr), "bbf-usp-protocol") && s.ctrlEID != "" {
		resp.WriteString(fmt.Sprintf("Sec-WebSocket-Extensions: bbf-usp-protocol; eid=%q\r\n", s.ctrlEID))
	}
	resp.WriteString("\r\n")

	if _, err := netConn.Write([]byte(resp.String())); err != nil {
		_ = netConn.Close()
		return
	}
	_ = netConn.SetDeadline(time.Time{})

	client := &wsClientConn{
		conn:     netConn,
		br:       brw.Reader,
		agentEID: hintEID,
		remote:   r.RemoteAddr,
	}
	s.mu.Lock()
	s.conns[client] = struct{}{}
	if hintEID != "" {
		s.byEID[hintEID] = client
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.conns, client)
		if client.agentEID != "" && s.byEID[client.agentEID] == client {
			delete(s.byEID, client.agentEID)
		}
		s.mu.Unlock()
		_ = netConn.Close()
		if s.onClose != nil {
			s.onClose(client.agentEID, client)
		}
	}()

	// Periodic ping keepalive.
	pingDone := make(chan struct{})
	defer close(pingDone)
	go func() {
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-pingDone:
				return
			case <-tk.C:
				if err := client.sendFrame(wsOpPing, []byte("usp")); err != nil {
					return
				}
			}
		}
	}()

	var fragBuf []byte
	var fragActive bool

	for {
		fin, op, payload, err := readWSFrame(client.br, true)
		if err != nil {
			return
		}
		switch op {
		case wsOpClose:
			return
		case wsOpPing:
			_ = client.sendFrame(wsOpPong, payload)
		case wsOpPong:
			continue
		case wsOpBinary, wsOpText, wsOpContinuation:
			if op != wsOpContinuation {
				fragBuf = payload
				fragActive = !fin
			} else if fragActive {
				if len(fragBuf)+len(payload) > maxWSFrameBytes {
					return
				}
				fragBuf = append(fragBuf, payload...)
			}
			if fin {
				msg := fragBuf
				fragBuf = nil
				fragActive = false
				if len(msg) > 0 && s.onRecord != nil {
					s.onRecord(msg, client.remote, client, client.agentEID)
				}
			}
		}
	}
}

func computeWSAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func writeWSFrame(w io.Writer, mask bool, opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	idx := 2
	l := len(payload)
	maskBit := byte(0)
	if mask {
		maskBit = 0x80
	}
	switch {
	case l <= 125:
		hdr[1] = maskBit | byte(l)
	case l <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(l))
		idx = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(l))
		idx = 10
	}
	if mask {
		var mk [4]byte
		_, _ = rand.Read(mk[:])
		copy(hdr[idx:idx+4], mk[:])
		idx += 4
		if _, err := w.Write(hdr[:idx]); err != nil {
			return err
		}
		if l > 0 {
			masked := make([]byte, l)
			for i := 0; i < l; i++ {
				masked[i] = payload[i] ^ mk[i&3]
			}
			if _, err := w.Write(masked); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := w.Write(hdr[:idx]); err != nil {
		return err
	}
	if l > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readWSFrame(r *bufio.Reader, requireMasked bool) (fin bool, opcode byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (h[0] & 0x80) != 0
	opcode = h[0] & 0x0F
	masked := (h[1] & 0x80) != 0
	if requireMasked && !masked {
		return false, 0, nil, errors.New("unmasked client websocket frame")
	}
	plen := uint64(h[1] & 0x7F)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	if plen > maxWSFrameBytes {
		return false, 0, nil, errors.New("websocket frame exceeds limit")
	}
	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(r, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}
	if plen > 0 {
		payload = make([]byte, plen)
		if _, err = io.ReadFull(r, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}
	return fin, opcode, payload, nil
}

// WSClient is a lightweight RFC 6455 client used by USP tests and simulator agents.
type WSClient struct {
	conn          net.Conn
	br            *bufio.Reader
	writeMu       sync.Mutex
	NegotiatedEID string
	Subprotocol   string
}

// DialWebSocket opens a WS/WSS connection to addr/path carrying TR-369 v1.usp subprotocol and bbf-usp-protocol extension.
func DialWebSocket(ctx context.Context, addr, path, agentEID, username, password string, tlsCfg *tls.Config) (*WSClient, error) {
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var conn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if tlsCfg != nil {
		td := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = td.DialContext(ctx, "tcp4", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp4", addr)
	}
	if err != nil {
		return nil, err
	}

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	var req strings.Builder
	req.WriteString(fmt.Sprintf("GET %s HTTP/1.1\r\n", path))
	req.WriteString("Host: " + addr + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Key: " + wsKey + "\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Protocol: v1.usp, v1.usp.bbf.org\r\n")
	if agentEID != "" {
		req.WriteString(fmt.Sprintf("Sec-WebSocket-Extensions: bbf-usp-protocol; eid=%q\r\n", agentEID))
	}
	if username != "" || password != "" {
		tok := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		req.WriteString("Authorization: Basic " + tok + "\r\n")
	}
	req.WriteString("\r\n")

	if _, err := conn.Write([]byte(req.String())); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket handshake HTTP %d", resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != computeWSAccept(wsKey) {
		_ = conn.Close()
		return nil, errors.New("invalid Sec-WebSocket-Accept")
	}
	return &WSClient{
		conn:          conn,
		br:            br,
		NegotiatedEID: parseWSExtensionEID(resp.Header.Get("Sec-WebSocket-Extensions")),
		Subprotocol:   resp.Header.Get("Sec-WebSocket-Protocol"),
	}, nil
}

// SendBinary writes a masked binary WebSocket frame to the controller.
func (c *WSClient) SendBinary(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writeWSFrame(c.conn, true, wsOpBinary, payload)
}

// ReadBinary reads the next complete binary/text WebSocket message, responding to pings automatically.
func (c *WSClient) ReadBinary() ([]byte, error) {
	var frag []byte
	var active bool
	for {
		fin, op, payload, err := readWSFrame(c.br, false)
		if err != nil {
			return nil, err
		}
		switch op {
		case wsOpClose:
			return nil, io.EOF
		case wsOpPing:
			c.writeMu.Lock()
			_ = writeWSFrame(c.conn, true, wsOpPong, payload)
			c.writeMu.Unlock()
		case wsOpPong:
			continue
		case wsOpBinary, wsOpText, wsOpContinuation:
			if op != wsOpContinuation {
				frag = payload
				active = !fin
			} else if active {
				frag = append(frag, payload...)
			}
			if fin {
				return frag, nil
			}
		}
	}
}

// Close closes the WebSocket client connection cleanly.
func (c *WSClient) Close() error {
	c.writeMu.Lock()
	_ = writeWSFrame(c.conn, true, wsOpClose, nil)
	c.writeMu.Unlock()
	return c.conn.Close()
}
