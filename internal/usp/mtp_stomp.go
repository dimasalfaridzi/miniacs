package usp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type stompFrame struct {
	Command string
	Headers map[string]string
	Body    []byte
}

type stompConn struct {
	conn     net.Conn
	br       *bufio.Reader
	writeMu  sync.Mutex
	subs     map[string]string // subID -> destination
	agentEID string
	remote   string
}

func (c *stompConn) sendFrame(cmd string, hdrs map[string]string, body []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(encodeSTOMPFrame(cmd, hdrs, body))
	return err
}

type stompServer struct {
	bindIP   netip.Addr
	port     int
	ctrlEID  string
	ctrlDest string
	authUser string
	authPass string
	tlsCfg   *tls.Config

	ln       net.Listener
	mu       sync.RWMutex
	conns    map[*stompConn]struct{}
	byEID    map[string]*stompConn
	msgSeq   atomic.Uint64
	onRecord func(raw []byte, peer string, conn *stompConn, replyDest string, hintEID string)
	onClose  func(eid string)
}

func newSTOMPServer(bindIP netip.Addr, port int, ctrlEID, ctrlDest, authUser, authPass string, tlsCfg *tls.Config,
	onRecord func(raw []byte, peer string, conn *stompConn, replyDest string, hintEID string),
	onClose func(eid string)) *stompServer {
	return &stompServer{
		bindIP:   bindIP,
		port:     port,
		ctrlEID:  ctrlEID,
		ctrlDest: ctrlDest,
		authUser: authUser,
		authPass: authPass,
		tlsCfg:   tlsCfg,
		conns:    make(map[*stompConn]struct{}),
		byEID:    make(map[string]*stompConn),
		onRecord: onRecord,
		onClose:  onClose,
	}
}

func (s *stompServer) start(ctx context.Context) (string, error) {
	addr := fmt.Sprintf("%s:%d", s.bindIP.String(), s.port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return "", fmt.Errorf("bind USP STOMP %s: %w", addr, err)
	}
	if s.tlsCfg != nil {
		ln = tls.NewListener(ln, s.tlsCfg)
	}
	s.ln = ln

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(conn)
		}
	}()
	go func() {
		<-ctx.Done()
		s.stop()
	}()
	return ln.Addr().String(), nil
}

func (s *stompServer) stop() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Lock()
	list := make([]*stompConn, 0, len(s.conns))
	for c := range s.conns {
		list = append(list, c)
	}
	s.conns = make(map[*stompConn]struct{})
	s.byEID = make(map[string]*stompConn)
	s.mu.Unlock()
	for _, c := range list {
		_ = c.conn.Close()
	}
}

func (s *stompServer) setEID(c *stompConn, eid string) {
	eid = strings.TrimSpace(eid)
	if eid == "" {
		return
	}
	s.mu.Lock()
	c.agentEID = eid
	s.byEID[eid] = c
	s.mu.Unlock()
}

func (s *stompServer) sendTo(eid, dest string, payload []byte) error {
	s.mu.RLock()
	var target *stompConn
	var subID string
	if c, ok := s.byEID[eid]; ok {
		for id, d := range c.subs {
			if dest == "" || d == dest {
				target = c
				subID = id
				break
			}
		}
	}
	if target == nil && dest != "" {
		for c := range s.conns {
			for id, d := range c.subs {
				if d == dest {
					target = c
					subID = id
					break
				}
			}
			if target != nil {
				break
			}
		}
	}
	s.mu.RUnlock()

	if target == nil {
		return fmt.Errorf("no active STOMP subscriber for %q (%s)", eid, dest)
	}
	if dest == "" {
		dest = target.subs[subID]
	}
	msgID := fmt.Sprintf("msg-%d", s.msgSeq.Add(1))
	hdrs := map[string]string{
		"destination":   dest,
		"subscription":  subID,
		"message-id":    msgID,
		"content-type":  "application/vnd.bbf.usp.msg",
		"endpoint-id":   s.ctrlEID,
		"reply-to-dest": s.ctrlDest,
	}
	return target.sendFrame("MESSAGE", hdrs, payload)
}

func (s *stompServer) serveConn(conn net.Conn) {
	sc := &stompConn{
		conn:   conn,
		br:     bufio.NewReader(conn),
		subs:   make(map[string]string),
		remote: conn.RemoteAddr().String(),
	}
	defer func() {
		s.mu.Lock()
		delete(s.conns, sc)
		if sc.agentEID != "" && s.byEID[sc.agentEID] == sc {
			delete(s.byEID, sc.agentEID)
		}
		s.mu.Unlock()
		_ = conn.Close()
		if sc.agentEID != "" && s.onClose != nil {
			s.onClose(sc.agentEID)
		}
	}()

	// Expect CONNECT or STOMP frame.
	f, err := readSTOMPFrame(sc.br)
	if err != nil || (f.Command != "CONNECT" && f.Command != "STOMP") {
		return
	}
	if s.authUser != "" || s.authPass != "" {
		if f.Headers["login"] != s.authUser || (s.authPass != "" && f.Headers["passcode"] != s.authPass) {
			_ = sc.sendFrame("ERROR", map[string]string{"message": "authentication failed"}, nil)
			return
		}
	}
	if eid := strings.TrimSpace(f.Headers["endpoint-id"]); eid != "" {
		sc.agentEID = eid
	}

	s.mu.Lock()
	s.conns[sc] = struct{}{}
	if sc.agentEID != "" {
		s.byEID[sc.agentEID] = sc
	}
	s.mu.Unlock()

	if err := sc.sendFrame("CONNECTED", map[string]string{
		"version":     "1.2",
		"server":      "MiniACS/1.7",
		"heart-beat":  "0,0",
		"endpoint-id": s.ctrlEID,
	}, nil); err != nil {
		return
	}

	for {
		fr, err := readSTOMPFrame(sc.br)
		if err != nil {
			return
		}
		switch fr.Command {
		case "SUBSCRIBE":
			dest := strings.TrimSpace(fr.Headers["destination"])
			id := strings.TrimSpace(fr.Headers["id"])
			if id == "" {
				id = "0"
			}
			if dest != "" {
				s.mu.Lock()
				sc.subs[id] = dest
				s.mu.Unlock()
			}
			if rc := fr.Headers["receipt"]; rc != "" {
				_ = sc.sendFrame("RECEIPT", map[string]string{"receipt-id": rc}, nil)
			}
		case "UNSUBSCRIBE":
			id := strings.TrimSpace(fr.Headers["id"])
			s.mu.Lock()
			delete(sc.subs, id)
			s.mu.Unlock()
		case "SEND":
			if rc := fr.Headers["receipt"]; rc != "" {
				_ = sc.sendFrame("RECEIPT", map[string]string{"receipt-id": rc}, nil)
			}
			replyDest := strings.TrimSpace(fr.Headers["reply-to-dest"])
			hintEID := strings.TrimSpace(fr.Headers["endpoint-id"])
			if hintEID == "" {
				hintEID = sc.agentEID
			}
			if len(fr.Body) > 0 && s.onRecord != nil {
				s.onRecord(fr.Body, sc.remote, sc, replyDest, hintEID)
			}
		case "DISCONNECT":
			if rc := fr.Headers["receipt"]; rc != "" {
				_ = sc.sendFrame("RECEIPT", map[string]string{"receipt-id": rc}, nil)
			}
			return
		}
	}
}

// STOMPClient is a minimal STOMP 1.2 client used for simulator/integration tests.
type STOMPClient struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
}

// DialSTOMP opens a STOMP 1.2 session to addr.
func DialSTOMP(ctx context.Context, addr, host, eid, login, passcode string, tlsCfg *tls.Config) (*STOMPClient, error) {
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
	hdrs := map[string]string{
		"accept-version": "1.2",
		"host":           host,
	}
	if eid != "" {
		hdrs["endpoint-id"] = eid
	}
	if login != "" {
		hdrs["login"] = login
	}
	if passcode != "" {
		hdrs["passcode"] = passcode
	}
	if _, err := conn.Write(encodeSTOMPFrame("CONNECT", hdrs, nil)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	fr, err := readSTOMPFrame(br)
	if err != nil || fr.Command != "CONNECTED" {
		_ = conn.Close()
		return nil, fmt.Errorf("STOMP handshake failed: cmd=%q err=%v", fr.Command, err)
	}
	return &STOMPClient{conn: conn, br: br}, nil
}

func (c *STOMPClient) Subscribe(id, dest string) error {
	return c.writeFrame("SUBSCRIBE", map[string]string{"id": id, "destination": dest, "ack": "auto"}, nil)
}

func (c *STOMPClient) Send(dest, replyDest, eid string, payload []byte) error {
	hdrs := map[string]string{
		"destination":  dest,
		"content-type": "application/vnd.bbf.usp.msg",
	}
	if replyDest != "" {
		hdrs["reply-to-dest"] = replyDest
	}
	if eid != "" {
		hdrs["endpoint-id"] = eid
	}
	return c.writeFrame("SEND", hdrs, payload)
}

func (c *STOMPClient) ReadMessage() ([]byte, string, error) {
	for {
		fr, err := readSTOMPFrame(c.br)
		if err != nil {
			return nil, "", err
		}
		if fr.Command == "MESSAGE" {
			return fr.Body, fr.Headers["reply-to-dest"], nil
		}
	}
}

func (c *STOMPClient) Close() error {
	_ = c.writeFrame("DISCONNECT", nil, nil)
	return c.conn.Close()
}

func (c *STOMPClient) writeFrame(cmd string, hdrs map[string]string, body []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.conn.Write(encodeSTOMPFrame(cmd, hdrs, body))
	return err
}

func encodeSTOMPFrame(cmd string, hdrs map[string]string, body []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString(cmd)
	buf.WriteByte('\n')
	for k, v := range hdrs {
		buf.WriteString(stompEscapeHeader(k))
		buf.WriteByte(':')
		buf.WriteString(stompEscapeHeader(v))
		buf.WriteByte('\n')
	}
	if len(body) > 0 {
		buf.WriteString("content-length:")
		buf.WriteString(strconv.Itoa(len(body)))
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	if len(body) > 0 {
		buf.Write(body)
	}
	buf.WriteByte(0x00)
	return buf.Bytes()
}

func stompEscapeHeader(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", ":", "\\c")
	return r.Replace(s)
}

func stompUnescapeHeader(s string) string {
	r := strings.NewReplacer("\\n", "\n", "\\r", "\r", "\\c", ":", "\\\\", "\\")
	return r.Replace(s)
}

func readSTOMPFrame(br *bufio.Reader) (stompFrame, error) {
	var cmd string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return stompFrame{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue // ignore heart-beat EOLs
		}
		cmd = line
		break
	}
	hdrs := make(map[string]string)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return stompFrame{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			k := stompUnescapeHeader(line[:colon])
			v := stompUnescapeHeader(line[colon+1:])
			if _, exists := hdrs[k]; !exists {
				hdrs[k] = v
			}
		}
	}

	var body []byte
	if clStr, ok := hdrs["content-length"]; ok {
		cl, err := strconv.Atoi(strings.TrimSpace(clStr))
		if err != nil || cl < 0 || cl > maxWSFrameBytes {
			return stompFrame{}, errors.New("invalid STOMP content-length")
		}
		if cl > 0 {
			body = make([]byte, cl)
			if _, err := io.ReadFull(br, body); err != nil {
				return stompFrame{}, err
			}
		}
		nul, err := br.ReadByte()
		if err != nil || nul != 0x00 {
			return stompFrame{}, errors.New("missing STOMP frame terminator")
		}
	} else {
		raw, err := br.ReadBytes(0x00)
		if err != nil {
			return stompFrame{}, err
		}
		body = raw[:len(raw)-1]
	}
	return stompFrame{Command: cmd, Headers: hdrs, Body: body}, nil
}
