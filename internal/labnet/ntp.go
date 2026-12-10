package labnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/logging"
)

const ntpEpochOffset = uint32(2208988800) // seconds from 1900-01-01 to 1970-01-01

// BuildNTPReply constructs a 48-byte NTPv4 server reply (Mode 4, Stratum 2)
// echoing the client's transmit timestamp into originate and setting current time.
func BuildNTPReply(req []byte, now time.Time) ([]byte, bool) {
	if len(req) < 48 {
		return nil, false
	}
	clientMode := req[0] & 0x07
	if clientMode != 3 { // NTP client mode
		return nil, false
	}
	vn := (req[0] >> 3) & 0x07
	if vn < 3 || vn > 4 {
		vn = 4
	}

	resp := make([]byte, 48)
	resp[0] = (0 << 6) | (vn << 3) | 4 // LI=0, VN, Mode=4 (server)
	resp[1] = 2                        // Stratum 2 (local ref)
	resp[2] = req[2]                   // Echo poll
	resp[3] = 0xEC                     // Precision (-20, ~1us)
	// Root Delay & Root Dispersion = 0
	copy(resp[12:16], []byte("LOCL"))
	// Originate timestamp = client Transmit Timestamp (bytes 40..47)
	copy(resp[24:32], req[40:48])

	sec, frac := toNTPTimestamp(now)
	writeNTPTimestamp(resp[16:24], sec, frac) // Reference Timestamp
	writeNTPTimestamp(resp[32:40], sec, frac) // Receive Timestamp
	writeNTPTimestamp(resp[40:48], sec, frac) // Transmit Timestamp
	return resp, true
}

func toNTPTimestamp(t time.Time) (uint32, uint32) {
	u := t.UTC()
	sec := uint32(u.Unix()) + ntpEpochOffset
	frac := uint32((uint64(u.Nanosecond()) << 32) / 1000000000)
	return sec, frac
}

func writeNTPTimestamp(dst []byte, sec, frac uint32) {
	binary.BigEndian.PutUint32(dst[0:4], sec)
	binary.BigEndian.PutUint32(dst[4:8], frac)
}

// NTPOptions configures the local offline UDP NTP responder.
type NTPOptions struct {
	BindIP netip.Addr
	Port   int // Defaults to 123
	Logger *logging.Logger
}

// NTPServer answers local CPE SNTP/NTP queries on UDP without internet access.
type NTPServer struct {
	mu      sync.RWMutex
	opts    NTPOptions
	conn    net.PacketConn
	running bool
	addr    string
	errStr  string
	replies atomic.Uint64
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// NewNTPServer creates an NTPServer.
func NewNTPServer(opts NTPOptions) *NTPServer {
	if opts.Port <= 0 {
		opts.Port = 123
	}
	return &NTPServer{opts: opts}
}

// Start binds UDP strictly to BindIP:Port and begins serving NTP replies.
func (s *NTPServer) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("NTP server already running")
	}
	if !s.opts.BindIP.Is4() || s.opts.BindIP.IsUnspecified() {
		err := errors.New("NTP server requires a valid isolated IPv4 bind address")
		s.errStr = err.Error()
		s.mu.Unlock()
		return err
	}
	addr := fmt.Sprintf("%s:%d", s.opts.BindIP.String(), s.opts.Port)
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		s.errStr = err.Error()
		s.mu.Unlock()
		return fmt.Errorf("bind NTP %s: %w", addr, err)
	}

	s.conn = pc
	s.addr = pc.LocalAddr().String()
	s.errStr = ""
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.mu.Unlock()

	if s.opts.Logger != nil {
		s.opts.Logger.Info("Local NTP server started", "addr", s.addr)
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.serveLoop(pc, stopCh)
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = s.Stop(context.Background())
		case <-stopCh:
		}
	}()
	return nil
}

// Stop shuts down the UDP NTP responder cleanly.
func (s *NTPServer) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	close(s.stopCh)
	pc := s.conn
	s.conn = nil
	s.mu.Unlock()

	if pc != nil {
		_ = pc.Close()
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
	if s.opts.Logger != nil {
		s.opts.Logger.Info("Local NTP server stopped")
	}
	return nil
}

// Status returns current NTP server state, bound address, total replies, and error if any.
func (s *NTPServer) Status() (running bool, addr string, replies uint64, errStr string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running, s.addr, s.replies.Load(), s.errStr
}

func (s *NTPServer) serveLoop(pc net.PacketConn, stopCh <-chan struct{}) {
	buf := make([]byte, 512)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		reply, ok := BuildNTPReply(buf[:n], time.Now())
		if !ok {
			continue
		}
		if _, wErr := pc.WriteTo(reply, remote); wErr == nil {
			cnt := s.replies.Add(1)
			if s.opts.Logger != nil && (cnt == 1 || cnt%20 == 0) {
				s.opts.Logger.Debug("NTP time reply sent", "remote", remote.String(), "replies", cnt)
			}
		}
	}
}
