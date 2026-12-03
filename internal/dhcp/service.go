package dhcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"miniacs/internal/logging"
)

// ServiceState represents an independent service's lifecycle state.
type ServiceState string

const (
	StateStopped  ServiceState = "Stopped"
	StateStarting ServiceState = "Starting"
	StateRunning  ServiceState = "Running"
	StateStopping ServiceState = "Stopping"
	StateError    ServiceState = "Error"
)

// StatusSnapshot reports a service's current state.
type StatusSnapshot struct {
	Name  string
	State ServiceState
	Addr  string
	Err   string
	Since time.Time
}

// Options configures the isolated DHCPv4 UDP service.
type Options struct {
	BindIP               netip.Addr
	Port                 int // Defaults to 67
	HandlerConfig        HandlerConfig
	PoolStart            netip.Addr
	PoolEnd              netip.Addr
	AllowTestLoopback    bool
	OverrideReplyAddress *net.UDPAddr // Optional override for loopback unit/integration tests
	Logger               *logging.Logger
	OnLeaseEvent         func(event string, lease Lease)
}

// Service runs MiniACS's isolated DHCPv4 server over a Windows UDP socket bound to BindIP.
type Service struct {
	mu        sync.RWMutex
	opts      Options
	allocator *Allocator
	handler   *Handler
	conn      net.PacketConn
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	status    StatusSnapshot
}

// NewService creates a DHCP Service with the supplied configuration.
func NewService(opts Options) *Service {
	if opts.Port == 0 {
		opts.Port = dhcpv4.ServerPort
	}
	alloc := NewAllocator(opts.PoolStart, opts.PoolEnd, opts.HandlerConfig.LeaseDuration, 60*time.Second)
	return &Service{
		opts:      opts,
		allocator: alloc,
		handler:   &Handler{Cfg: opts.HandlerConfig, Allocator: alloc},
		status: StatusSnapshot{
			Name:  "DHCP",
			State: StateStopped,
		},
	}
}

func (s *Service) Name() string { return "DHCP" }

// Leases returns a snapshot of current DHCP offers and leases.
func (s *Service) Leases() []Lease {
	if s.allocator == nil {
		return nil
	}
	return s.allocator.Snapshot()
}

// Status returns the current lifecycle status.
func (s *Service) Status() StatusSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// Start binds the UDP socket on <BindIP>:<Port> and starts packet & expiration loops.
func (s *Service) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.status.State == StateRunning || s.status.State == StateStarting {
		s.mu.Unlock()
		return errors.New("dhcp service already running")
	}
	if !s.opts.BindIP.Is4() || s.opts.BindIP.IsUnspecified() {
		err := errors.New("dhcp refuses to bind to 0.0.0.0 or invalid address")
		s.setErrorLocked(err)
		s.mu.Unlock()
		return err
	}
	if s.opts.BindIP.IsLoopback() && !s.opts.AllowTestLoopback {
		err := errors.New("dhcp refuses to start on loopback unless explicitly in test override mode")
		s.setErrorLocked(err)
		s.mu.Unlock()
		return err
	}

	s.status = StatusSnapshot{Name: "DHCP", State: StateStarting, Since: time.Now()}
	s.mu.Unlock()

	bindAddr := fmt.Sprintf("%s:%d", s.opts.BindIP.String(), s.opts.Port)
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", bindAddr)
	if err != nil {
		s.mu.Lock()
		s.setErrorLocked(fmt.Errorf("bind dhcp socket %s: %w", bindAddr, err))
		s.mu.Unlock()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.conn = pc
	s.cancel = cancel
	s.status = StatusSnapshot{
		Name:  "DHCP",
		State: StateRunning,
		Addr:  pc.LocalAddr().String(),
		Since: time.Now(),
	}
	s.mu.Unlock()

	if s.opts.Logger != nil {
		s.opts.Logger.Info("Service started", "addr", pc.LocalAddr().String())
	}

	s.wg.Add(2)
	go s.serveLoop(runCtx, pc)
	go s.expireLoop(runCtx)
	return nil
}

// Stop shuts down the DHCP listener gracefully.
func (s *Service) Stop(ctx context.Context) error {
	s.mu.Lock()
	if s.status.State == StateStopped {
		s.mu.Unlock()
		return nil
	}
	s.status.State = StateStopping
	cancel := s.cancel
	conn := s.conn
	s.conn = nil
	s.cancel = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}

	s.mu.Lock()
	s.status = StatusSnapshot{Name: "DHCP", State: StateStopped, Since: time.Now()}
	s.mu.Unlock()
	if s.opts.Logger != nil {
		s.opts.Logger.Info("Service stopped")
	}
	return nil
}

func (s *Service) setErrorLocked(err error) {
	s.status = StatusSnapshot{
		Name:  "DHCP",
		State: StateError,
		Err:   err.Error(),
		Since: time.Now(),
	}
}

func (s *Service) serveLoop(ctx context.Context, pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if s.opts.Logger != nil {
				s.opts.Logger.Warn("Read error", "error", err)
			}
			continue
		}
		pkt, err := dhcpv4.FromBytes(buf[:n])
		if err != nil {
			continue
		}
		if pkt.OpCode != dhcpv4.OpcodeBootRequest {
			continue
		}
		// Reject unicast/spoofed packets originating outside the isolated subnet unless relayed.
		if udpRemote, ok := remote.(*net.UDPAddr); ok && udpRemote.IP != nil {
			if srcIP, ok := netip.AddrFromSlice(udpRemote.IP.To4()); ok && !srcIP.IsUnspecified() && !srcIP.IsLoopback() {
				if (pkt.GatewayIPAddr == nil || pkt.GatewayIPAddr.IsUnspecified()) &&
					s.opts.HandlerConfig.SubnetPrefix.IsValid() &&
					!s.opts.HandlerConfig.SubnetPrefix.Contains(srcIP) {
					if s.opts.Logger != nil {
						s.opts.Logger.Warn("Dropped off-subnet DHCP packet", "src", srcIP.String())
					}
					continue
				}
			}
		}

		res, err := s.handler.Handle(pkt, time.Now())
		if err != nil {
			if s.opts.Logger != nil {
				s.opts.Logger.Warn("Handle packet error", "error", err)
			}
			continue
		}
		if res == nil {
			continue
		}
		if s.opts.Logger != nil && res.Event != "" {
			s.opts.Logger.Info(res.Event, "mac", res.MAC, "ip", res.IP.String(), "hostname", res.Meta.Hostname)
		}
		if s.opts.OnLeaseEvent != nil && res.Event != "" {
			s.opts.OnLeaseEvent(res.Event, Lease{
				MAC:          res.MAC,
				IP:           res.IP,
				Hostname:     res.Meta.Hostname,
				VendorClass:  res.Meta.VendorClass,
				ClientID:     res.Meta.ClientID,
				OUI:          res.Meta.OUI,
				Serial:       res.Meta.Serial,
				ProductClass: res.Meta.ProductClass,
			})
		}
		if res.Response != nil && res.Dest != nil {
			dst := res.Dest
			if s.opts.OverrideReplyAddress != nil {
				dst = s.opts.OverrideReplyAddress
			}
			if _, err := pc.WriteTo(res.Response.ToBytes(), dst); err != nil && s.opts.Logger != nil {
				s.opts.Logger.Warn("Send reply error", "dst", dst.String(), "error", err)
			}
		}
	}
}

func (s *Service) expireLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if n := s.allocator.Expire(now); n > 0 && s.opts.Logger != nil {
				s.opts.Logger.Debug("Expired DHCP entries", "count", n)
			}
		}
	}
}
