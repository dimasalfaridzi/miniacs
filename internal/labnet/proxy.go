package labnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"miniacs/internal/logging"
)

// ProxyRule defines a single selective TCP listener on MiniACS's isolated IP forwarding to TargetAddr.
type ProxyRule struct {
	ListenPort uint16
	TargetAddr string
	Enabled    bool
}

// ProxyOptions configures TCPProxy.
type ProxyOptions struct {
	BindIP       netip.Addr
	SubnetPrefix netip.Prefix
	SkipPorts    map[uint16]bool
	Rules        []ProxyRule
	Logger       *logging.Logger
}

// TCPProxy forwards explicitly configured TCP ports from the isolated lab subnet
// out through the host's normal network stack (selective passthrough without OS NAT).
type TCPProxy struct {
	mu          sync.RWMutex
	opts        ProxyOptions
	running     bool
	state       string
	activeRules int
	conns       atomic.Uint64
	listeners   []net.Listener
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

// NewTCPProxy creates a TCPProxy instance.
func NewTCPProxy(opts ProxyOptions) *TCPProxy {
	return &TCPProxy{
		opts:  opts,
		state: "Stopped",
	}
}

// Start binds all enabled proxy rules strictly on BindIP.
func (p *TCPProxy) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return errors.New("TCP proxy already running")
	}
	if !p.opts.BindIP.Is4() || p.opts.BindIP.IsUnspecified() {
		err := errors.New("TCP proxy requires a valid IPv4 bind address")
		p.state = err.Error()
		p.mu.Unlock()
		return err
	}

	var enabled []ProxyRule
	for _, r := range p.opts.Rules {
		if !r.Enabled || r.ListenPort == 0 || strings.TrimSpace(r.TargetAddr) == "" {
			continue
		}
		if p.opts.SkipPorts != nil && p.opts.SkipPorts[r.ListenPort] {
			continue
		}
		enabled = append(enabled, r)
	}
	if len(enabled) == 0 {
		err := errors.New("no enabled TCP proxy rules (or all skipped due to port conflict)")
		p.state = err.Error()
		p.mu.Unlock()
		return err
	}

	p.stopCh = make(chan struct{})
	stopCh := p.stopCh
	var lns []net.Listener
	for _, r := range enabled {
		addr := fmt.Sprintf("%s:%d", p.opts.BindIP.String(), r.ListenPort)
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			for _, old := range lns {
				_ = old.Close()
			}
			p.state = fmt.Sprintf("Bind :%d failed: %v", r.ListenPort, err)
			p.mu.Unlock()
			return fmt.Errorf("bind proxy %s: %w", addr, err)
		}
		lns = append(lns, ln)
	}

	p.listeners = lns
	p.running = true
	p.activeRules = len(lns)
	p.state = fmt.Sprintf("Running (%d rule(s))", len(lns))
	p.mu.Unlock()

	for i, ln := range lns {
		rule := enabled[i]
		p.wg.Add(1)
		go func(l net.Listener, rl ProxyRule) {
			defer p.wg.Done()
			p.acceptLoop(l, rl, stopCh)
		}(ln, rule)
	}

	if p.opts.Logger != nil {
		p.opts.Logger.Info("Selective TCP proxy started", "bind", p.opts.BindIP.String(), "rules", len(lns))
	}

	go func() {
		select {
		case <-ctx.Done():
			_ = p.Stop(context.Background())
		case <-stopCh:
		}
	}()
	return nil
}

// Stop closes all proxy listeners and waits for active transfers to finish.
func (p *TCPProxy) Stop(ctx context.Context) error {
	p.mu.Lock()
	if !p.running {
		p.mu.Unlock()
		return nil
	}
	p.running = false
	close(p.stopCh)
	lns := append([]net.Listener(nil), p.listeners...)
	p.listeners = nil
	p.activeRules = 0
	p.mu.Unlock()

	for _, ln := range lns {
		_ = ln.Close()
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}

	p.mu.Lock()
	p.state = "Stopped"
	p.mu.Unlock()
	if p.opts.Logger != nil {
		p.opts.Logger.Info("Selective TCP proxy stopped")
	}
	return nil
}

// Status returns current proxy state, active rule count, and forwarded connections count.
func (p *TCPProxy) Status() (running bool, activeRules int, conns uint64, state string) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.running, p.activeRules, p.conns.Load(), p.state
}

func (p *TCPProxy) acceptLoop(ln net.Listener, rule ProxyRule, stopCh <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.relayConn(c, rule, stopCh)
		}(conn)
	}
}

func (p *TCPProxy) relayConn(client net.Conn, rule ProxyRule, stopCh <-chan struct{}) {
	defer client.Close()

	// Enforce subnet boundary
	if p.opts.SubnetPrefix.IsValid() {
		host, _, err := net.SplitHostPort(client.RemoteAddr().String())
		if err == nil {
			if ip, pErr := netip.ParseAddr(host); !pErrOk(pErr) || !p.opts.SubnetPrefix.Contains(ip) {
				return
			}
		}
	}

	upstream, err := net.DialTimeout("tcp4", strings.TrimSpace(rule.TargetAddr), 5*time.Second)
	if err != nil {
		if p.opts.Logger != nil {
			p.opts.Logger.Warn("TCP proxy upstream dial failed", "listen_port", rule.ListenPort, "target", rule.TargetAddr, "error", err)
		}
		return
	}
	defer upstream.Close()

	cnt := p.conns.Add(1)
	if p.opts.Logger != nil {
		p.opts.Logger.Info("TCP proxy forwarding", "client", client.RemoteAddr().String(), "port", rule.ListenPort, "target", rule.TargetAddr, "conns", cnt)
	}

	// Close both ends if service stops mid-relay
	doneRelay := make(chan struct{})
	go func() {
		select {
		case <-stopCh:
			_ = client.Close()
			_ = upstream.Close()
		case <-doneRelay:
		}
	}()

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	copyWG.Wait()
	close(doneRelay)
}

func pErrOk(err error) bool { return err == nil }
