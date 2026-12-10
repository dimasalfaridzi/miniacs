package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"miniacs/internal/dhcp"
	"miniacs/internal/logging"
)

// RecordEntry defines a local static DNS A record.
type RecordEntry struct {
	Hostname string
	IP       netip.Addr
	TTL      uint32
}

// QueryLogEntry records a single DNS query handled by MiniACS.
type QueryLogEntry struct {
	Time   time.Time
	Source string
	Name   string
	QType  string
	RCode  string
	Answer string
}

// Options configures the local DNS responder.
type Options struct {
	BindIP         netip.Addr
	Port           int // Defaults to 53
	ACSHostname    string
	ACSIP          netip.Addr
	DefaultTTL     uint32
	Records        []RecordEntry
	DiagnosticMode bool
	RefuseUnknown  bool
	CatchAll       bool
	ForwardEnabled bool
	UpstreamServer string
	USPDNSSD       *USPDNSSDConfig
	Logger         *logging.Logger
}

// USPDNSSDConfig describes Unicast DNS-SD records advertised for TR-369 USP Controllers.
type USPDNSSDConfig struct {
	Enabled       bool
	Domain        string
	TargetHost    string
	TargetIP      netip.Addr
	ControllerEID string
	TTL           uint32

	WSEnabled bool
	WSPort    int
	WSPath    string
	WSTLS     bool

	MQTTEnabled bool
	MQTTPort    int
	MQTTTopic   string
	MQTTTLS     bool

	STOMPEnabled bool
	STOMPPort    int
	STOMPDest    string
	STOMPTLS     bool
}

// Service serves local authoritative DNS responses on UDP and TCP for the isolated subnet.
type Service struct {
	mu      sync.RWMutex
	opts    Options
	records map[string]RecordEntry // canonical lowercase FQDN -> RecordEntry
	dnssd   *USPDNSSDConfig
	udpSrv  *dns.Server
	tcpSrv  *dns.Server
	logs    []QueryLogEntry
	maxLogs int
	status  dhcp.StatusSnapshot
}

// NewService creates a new local DNS Service.
func NewService(opts Options) *Service {
	if opts.Port == 0 {
		opts.Port = 53
	}
	if opts.DefaultTTL == 0 {
		opts.DefaultTTL = 60
	}
	s := &Service{
		opts:    opts,
		maxLogs: 2000,
		status: dhcp.StatusSnapshot{
			Name:  "DNS",
			State: dhcp.StateStopped,
		},
	}
	s.UpdateRecords(opts.ACSHostname, opts.ACSIP, opts.DefaultTTL, opts.Records)
	if opts.USPDNSSD != nil {
		s.UpdateUSPDNSSD(*opts.USPDNSSD)
	}
	return s
}

// UpdateUSPDNSSD updates live Unicast DNS-SD configuration for TR-369 Controller discovery.
func (s *Service) UpdateUSPDNSSD(cfg USPDNSSDConfig) {
	cp := cfg
	s.mu.Lock()
	s.dnssd = &cp
	s.mu.Unlock()
}

func (s *Service) Name() string { return "DNS" }

// Status returns the current service lifecycle snapshot.
func (s *Service) Status() dhcp.StatusSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// UpdateRecords rebuilds the active local A-record map safely.
func (s *Service) UpdateRecords(acsHost string, acsIP netip.Addr, defaultTTL uint32, extra []RecordEntry) {
	if defaultTTL == 0 {
		defaultTTL = 60
	}
	m := make(map[string]RecordEntry)
	if strings.TrimSpace(acsHost) != "" && acsIP.Is4() {
		fqdn := strings.ToLower(dns.Fqdn(strings.TrimSpace(acsHost)))
		m[fqdn] = RecordEntry{Hostname: fqdn, IP: acsIP, TTL: defaultTTL}
	}
	for _, r := range extra {
		if strings.TrimSpace(r.Hostname) == "" || !r.IP.Is4() {
			continue
		}
		fqdn := strings.ToLower(dns.Fqdn(strings.TrimSpace(r.Hostname)))
		ttl := r.TTL
		if ttl == 0 {
			ttl = defaultTTL
		}
		m[fqdn] = RecordEntry{Hostname: fqdn, IP: r.IP, TTL: ttl}
	}
	s.mu.Lock()
	s.records = m
	s.mu.Unlock()
}

// QueryLog returns a copy of recent DNS query log entries.
func (s *Service) QueryLog() []QueryLogEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]QueryLogEntry, len(s.logs))
	copy(out, s.logs)
	return out
}

// SetCatchAll enables or disables wildcard/catch-all resolution for unknown A queries.
func (s *Service) SetCatchAll(enabled bool) {
	s.mu.Lock()
	s.opts.CatchAll = enabled
	s.mu.Unlock()
}

// SetForwarding enables or disables optional upstream forwarding for unknown queries.
func (s *Service) SetForwarding(enabled bool, upstream string) {
	s.mu.Lock()
	s.opts.ForwardEnabled = enabled
	s.opts.UpstreamServer = strings.TrimSpace(upstream)
	s.mu.Unlock()
}

// ClearQueryLog clears the DNS query log buffer.
func (s *Service) ClearQueryLog() {
	s.mu.Lock()
	s.logs = s.logs[:0]
	s.mu.Unlock()
}

// Start binds UDP and TCP listeners strictly to BindIP:Port.
func (s *Service) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.status.State == dhcp.StateRunning || s.status.State == dhcp.StateStarting {
		s.mu.Unlock()
		return errors.New("dns service already running")
	}
	if !s.opts.BindIP.Is4() || s.opts.BindIP.IsUnspecified() {
		err := errors.New("dns refuses to bind to 0.0.0.0 or invalid address")
		s.setErrorLocked(err)
		s.mu.Unlock()
		return err
	}
	s.status = dhcp.StatusSnapshot{Name: "DNS", State: dhcp.StateStarting, Since: time.Now()}
	s.mu.Unlock()

	addr := fmt.Sprintf("%s:%d", s.opts.BindIP.String(), s.opts.Port)
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		s.mu.Lock()
		s.setErrorLocked(fmt.Errorf("bind dns udp %s: %w", addr, err))
		s.mu.Unlock()
		return err
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		_ = pc.Close()
		s.mu.Lock()
		s.setErrorLocked(fmt.Errorf("bind dns tcp %s: %w", addr, err))
		s.mu.Unlock()
		return err
	}

	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.serveDNS)

	udpSrv := &dns.Server{PacketConn: pc, Handler: mux}
	tcpSrv := &dns.Server{Listener: ln, Handler: mux}

	s.mu.Lock()
	s.udpSrv = udpSrv
	s.tcpSrv = tcpSrv
	s.status = dhcp.StatusSnapshot{
		Name:  "DNS",
		State: dhcp.StateRunning,
		Addr:  ln.Addr().String(),
		Since: time.Now(),
	}
	s.mu.Unlock()

	if s.opts.Logger != nil {
		s.opts.Logger.Info("Service started", "addr", ln.Addr().String())
	}

	go func() {
		if err := udpSrv.ActivateAndServe(); err != nil && s.opts.Logger != nil {
			s.opts.Logger.Debug("DNS UDP server exited", "error", err)
		}
	}()
	go func() {
		if err := tcpSrv.ActivateAndServe(); err != nil && s.opts.Logger != nil {
			s.opts.Logger.Debug("DNS TCP server exited", "error", err)
		}
	}()

	go func() {
		<-ctx.Done()
		_ = s.Stop(context.Background())
	}()

	return nil
}

// Stop gracefully shuts down UDP and TCP DNS listeners.
func (s *Service) Stop(ctx context.Context) error {
	s.mu.Lock()
	if s.status.State == dhcp.StateStopped {
		s.mu.Unlock()
		return nil
	}
	s.status.State = dhcp.StateStopping
	udpSrv := s.udpSrv
	tcpSrv := s.tcpSrv
	s.udpSrv = nil
	s.tcpSrv = nil
	s.mu.Unlock()

	if udpSrv != nil {
		_ = udpSrv.ShutdownContext(ctx)
	}
	if tcpSrv != nil {
		_ = tcpSrv.ShutdownContext(ctx)
	}

	s.mu.Lock()
	s.status = dhcp.StatusSnapshot{Name: "DNS", State: dhcp.StateStopped, Since: time.Now()}
	s.mu.Unlock()
	if s.opts.Logger != nil {
		s.opts.Logger.Info("Service stopped")
	}
	return nil
}

func (s *Service) setErrorLocked(err error) {
	s.status = dhcp.StatusSnapshot{
		Name:  "DNS",
		State: dhcp.StateError,
		Err:   err.Error(),
		Since: time.Now(),
	}
}

func (s *Service) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	s.mu.RLock()
	recs := s.records
	refuse := s.opts.RefuseUnknown
	catchAll := s.opts.CatchAll
	forwardEnabled := s.opts.ForwardEnabled
	upstream := strings.TrimSpace(s.opts.UpstreamServer)
	dnssdCfg := s.dnssd
	catchAllIP := s.opts.ACSIP
	if !catchAllIP.Is4() {
		catchAllIP = s.opts.BindIP
	}
	ttl := s.opts.DefaultTTL
	diag := s.opts.DiagnosticMode
	s.mu.RUnlock()

	var resp *dns.Msg
	var rcodeStr, ansSummary string

	// Precedence: USP DNS-SD -> Local Records -> Catch-All -> Optional Upstream Forwarding -> NXDOMAIN/REFUSED.
	if dnssdCfg != nil && dnssdCfg.Enabled {
		if sdResp, sdRcode, sdAns, matched := BuildUSPDNSSDReply(r, *dnssdCfg); matched {
			resp = sdResp
			rcodeStr = sdRcode
			ansSummary = sdAns
		}
	}

	if resp == nil {
		known := false
		if len(r.Question) > 0 {
			fqdn := strings.ToLower(dns.Fqdn(r.Question[0].Name))
			_, known = recs[fqdn]
		}
		if !known && !catchAll && forwardEnabled && upstream != "" && len(r.Question) > 0 {
			if !strings.Contains(upstream, ":") {
				upstream += ":53"
			}
			cli := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
			fwdResp, _, err := cli.Exchange(r, upstream)
			if err != nil {
				resp = new(dns.Msg)
				resp.SetRcode(r, dns.RcodeServerFailure)
				rcodeStr = dns.RcodeToString[resp.Rcode]
				ansSummary = "forward error"
			} else {
				resp = fwdResp
				rcodeStr = dns.RcodeToString[resp.Rcode]
				var ans []string
				for _, rr := range resp.Answer {
					if aRec, ok := rr.(*dns.A); ok {
						ans = append(ans, aRec.A.String())
					} else {
						ans = append(ans, rr.Header().Name)
					}
				}
				if len(ans) > 0 {
					ansSummary = strings.Join(ans, ", ") + " (forwarded)"
				} else {
					ansSummary = "(forwarded empty)"
				}
			}
		} else {
			resp, rcodeStr, ansSummary = BuildReplyWithCatchAll(r, recs, refuse, catchAll, catchAllIP, ttl)
		}
	}

	if err := w.WriteMsg(resp); err != nil && s.opts.Logger != nil {
		s.opts.Logger.Warn("Write DNS response error", "error", err)
	}

	var qname, qtype string
	if len(r.Question) > 0 {
		qname = strings.TrimSuffix(r.Question[0].Name, ".")
		qtype = dns.TypeToString[r.Question[0].Qtype]
	}
	src := ""
	if w.RemoteAddr() != nil {
		src = w.RemoteAddr().String()
	}

	entry := QueryLogEntry{
		Time:   time.Now(),
		Source: src,
		Name:   qname,
		QType:  qtype,
		RCode:  rcodeStr,
		Answer: ansSummary,
	}
	s.appendQueryLog(entry)

	if diag && s.opts.Logger != nil {
		s.opts.Logger.Info("DNS query", "src", src, "name", qname, "type", qtype, "rcode", rcodeStr, "answer", ansSummary)
	}
}

func (s *Service) appendQueryLog(e QueryLogEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.logs) >= s.maxLogs {
		drop := s.maxLogs / 10
		if drop < 1 {
			drop = 1
		}
		copy(s.logs, s.logs[drop:])
		s.logs = s.logs[:len(s.logs)-drop]
	}
	s.logs = append(s.logs, e)
}

// BuildReply constructs an authoritative, non-recursive DNS response for req.
func BuildReply(req *dns.Msg, records map[string]RecordEntry, refuseUnknown bool) (*dns.Msg, string, string) {
	return BuildReplyWithCatchAll(req, records, refuseUnknown, false, netip.Addr{}, 60)
}

// BuildReplyWithCatchAll constructs an authoritative DNS response, optionally resolving unknown
// A/ANY queries to catchAllIP when catchAll is enabled for diagnostic port discovery.
func BuildReplyWithCatchAll(req *dns.Msg, records map[string]RecordEntry, refuseUnknown, catchAll bool, catchAllIP netip.Addr, catchAllTTL uint32) (*dns.Msg, string, string) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = false

	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		return resp, dns.RcodeToString[resp.Rcode], ""
	}

	q := req.Question[0]
	fqdn := strings.ToLower(dns.Fqdn(q.Name))
	rec, known := records[fqdn]
	if !known {
		if catchAll && catchAllIP.Is4() {
			if catchAllTTL == 0 {
				catchAllTTL = 60
			}
			resp.Rcode = dns.RcodeSuccess
			if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
				rr := &dns.A{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    catchAllTTL,
					},
					A: net.IP(catchAllIP.AsSlice()),
				}
				resp.Answer = append(resp.Answer, rr)
				return resp, dns.RcodeToString[resp.Rcode], catchAllIP.String() + " (catch-all)"
			}
			return resp, dns.RcodeToString[resp.Rcode], "(nodata)"
		}
		if refuseUnknown {
			resp.Rcode = dns.RcodeRefused
		} else {
			resp.Rcode = dns.RcodeNameError // NXDOMAIN
		}
		return resp, dns.RcodeToString[resp.Rcode], ""
	}

	resp.Rcode = dns.RcodeSuccess
	var ansSummary string
	if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
		rr := &dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    rec.TTL,
			},
			A: net.IP(rec.IP.AsSlice()),
		}
		resp.Answer = append(resp.Answer, rr)
		ansSummary = rec.IP.String()
	} else {
		// Known hostname, e.g. AAAA query: NOERROR with empty Answer section.
		ansSummary = "(nodata)"
	}

	return resp, dns.RcodeToString[resp.Rcode], ansSummary
}

// BuildUSPDNSSDReply builds PTR/SRV/TXT DNS-SD replies for TR-369 USP Controllers
// (_usp-ctr-ws._tcp, _usp-ctr-mqtt._tcp, _usp-ctr-stomp._tcp) under configured domain or .local.
func BuildUSPDNSSDReply(req *dns.Msg, cfg USPDNSSDConfig) (*dns.Msg, string, string, bool) {
	if !cfg.Enabled || len(req.Question) == 0 {
		return nil, "", "", false
	}
	q := req.Question[0]
	qname := strings.ToLower(dns.Fqdn(q.Name))

	type svcSpec struct {
		svcLabel string
		port     uint16
		path     string
		tls      bool
	}
	var specs []svcSpec
	if cfg.WSEnabled && cfg.WSPort > 0 {
		p := strings.TrimSpace(cfg.WSPath)
		if p == "" {
			p = "/usp"
		}
		specs = append(specs, svcSpec{svcLabel: "_usp-ctr-ws._tcp.", port: uint16(cfg.WSPort), path: p, tls: cfg.WSTLS})
	}
	if cfg.MQTTEnabled && cfg.MQTTPort > 0 {
		specs = append(specs, svcSpec{svcLabel: "_usp-ctr-mqtt._tcp.", port: uint16(cfg.MQTTPort), path: strings.TrimSpace(cfg.MQTTTopic), tls: cfg.MQTTTLS})
	}
	if cfg.STOMPEnabled && cfg.STOMPPort > 0 {
		specs = append(specs, svcSpec{svcLabel: "_usp-ctr-stomp._tcp.", port: uint16(cfg.STOMPPort), path: strings.TrimSpace(cfg.STOMPDest), tls: cfg.STOMPTLS})
	}
	if len(specs) == 0 {
		return nil, "", "", false
	}

	domains := []string{"local."}
	if d := strings.TrimSpace(strings.ToLower(cfg.Domain)); d != "" {
		dfqdn := dns.Fqdn(d)
		if dfqdn != "local." {
			domains = append([]string{dfqdn}, domains...)
		}
	}

	ttl := cfg.TTL
	if ttl == 0 {
		ttl = 60
	}
	targetHost := strings.TrimSpace(cfg.TargetHost)
	if targetHost == "" {
		targetHost = "acs.miniacs.lab."
	}
	targetHost = strings.ToLower(dns.Fqdn(targetHost))

	for _, dom := range domains {
		for _, sp := range specs {
			svcFQDN := sp.svcLabel + dom
			instFQDN := "miniacs." + svcFQDN

			encrypt := "0"
			if sp.tls {
				encrypt = "1"
			}
			txtVals := []string{
				"path=" + sp.path,
				"name=" + strings.TrimSpace(cfg.ControllerEID),
				"subtype=controller",
				"encrypt=" + encrypt,
			}

			srvRR := &dns.SRV{
				Hdr:      dns.RR_Header{Name: instFQDN, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttl},
				Priority: 0,
				Weight:   0,
				Port:     sp.port,
				Target:   targetHost,
			}
			txtRR := &dns.TXT{
				Hdr: dns.RR_Header{Name: instFQDN, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
				Txt: txtVals,
			}
			var aRR *dns.A
			if cfg.TargetIP.Is4() {
				aRR = &dns.A{
					Hdr: dns.RR_Header{Name: targetHost, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
					A:   net.IP(cfg.TargetIP.AsSlice()),
				}
			}

			if qname == svcFQDN && (q.Qtype == dns.TypePTR || q.Qtype == dns.TypeANY) {
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Authoritative = true
				resp.Rcode = dns.RcodeSuccess
				resp.Answer = append(resp.Answer, &dns.PTR{
					Hdr: dns.RR_Header{Name: svcFQDN, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl},
					Ptr: instFQDN,
				})
				resp.Extra = append(resp.Extra, srvRR, txtRR)
				if aRR != nil {
					resp.Extra = append(resp.Extra, aRR)
				}
				return resp, dns.RcodeToString[resp.Rcode], instFQDN + " (DNS-SD PTR)", true
			}

			if qname == instFQDN {
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Authoritative = true
				resp.Rcode = dns.RcodeSuccess
				switch q.Qtype {
				case dns.TypeSRV:
					resp.Answer = append(resp.Answer, srvRR)
					resp.Extra = append(resp.Extra, txtRR)
					if aRR != nil {
						resp.Extra = append(resp.Extra, aRR)
					}
					return resp, dns.RcodeToString[resp.Rcode], fmt.Sprintf("%s:%d (DNS-SD SRV)", targetHost, sp.port), true
				case dns.TypeTXT:
					resp.Answer = append(resp.Answer, txtRR)
					return resp, dns.RcodeToString[resp.Rcode], strings.Join(txtVals, " "), true
				case dns.TypeANY:
					resp.Answer = append(resp.Answer, srvRR, txtRR)
					if aRR != nil {
						resp.Extra = append(resp.Extra, aRR)
					}
					return resp, dns.RcodeToString[resp.Rcode], instFQDN + " (DNS-SD ANY)", true
				}
			}
		}
	}
	return nil, "", "", false
}
