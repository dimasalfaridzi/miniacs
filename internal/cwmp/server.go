package cwmp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"miniacs/internal/config"
	"miniacs/internal/dhcp"
	"miniacs/internal/logging"
)

// ServerOptions configures the MiniACS CWMP HTTP listener.
type ServerOptions struct {
	BindIP         netip.Addr
	Port           int
	Path           string
	MaxBodyBytes   int64
	SessionTimeout time.Duration
	SessionManager *SessionManager
	FileStore      *FileStore
	HTTPLog        *logging.Logger
	CWMPLog        *logging.Logger
}

// Server serves TR-069 CWMP over HTTP strictly on the configured provisioning interface.
type Server struct {
	mu       sync.RWMutex
	opts     ServerOptions
	httpSrv  *http.Server
	listener net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	status   dhcp.StatusSnapshot
}

// NewServer constructs a CWMP HTTP Server.
func NewServer(opts ServerOptions) *Server {
	if opts.Port == 0 {
		opts.Port = 7547
	}
	if opts.Path == "" {
		opts.Path = "/"
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 1 << 20
	}
	if opts.SessionTimeout <= 0 {
		opts.SessionTimeout = 30 * time.Second
	}
	return &Server{
		opts: opts,
		status: dhcp.StatusSnapshot{
			Name:  "ACS",
			State: dhcp.StateStopped,
		},
	}
}

func (s *Server) Name() string { return "ACS" }

// Status returns the current ACS HTTP server lifecycle status.
func (s *Server) Status() dhcp.StatusSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// Start binds the HTTP server to <BindIP>:<Port> and starts the session reaper.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.status.State == dhcp.StateRunning || s.status.State == dhcp.StateStarting {
		s.mu.Unlock()
		return errors.New("acs server already running")
	}
	if !s.opts.BindIP.Is4() || s.opts.BindIP.IsUnspecified() {
		err := errors.New("acs server refuses to bind to 0.0.0.0 or invalid address")
		s.status = dhcp.StatusSnapshot{Name: "ACS", State: dhcp.StateError, Err: err.Error(), Since: time.Now()}
		s.mu.Unlock()
		return err
	}
	s.status = dhcp.StatusSnapshot{Name: "ACS", State: dhcp.StateStarting, Since: time.Now()}
	s.mu.Unlock()

	bindAddr := fmt.Sprintf("%s:%d", s.opts.BindIP.String(), s.opts.Port)
	ln, err := net.Listen("tcp4", bindAddr)
	if err != nil {
		s.mu.Lock()
		s.status = dhcp.StatusSnapshot{Name: "ACS", State: dhcp.StateError, Err: err.Error(), Since: time.Now()}
		s.mu.Unlock()
		return fmt.Errorf("bind acs listener %s: %w", bindAddr, err)
	}

	mux := http.NewServeMux()
	if s.opts.FileStore != nil {
		mux.Handle("/files/", s.opts.FileStore)
	}
	mux.HandleFunc("/", s.handleCWMP)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.listener = ln
	s.httpSrv = srv
	s.cancel = cancel
	s.status = dhcp.StatusSnapshot{
		Name:  "ACS",
		State: dhcp.StateRunning,
		Addr:  ln.Addr().String(),
		Since: time.Now(),
	}
	s.mu.Unlock()

	if s.opts.CWMPLog != nil {
		s.opts.CWMPLog.Info("Listener started", "addr", ln.Addr().String(), "path", s.opts.Path)
	}

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if s.opts.CWMPLog != nil {
				s.opts.CWMPLog.Error("CWMP HTTP server exited unexpectedly", "error", err)
			}
		}
	}()
	go s.reapLoop(runCtx)

	return nil
}

// Stop gracefully shuts down the CWMP HTTP server with up to a 5s deadline.
func (s *Server) Stop(ctx context.Context) error {
	s.mu.Lock()
	if s.status.State == dhcp.StateStopped {
		s.mu.Unlock()
		return nil
	}
	s.status.State = dhcp.StateStopping
	cancel := s.cancel
	srv := s.httpSrv
	s.cancel = nil
	s.httpSrv = nil
	s.listener = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		shutCtx, shutCancel := context.WithTimeout(ctx, 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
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
	s.status = dhcp.StatusSnapshot{Name: "ACS", State: dhcp.StateStopped, Since: time.Now()}
	s.mu.Unlock()
	if s.opts.CWMPLog != nil {
		s.opts.CWMPLog.Info("Listener stopped")
	}
	return nil
}

func (s *Server) handleCWMP(w http.ResponseWriter, r *http.Request) {
	// Never read, store, or log HTTP Authorization headers.
	r.Header.Del("Authorization")

	expectedPath := s.opts.Path
	if expectedPath == "" {
		expectedPath = "/"
	}
	if expectedPath != "/" && r.URL.Path != expectedPath {
		if s.opts.HTTPLog != nil {
			s.opts.HTTPLog.Info("HTTP request path mismatch", "remote", r.RemoteAddr, "method", r.Method, "path", r.URL.Path, "expected", expectedPath, "status", http.StatusNotFound)
		}
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		if s.opts.HTTPLog != nil {
			s.opts.HTTPLog.Info("Non-POST HTTP request on ACS port", "remote", r.RemoteAddr, "method", r.Method, "path", r.URL.Path, "host", r.Host, "status", http.StatusMethodNotAllowed)
		}
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	maxBytes := s.opts.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if s.opts.HTTPLog != nil {
		s.opts.HTTPLog.Debug("CWMP HTTP POST", "remote", r.RemoteAddr, "path", r.URL.Path, "bytes", len(body))
	}

	status, setCookie, respBody := s.opts.SessionManager.HandleHTTP(r, body)
	if setCookie != "" {
		w.Header().Set("Set-Cookie", setCookie)
	}
	if status == http.StatusNoContent || len(respBody) == 0 {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(respBody)
}

func (s *Server) reapLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			timeout := s.opts.SessionTimeout
			if s.opts.SessionManager != nil {
				if s.opts.SessionManager.opts.GetACSConfig != nil {
					cfg := s.opts.SessionManager.opts.GetACSConfig()
					if cfg.SessionTimeoutSec > 0 {
						timeout = time.Duration(cfg.SessionTimeoutSec) * time.Second
					}
				}
				s.opts.SessionManager.ReapExpired(now, timeout)
			}
		}
	}
}

// Helper to suppress unused import warning if config is only referenced through SessionManager.
var _ = config.ModeMonitor
var _ = strings.TrimSpace
