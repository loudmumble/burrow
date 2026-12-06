package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/time/rate"

	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/httptunnel"
	"github.com/loudmumble/burrow/internal/operator"
	"github.com/loudmumble/burrow/internal/transport"
)

// Server is the combined HTTP server for the Burrow dashboard.
// It serves the REST API, SSE event stream, and embedded static files.
type Server struct {
	ListenAddr    string
	Provider      SessionProvider
	ListenerMgr   ListenerProvider
	PayloadGen    PayloadGenerator
	Events        *EventBus
	APIToken      string
	EnableAPI     bool
	TLSConfig     *tls.Config
	EnableWebUI   bool
	TunnelClients *httptunnel.TunnelClientManager
	CertDir       string
	Operators     *operator.Registry
	Fingerprint   string
	httpSrv       *http.Server
	listener      net.Listener
	logger        *log.Logger
}

// NewServer creates a Server ready to Start.
func NewServer(addr string, provider SessionProvider, listenerMgr ListenerProvider, payloadGen PayloadGenerator, events *EventBus, apiToken string, enableAPI bool, tlsCfg *tls.Config, enableWebUI bool, tunnelMgr *httptunnel.TunnelClientManager, certDir string) *Server {
	return &Server{
		ListenAddr:    addr,
		Provider:      provider,
		ListenerMgr:   listenerMgr,
		PayloadGen:    payloadGen,
		Events:        events,
		APIToken:      apiToken,
		EnableAPI:     enableAPI,
		TLSConfig:     tlsCfg,
		EnableWebUI:   enableWebUI,
		TunnelClients: tunnelMgr,
		CertDir:       certDir,
		Operators:     operator.NewRegistry(),
		logger:        log.New(os.Stderr, "[web] ", log.LstdFlags),
	}
}

// SetOperators attaches a custom multi-operator RBAC registry to the web server.
func (s *Server) SetOperators(reg *operator.Registry) {
	if reg != nil {
		s.Operators = reg
	}
}

// SetFingerprint sets the server TLS certificate fingerprint exposed to the
// WebUI and /api/info in the short 4-byte format (e.g. "AB:CD:EF:01").
func (s *Server) SetFingerprint(fp string) {
	s.Fingerprint = certgen.ShortFingerprint(fp)
}

// Start builds the mux, binds the listener, and serves until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	mux := http.NewServeMux()

	if s.Operators == nil {
		s.Operators = operator.NewRegistry()
	}

	// REST API routes (only register if enabled)
	if s.EnableAPI {
		registerAPIRoutesFull(mux, s.Provider, s.ListenerMgr, s.PayloadGen, s.APIToken, s.TunnelClients, s.CertDir, s.Operators, s.Fingerprint)
		// SSE event stream (protected by AuthMiddleware + rate limiting)
		h := &apiHandler{apiToken: s.APIToken, operators: s.Operators, rateLimiterAPI: rate.NewLimiter(rate.Limit(100), 200)}
		mux.HandleFunc("GET /api/events", h.rateLimitMiddleware(h.rateLimiterAPI, h.AuthMiddleware(s.Events)))
	}

	// Root handler - conditionally serve WebUI
	if s.EnableWebUI {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				// We keep query parameters to pass the token
				query := r.URL.RawQuery
				dest := "/static/index.html"
				if query != "" {
					dest += "?" + query
				}
				http.Redirect(w, r, dest, http.StatusFound)
				return
			}
			http.NotFound(w, r)
		})

		// Embedded static files served under /static/
		staticSub, err := fs.Sub(StaticFS, "static")
		if err != nil {
			return fmt.Errorf("static fs: %w", err)
		}
		fileServer := http.FileServer(http.FS(staticSub))
		mux.Handle("/static/", http.StripPrefix("/static/", fileServer))
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})
	}

	network := transport.NetworkForAddr(s.ListenAddr, "tcp")
	ln, err := net.Listen(network, s.ListenAddr)
	if err != nil {
		return err
	}
	s.listener = transport.WrapListener(ln)

	s.httpSrv = &http.Server{
		Handler:      securityHeaders(mux),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 0, // SSE needs unlimited write time
		IdleTimeout:  120 * time.Second,
		ErrorLog:     log.New(io.Discard, "", 0), // suppress TLS handshake errors from spamming logs
	}

	s.logger.Printf("listening on %s", ln.Addr())

	go func() {
		<-ctx.Done()
		s.Stop()
	}()

	if s.TLSConfig != nil {
		s.httpSrv.TLSConfig = s.TLSConfig
		if err := s.httpSrv.ServeTLS(s.listener, "", ""); err != nil && err != http.ErrServerClosed {
			return err
		}
	} else {
		if err := s.httpSrv.Serve(s.listener); err != nil && err != http.ErrServerClosed {
			return err
		}
	}
	return nil
}

// Stop gracefully shuts down the HTTP server.
func (s *Server) Stop() error {
	if s.httpSrv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.logger.Printf("shutting down")
	return s.httpSrv.Shutdown(ctx)
}

// securityHeaders wraps an http.Handler with standard security response headers.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

// Addr returns the listener address once the server has started.
// Returns empty string if not yet listening.
func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}
