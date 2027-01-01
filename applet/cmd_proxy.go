package applet

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type proxyServerOptions struct {
	proxyOptions
	SocketPath string
	AdminPort  string
}

func runProxyCLI(args []string) int {
	applyEmbeddedDefaults()
	fsFlags := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	var opts proxyServerOptions
	fsFlags.StringVar(&opts.Target, "target", "", "Upstream LAN target URL (required, e.g. http://192.168.1.1)")
	fsFlags.StringVar(&opts.Prefix, "prefix", "/", "Mount path prefix (default: /)")
	fsFlags.BoolVar(&opts.StripPrefix, "strip-prefix", false, "Strip prefix before forwarding upstream")
	fsFlags.BoolVar(&opts.RewriteHost, "rewrite-host", true, "Rewrite Host/Origin/Referer and same-origin Location")
	fsFlags.BoolVar(&opts.CookieJar, "cookie-jar", false, "Keep isolated in-memory cookie jar per proxy instance")
	fsFlags.BoolVar(&opts.WebSocket, "websocket", false, "Allow opt-in WebSocket upgrade passthrough (max 2 concurrent)")
	fsFlags.BoolVar(&opts.InsecureSkipVerify, "insecure-tls", false, "Allow self-signed TLS certificates on LAN target")
	fsFlags.Int64Var(&opts.MaxReqBodyBytes, "max-req-bytes", defaultProxyMaxReqBytes, "Max request body bytes (max 16 MiB)")
	fsFlags.Int64Var(&opts.MaxRespBodyBytes, "max-resp-bytes", defaultProxyMaxRespBytes, "Max response body bytes (max 64 MiB)")
	fsFlags.DurationVar(&opts.ResponseTimeout, "timeout", defaultProxyTimeout, "Upstream response timeout (max 60s)")
	fsFlags.StringVar(&opts.SocketPath, "socket", "", "Admin Unix socket path (default: $RPKG_ADMIN_SOCKET)")
	fsFlags.StringVar(&opts.AdminPort, "port", "", "Fallback loopback port (default: $RPKG_ADMIN_PORT)")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(opts.Target) == "" {
		fmt.Fprintln(os.Stderr, "usage: proxy --target <http(s)://lan-host> [flags]")
		return 2
	}
	if opts.SocketPath == "" {
		opts.SocketPath = strings.TrimSpace(os.Getenv("RPKG_ADMIN_SOCKET"))
	}
	if opts.AdminPort == "" {
		opts.AdminPort = strings.TrimSpace(os.Getenv("RPKG_ADMIN_PORT"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := serveProxy(ctx, opts); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "proxy: %v\n", err)
		return 1
	}
	return 0
}

func newProxyServerHandler(sp *safeProxy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/health" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !hasPathPrefix(r.URL.Path, sp.prefix) {
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		if !isWebSocketUpgrade(r) {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(sp.respTimeout + 5*time.Second))
		}
		sp.ServeHTTP(w, r)
	})
}

func serveProxy(ctx context.Context, opts proxyServerOptions) error {
	// Production CLI always enforces strict LAN/SSRF checks.
	opts.allowLoopbackForTest = false
	sp, err := newSafeReverseProxy(opts.proxyOptions)
	if err != nil {
		return err
	}
	defer sp.Close()

	ln, desc, err := listenAdminEndpoint(opts.SocketPath, opts.AdminPort)
	if err != nil {
		return err
	}
	defer ln.Close()
	if opts.SocketPath != "" {
		defer os.Remove(opts.SocketPath)
	}

	srv := &http.Server{
		Handler:           newProxyServerHandler(sp),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	log.Printf("zteplus-runtime proxy listening on %s -> %s (prefix=%s)", desc, sp.targetOrigin, sp.prefix)

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		return ctx.Err()
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
