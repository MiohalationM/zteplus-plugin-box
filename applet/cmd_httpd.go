package applet

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxHttpdConfigBytes = 256 << 10

func runHttpdCLI(args []string) int {
	applyEmbeddedDefaults()
	fsFlags := flag.NewFlagSet("httpd", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	var (
		webDir     string
		dataDir    string
		configFile string
		sockPath   string
		adminPort  string
	)
	fsFlags.StringVar(&webDir, "web", "", "Static web directory (default: $RPKG_PKG_DIR/web)")
	fsFlags.StringVar(&dataDir, "data", "", "Plugin data directory (default: $RPKG_DATA_DIR)")
	fsFlags.StringVar(&configFile, "config", "config.json", "Config JSON filename inside data dir")
	fsFlags.StringVar(&sockPath, "socket", "", "Admin Unix socket path (default: $RPKG_ADMIN_SOCKET)")
	fsFlags.StringVar(&adminPort, "port", "", "Fallback loopback port (default: $RPKG_ADMIN_PORT)")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if webDir == "" {
		if pkg := strings.TrimSpace(os.Getenv("RPKG_PKG_DIR")); pkg != "" {
			webDir = filepath.Join(pkg, "web")
		}
	}
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv("RPKG_DATA_DIR"))
	}
	if sockPath == "" {
		sockPath = strings.TrimSpace(os.Getenv("RPKG_ADMIN_SOCKET"))
	}
	if adminPort == "" {
		adminPort = strings.TrimSpace(os.Getenv("RPKG_ADMIN_PORT"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := serveHttpd(ctx, httpdOptions{
		WebDir:     webDir,
		DataDir:    dataDir,
		ConfigFile: configFile,
		SocketPath: sockPath,
		AdminPort:  adminPort,
	}); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "httpd: %v\n", err)
		return 1
	}
	return 0
}

type httpdOptions struct {
	WebDir     string
	DataDir    string
	ConfigFile string
	SocketPath string
	AdminPort  string
}

func listenAdminEndpoint(sockPath, adminPort string) (net.Listener, string, error) {
	if sockPath != "" {
		_ = os.Remove(sockPath)
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			return nil, "", err
		}
		if err := os.Chmod(sockPath, 0o600); err != nil {
			_ = ln.Close()
			return nil, "", err
		}
		return ln, "unix://" + sockPath, nil
	}
	if adminPort == "" {
		return nil, "", errors.New("缺少 RPKG_ADMIN_SOCKET 或 RPKG_ADMIN_PORT")
	}
	addr := adminPort
	if !strings.Contains(addr, ":") {
		addr = "127.0.0.1:" + addr
	} else {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, "", err
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, "", errors.New("管理端口仅允许监听回环地址 127.0.0.1")
		}
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, "", err
	}
	return ln, "http://" + ln.Addr().String(), nil
}

func newHttpdHandler(opts httpdOptions) (http.Handler, func(), error) {
	mux := http.NewServeMux()
	var closers []func()
	closeAll := func() {
		for _, fn := range closers {
			fn()
		}
	}

	if opts.WebDir != "" {
		root, err := os.OpenRoot(opts.WebDir)
		if err != nil {
			return nil, nil, fmt.Errorf("无法打开静态目录 %s: %w", opts.WebDir, err)
		}
		closers = append(closers, func() { _ = root.Close() })
		fileSrv := http.FileServer(http.FS(root.FS()))
		mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			fileSrv.ServeHTTP(w, r)
		}))
	}

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /api/env", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResp(w, http.StatusOK, safePluginEnvMap())
	})

	var cfgMu sync.Mutex
	cfgFile := opts.ConfigFile
	if strings.TrimSpace(cfgFile) == "" {
		cfgFile = "config.json"
	}

	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, _ *http.Request) {
		if opts.DataDir == "" {
			writeJSONResp(w, http.StatusOK, map[string]any{})
			return
		}
		cfgMu.Lock()
		defer cfgMu.Unlock()
		data, err := readScopedFile(opts.DataDir, cfgFile, maxHttpdConfigBytes)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				writeJSONResp(w, http.StatusOK, map[string]any{})
				return
			}
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": "配置文件损坏"})
			return
		}
		writeJSONResp(w, http.StatusOK, doc)
	})

	saveConfig := func(w http.ResponseWriter, r *http.Request) {
		if opts.DataDir == "" {
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": "缺少 RPKG_DATA_DIR"})
			return
		}
		ct := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
		if !strings.EqualFold(ct, "application/json") {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "需要 application/json 请求体"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxHttpdConfigBytes+1))
		if err != nil || int64(len(raw)) > maxHttpdConfigBytes {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "配置体过大（上限 256 KiB）"})
			return
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "配置必须是有效 JSON 对象"})
			return
		}
		pretty, err := json.MarshalIndent(obj, "", "  ")
		if err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		pretty = append(pretty, '\n')
		cfgMu.Lock()
		err = writeScopedFileAtomic(opts.DataDir, cfgFile, pretty, maxHttpdConfigBytes)
		cfgMu.Unlock()
		if err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusOK, obj)
	}
	mux.HandleFunc("POST /api/config", saveConfig)
	mux.HandleFunc("PUT /api/config", saveConfig)

	return mux, closeAll, nil
}

func serveHttpd(ctx context.Context, opts httpdOptions) error {
	ln, desc, err := listenAdminEndpoint(opts.SocketPath, opts.AdminPort)
	if err != nil {
		return err
	}
	defer ln.Close()
	if opts.SocketPath != "" {
		defer os.Remove(opts.SocketPath)
	}
	handler, closeAll, err := newHttpdHandler(opts)
	if err != nil {
		return err
	}
	defer closeAll()

	srv := &http.Server{
		Handler:        handler,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   15 * time.Second,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: 32 << 10,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	log.Printf("zteplus-runtime httpd listening on %s", desc)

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

func safePluginEnvMap() map[string]string {
	out := map[string]string{}
	for _, key := range []string{
		"RPKG_PKG_ID",
		"RPKG_LAN_IP",
		"RPKG_LAN_BRIDGE",
		"RPKG_STORAGE_TIER",
		"RPKG_ADMIN_PORT",
	} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			out[key] = v
		}
	}
	if strings.TrimSpace(os.Getenv("RPKG_USB_DATA_DIR")) != "" {
		out["RPKG_USB_AVAILABLE"] = "1"
	} else {
		out["RPKG_USB_AVAILABLE"] = "0"
	}
	return out
}

func writeJSONResp(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
