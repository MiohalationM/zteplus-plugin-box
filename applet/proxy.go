package applet

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultProxyMaxReqBytes  int64         = 4 << 20
	maxProxyMaxReqBytes      int64         = 16 << 20
	defaultProxyMaxRespBytes int64         = 32 << 20
	maxProxyMaxRespBytes     int64         = 64 << 20
	defaultProxyTimeout      time.Duration = 15 * time.Second
	maxProxyTimeout          time.Duration = 60 * time.Second
	proxyAdminPort                         = 9099
	proxyBufferSize                        = 32 << 10
	maxProxyJarCookies                     = 64
	maxProxyCookieLen                      = 4096
	maxProxyWSConns                        = 2
	wsHandshakeTimeout                     = 10 * time.Second
	wsIdleTimeout                          = 120 * time.Second
	wsWriteTimeout                         = 15 * time.Second
	wsMaxLifetime                          = 30 * time.Minute
)

var (
	errProxyRespTooLarge = errors.New("proxy response body exceeds limit")
	proxyWSSem           = make(chan struct{}, maxProxyWSConns)
)

var allowedProxyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

type proxyOptions struct {
	Target             string        // required: http:// or https:// URL
	Prefix             string        // mount prefix, default "/" (normalized to start with "/")
	StripPrefix        bool          // strip Prefix before forwarding upstream
	RewriteHost        bool          // rewrite Host/Origin/Referer & same-origin Location for modems/LAN devices
	CookieJar          bool          // optional: in-memory per-proxy cookiejar.Jar isolated from host cookies
	WebSocket          bool          // opt-in: allow RFC 6455 WebSocket upgrade passthrough (default false)
	InsecureSkipVerify bool          // allow self-signed LAN HTTPS (e.g. modem/NAS/PVE)
	MaxReqBodyBytes    int64         // default 4 MiB, max 16 MiB
	MaxRespBodyBytes   int64         // default 32 MiB, max 64 MiB
	ResponseTimeout    time.Duration // default 15s, max 60s
	// Optional test hooks (false/zero in production -> real LAN/SSRF checks & defaults):
	allowLoopbackForTest bool
	wsIdleTimeout        time.Duration
	wsWriteTimeout       time.Duration
	wsMaxLifetime        time.Duration
}

type safeProxy struct {
	scheme           string
	targetHost       string // hostname without brackets/port
	targetPort       int
	targetURLHost    string // host:port (brackets for IPv6)
	targetHeaderHost string // Host header (omits default :80/:443)
	targetAddrHost   string // always net.JoinHostPort(targetHost, port)
	targetOrigin     string // scheme://targetHeaderHost
	targetBasePath   string // optional clean base path from opts.Target ("" if none)
	prefix           string // normalized, e.g. "/" or "/modem"
	stripPrefix      bool
	rewriteHost      bool
	allowWS          bool
	wsIdle           time.Duration
	wsWrite          time.Duration
	wsMaxLife        time.Duration
	maxReqBody       int64
	maxRespBody      int64
	respTimeout      time.Duration
	jar              *boundedCookieJar
	transport        *http.Transport
	wsTransport      *http.Transport
	reverseProxy     *httputil.ReverseProxy
	wsReverseProxy   *httputil.ReverseProxy

	wsMu    sync.Mutex
	wsConns map[*wsTrackedConn]struct{}
	closed  bool
}

type proxyReqInfoCtxKey struct{}

type wsUpgradeHook struct {
	mu          sync.Mutex
	upstream    *wsTrackedConn
	downstream  *wsTrackedConn
	rw          http.ResponseWriter
	releaseOnce sync.Once
	releaseFn   func()
}

func (h *wsUpgradeHook) releaseSem() {
	if h == nil {
		return
	}
	h.releaseOnce.Do(func() {
		if h.releaseFn != nil {
			h.releaseFn()
		}
	})
}

func (h *wsUpgradeHook) setNonUpgradeWriteDeadline(d time.Duration) {
	if h == nil || h.rw == nil || d <= 0 {
		return
	}
	_ = http.NewResponseController(h.rw).SetWriteDeadline(time.Now().Add(d))
}

func (h *wsUpgradeHook) attachUpstream(c *wsTrackedConn) {
	h.mu.Lock()
	h.upstream = c
	h.mu.Unlock()
}

func (h *wsUpgradeHook) attachDownstream(c *wsTrackedConn) {
	h.mu.Lock()
	h.downstream = c
	up := h.upstream
	h.mu.Unlock()
	if up != nil {
		up.setPeer(c)
		c.setPeer(up)
	}
}

func (h *wsUpgradeHook) promote() {
	h.mu.Lock()
	up := h.upstream
	down := h.downstream
	h.mu.Unlock()
	if up != nil {
		up.promote()
	}
	if down != nil {
		down.promote()
	}
}

func (h *wsUpgradeHook) closeAll() {
	h.mu.Lock()
	up := h.upstream
	down := h.downstream
	h.mu.Unlock()
	if up != nil {
		_ = up.Close()
	}
	if down != nil {
		_ = down.Close()
	}
}

func (h *wsUpgradeHook) closeIfNotPromoted() {
	h.mu.Lock()
	up := h.upstream
	down := h.downstream
	h.mu.Unlock()
	if up != nil && !up.promoted.Load() {
		_ = up.Close()
	}
	if down != nil && !down.promoted.Load() {
		_ = down.Close()
	}
}

type proxyReqInfo struct {
	upPath    string
	upRawPath string
	isWS      bool
	wsHook    *wsUpgradeHook
}

type wsHijackResponseWriter struct {
	http.ResponseWriter
	owner *safeProxy
	hook  *wsUpgradeHook
}

func (w *wsHijackResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *wsHijackResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *wsHijackResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("websocket hijack unsupported")
	}
	rawConn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	tracked, err := w.owner.trackWSConn(rawConn, true)
	if err != nil {
		return nil, nil, err
	}
	if w.hook != nil {
		w.hook.attachDownstream(tracked)
	}
	// Route both the 101 Switching Protocols header flush and all subsequent
	// ReverseProxy io.Copy writes through tracked so slow-write deadlines,
	// idle refresh, and proxy Close()/unmount tear down blocked downstream writes.
	rw.Writer.Reset(tracked)
	return tracked, rw, nil
}

type wsTrackedConn struct {
	net.Conn
	owner     *safeProxy
	idleDur   time.Duration
	writeDur  time.Duration
	promoted  atomic.Bool
	timerMu   sync.Mutex
	peer      *wsTrackedConn
	idleTimer *time.Timer
	lifeTimer *time.Timer
	closeOnce sync.Once
}

func (p *safeProxy) trackWSConn(raw net.Conn, promotedNow bool) (*wsTrackedConn, error) {
	c := &wsTrackedConn{
		Conn:     raw,
		owner:    p,
		idleDur:  p.wsIdle,
		writeDur: p.wsWrite,
	}
	p.wsMu.Lock()
	if p.closed {
		p.wsMu.Unlock()
		_ = raw.Close()
		return nil, errors.New("proxy closed")
	}
	p.wsConns[c] = struct{}{}
	p.wsMu.Unlock()

	c.timerMu.Lock()
	c.lifeTimer = time.AfterFunc(p.wsMaxLife, func() { _ = c.Close() })
	c.timerMu.Unlock()

	if promotedNow {
		c.promote()
	} else {
		_ = raw.SetDeadline(time.Now().Add(wsHandshakeTimeout))
	}
	return c, nil
}

func (c *wsTrackedConn) setPeer(peer *wsTrackedConn) {
	c.timerMu.Lock()
	c.peer = peer
	c.timerMu.Unlock()
}

func (c *wsTrackedConn) promote() {
	if !c.promoted.CompareAndSwap(false, true) {
		return
	}
	_ = c.Conn.SetDeadline(time.Time{})
	c.timerMu.Lock()
	if c.idleTimer == nil {
		c.idleTimer = time.AfterFunc(c.idleDur, func() { _ = c.Close() })
	}
	c.timerMu.Unlock()
}

func (c *wsTrackedConn) touchIdle() {
	c.timerMu.Lock()
	if c.idleTimer != nil {
		c.idleTimer.Reset(c.idleDur)
	}
	peer := c.peer
	c.timerMu.Unlock()
	if peer != nil {
		peer.timerMu.Lock()
		if peer.idleTimer != nil {
			peer.idleTimer.Reset(peer.idleDur)
		}
		peer.timerMu.Unlock()
	}
}

func (c *wsTrackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.promoted.Load() {
		c.touchIdle()
	}
	return n, err
}

func (c *wsTrackedConn) Write(b []byte) (int, error) {
	promoted := c.promoted.Load()
	if promoted {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.writeDur))
	}
	n, err := c.Conn.Write(b)
	if promoted {
		_ = c.Conn.SetWriteDeadline(time.Time{})
		if n > 0 {
			c.touchIdle()
		}
	}
	if err != nil && promoted {
		_ = c.Close()
	}
	return n, err
}

func (c *wsTrackedConn) closeSelf() (*wsTrackedConn, error) {
	var (
		peer *wsTrackedConn
		err  error
	)
	c.closeOnce.Do(func() {
		c.timerMu.Lock()
		if c.idleTimer != nil {
			c.idleTimer.Stop()
			c.idleTimer = nil
		}
		if c.lifeTimer != nil {
			c.lifeTimer.Stop()
			c.lifeTimer = nil
		}
		peer = c.peer
		c.peer = nil
		c.timerMu.Unlock()

		c.owner.wsMu.Lock()
		delete(c.owner.wsConns, c)
		c.owner.wsMu.Unlock()

		err = c.Conn.Close()
	})
	return peer, err
}

func (c *wsTrackedConn) Close() error {
	peer, err := c.closeSelf()
	if peer != nil {
		_, _ = peer.closeSelf()
	}
	return err
}

func headerContainsToken(vals []string, want string) bool {
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

func hasUpgradeHeader(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.TrimSpace(r.Header.Get("Upgrade")) != "" || headerContainsToken(r.Header.Values("Connection"), "upgrade")
}

func isWebSocketUpgrade(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	return headerContainsToken(r.Header.Values("Connection"), "upgrade") &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") &&
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) != ""
}

type proxyBufferPool struct {
	pool sync.Pool
}

func (p *proxyBufferPool) Get() []byte {
	if bp, ok := p.pool.Get().(*[]byte); ok && bp != nil && len(*bp) == proxyBufferSize {
		return *bp
	}
	return make([]byte, proxyBufferSize)
}

func (p *proxyBufferPool) Put(b []byte) {
	if cap(b) < proxyBufferSize {
		return
	}
	b = b[:proxyBufferSize]
	p.pool.Put(&b)
}

type boundedCookieJar struct {
	mu      sync.Mutex
	jar     *cookiejar.Jar
	keys    map[string]struct{}
	maxKeys int
}

func newBoundedCookieJar(maxKeys int) (*boundedCookieJar, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if maxKeys <= 0 {
		maxKeys = maxProxyJarCookies
	}
	return &boundedCookieJar{
		jar:     jar,
		keys:    make(map[string]struct{}),
		maxKeys: maxKeys,
	}, nil
}

func (j *boundedCookieJar) Cookies(u *url.URL) []*http.Cookie {
	if j == nil || u == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.jar.Cookies(u)
}

func (j *boundedCookieJar) StoreResponseCookies(u *url.URL, cookies []*http.Cookie) {
	if j == nil || u == nil || len(cookies) == 0 {
		return
	}
	reqHost := strings.ToLower(u.Hostname())
	now := time.Now()

	j.mu.Lock()
	defer j.mu.Unlock()

	accepted := make([]*http.Cookie, 0, len(cookies))
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		if len(c.Name)+len(c.Value) > maxProxyCookieLen {
			continue
		}
		dom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.Domain), "."))
		if dom == "" {
			dom = reqHost
		} else if dom != reqHost && !strings.HasSuffix(reqHost, "."+dom) {
			continue
		}
		ckPath := c.Path
		if ckPath == "" {
			ckPath = "/"
		}
		key := dom + "|" + ckPath + "|" + c.Name
		deleting := c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now))
		if deleting {
			delete(j.keys, key)
			accepted = append(accepted, c)
			continue
		}
		if _, exists := j.keys[key]; !exists && len(j.keys) >= j.maxKeys {
			continue
		}
		j.keys[key] = struct{}{}
		accepted = append(accepted, c)
	}
	if len(accepted) > 0 {
		j.jar.SetCookies(u, accepted)
	}
}

func newSafeReverseProxy(opts proxyOptions) (*safeProxy, error) {
	rawTarget := strings.TrimSpace(opts.Target)
	if rawTarget == "" || hasControlChar(rawTarget) {
		return nil, errors.New("proxy target 不能为空")
	}
	u, err := url.Parse(rawTarget)
	if err != nil {
		return nil, fmt.Errorf("无效的 proxy target: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("proxy target 仅支持 http:// 或 https://")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("proxy target 缺少主机名")
	}
	if u.User != nil {
		return nil, errors.New("proxy target 不允许包含凭据（userinfo）")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || strings.ContainsAny(rawTarget, "?#") {
		return nil, errors.New("proxy target 不允许包含 query 或 fragment")
	}

	host := u.Hostname()
	port, err := resolveURLPort(scheme, u.Port())
	if err != nil {
		return nil, err
	}

	if !opts.allowLoopbackForTest && isLocalhostName(host) {
		return nil, errors.New("禁止代理到回环地址 localhost")
	}
	if literal, perr := netip.ParseAddr(host); perr == nil {
		if err := validateProxyIP(literal, port, opts.allowLoopbackForTest); err != nil {
			return nil, err
		}
	} else if isHostAPIHostnameMatch(host, port) {
		return nil, errors.New("禁止代理到宿主 API 端口")
	}

	prefix, err := normalizeProxyPrefix(opts.Prefix)
	if err != nil {
		return nil, err
	}

	basePath := ""
	if u.Path != "" && u.Path != "/" {
		if isBlockedPathValue(u.Path) || (u.RawPath != "" && isBlockedPathValue(u.RawPath)) {
			return nil, errors.New("proxy target 路径被安全策略禁止")
		}
		cleaned := path.Clean("/" + strings.ReplaceAll(u.Path, "\\", "/"))
		if cleaned != "/" {
			basePath = strings.TrimRight(cleaned, "/")
		}
	}

	maxReq := opts.MaxReqBodyBytes
	if maxReq <= 0 {
		maxReq = defaultProxyMaxReqBytes
	} else if maxReq > maxProxyMaxReqBytes {
		maxReq = maxProxyMaxReqBytes
	}
	maxResp := opts.MaxRespBodyBytes
	if maxResp <= 0 {
		maxResp = defaultProxyMaxRespBytes
	} else if maxResp > maxProxyMaxRespBytes {
		maxResp = maxProxyMaxRespBytes
	}
	respTimeout := opts.ResponseTimeout
	if respTimeout <= 0 {
		respTimeout = defaultProxyTimeout
	} else if respTimeout > maxProxyTimeout {
		respTimeout = maxProxyTimeout
	}

	var jar *boundedCookieJar
	if opts.CookieJar {
		jar, err = newBoundedCookieJar(maxProxyJarCookies)
		if err != nil {
			return nil, err
		}
	}

	dialTimeout := min(respTimeout, 8*time.Second)
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}

	wsIdle := opts.wsIdleTimeout
	if wsIdle <= 0 {
		wsIdle = wsIdleTimeout
	}
	wsWrite := opts.wsWriteTimeout
	if wsWrite <= 0 {
		wsWrite = wsWriteTimeout
	}
	wsLife := opts.wsMaxLifetime
	if wsLife <= 0 {
		wsLife = wsMaxLifetime
	}

	targetAddrHost := net.JoinHostPort(host, strconv.Itoa(port))
	targetHeaderHost := formatProxyHostHeader(scheme, host, port)

	sp := &safeProxy{
		scheme:           scheme,
		targetHost:       host,
		targetPort:       port,
		targetURLHost:    targetAddrHost,
		targetHeaderHost: targetHeaderHost,
		targetAddrHost:   targetAddrHost,
		targetOrigin:     scheme + "://" + targetHeaderHost,
		targetBasePath:   basePath,
		prefix:           prefix,
		stripPrefix:      opts.StripPrefix,
		rewriteHost:      opts.RewriteHost,
		allowWS:          opts.WebSocket,
		wsIdle:           wsIdle,
		wsWrite:          wsWrite,
		wsMaxLife:        wsLife,
		maxReqBody:       maxReq,
		maxRespBody:      maxResp,
		respTimeout:      respTimeout,
		jar:              jar,
		wsConns:          make(map[*wsTrackedConn]struct{}),
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return safeProxyDialContext(ctx, dialer, network, addr, opts.allowLoopbackForTest)
		},
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: respTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.InsecureSkipVerify,
		},
	}
	sp.transport = transport

	bufPool := &proxyBufferPool{}
	errHandler := func(w http.ResponseWriter, _ *http.Request, err error) {
		if errors.Is(err, context.Canceled) {
			return
		}
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeJSONResp(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request_body_too_large"})
			return
		}
		if errors.Is(err, errProxyRespTooLarge) {
			writeJSONResp(w, http.StatusBadGateway, map[string]string{"error": "response_body_too_large"})
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeJSONResp(w, http.StatusGatewayTimeout, map[string]string{"error": "gateway_timeout"})
			return
		}
		writeJSONResp(w, http.StatusBadGateway, map[string]string{"error": "bad_gateway"})
	}

	sp.reverseProxy = &httputil.ReverseProxy{
		Transport:     transport,
		BufferPool:    bufPool,
		FlushInterval: -1,
		Rewrite:       sp.rewriteRequest,
		ModifyResponse: func(resp *http.Response) error {
			return sp.modifyResponse(resp)
		},
		ErrorHandler: errHandler,
	}

	if sp.allowWS {
		wsTr := &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, derr := safeProxyDialContext(ctx, dialer, network, addr, opts.allowLoopbackForTest)
				if derr != nil {
					return nil, derr
				}
				tracked, terr := sp.trackWSConn(conn, false)
				if terr != nil {
					return nil, terr
				}
				if info, ok := ctx.Value(proxyReqInfoCtxKey{}).(proxyReqInfo); ok && info.wsHook != nil {
					info.wsHook.attachUpstream(tracked)
				}
				return tracked, nil
			},
			TLSHandshakeTimeout:   min(wsHandshakeTimeout, 8*time.Second),
			ResponseHeaderTimeout: wsHandshakeTimeout,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: opts.InsecureSkipVerify,
			},
		}
		sp.wsTransport = wsTr
		sp.wsReverseProxy = &httputil.ReverseProxy{
			Transport:     wsTr,
			BufferPool:    bufPool,
			FlushInterval: -1,
			Rewrite:       sp.rewriteRequest,
			ModifyResponse: func(resp *http.Response) error {
				return sp.modifyResponse(resp)
			},
			ErrorHandler: errHandler,
		}
	}

	return sp, nil
}

func (p *safeProxy) Close() {
	if p == nil {
		return
	}
	p.wsMu.Lock()
	p.closed = true
	conns := make([]*wsTrackedConn, 0, len(p.wsConns))
	for c := range p.wsConns {
		conns = append(conns, c)
		delete(p.wsConns, c)
	}
	p.wsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
	if p.wsTransport != nil {
		p.wsTransport.CloseIdleConnections()
	}
}

func (p *safeProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isBlockedProxyPath(r) {
		writeJSONResp(w, http.StatusForbidden, map[string]string{"error": "forbidden_path"})
		return
	}
	if !hasPathPrefix(r.URL.Path, p.prefix) {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}

	upPath, upRawPath := p.computeUpstreamPath(r.URL.Path, r.URL.RawPath)
	if isBlockedPathValue(upPath) || (upRawPath != "" && isBlockedPathValue(upRawPath)) || p.isBlockedUpstreamRequestURI(r.RequestURI) {
		writeJSONResp(w, http.StatusForbidden, map[string]string{"error": "forbidden_path"})
		return
	}

	if hasUpgradeHeader(r) {
		if !isWebSocketUpgrade(r) {
			writeJSONResp(w, http.StatusForbidden, map[string]string{"error": "unsupported_upgrade"})
			return
		}
		if !p.allowWS {
			writeJSONResp(w, http.StatusForbidden, map[string]string{"error": "websocket_disabled"})
			return
		}
		select {
		case proxyWSSem <- struct{}{}:
		default:
			writeJSONResp(w, http.StatusServiceUnavailable, map[string]string{"error": "too_many_websockets"})
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(wsHandshakeTimeout + p.wsWrite))
		hook := &wsUpgradeHook{
			rw:        w,
			releaseFn: func() { <-proxyWSSem },
		}
		defer hook.releaseSem()
		defer hook.closeAll()
		ctx := context.WithValue(r.Context(), proxyReqInfoCtxKey{}, proxyReqInfo{
			upPath:    upPath,
			upRawPath: upRawPath,
			isWS:      true,
			wsHook:    hook,
		})
		wrappedW := &wsHijackResponseWriter{
			ResponseWriter: w,
			owner:          p,
			hook:           hook,
		}
		p.wsReverseProxy.ServeHTTP(wrappedW, r.WithContext(ctx))
		return
	}

	if r.ContentLength > p.maxReqBody {
		writeJSONResp(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request_body_too_large"})
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, p.maxReqBody)
	}

	ctx, cancel := context.WithTimeout(r.Context(), p.respTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, proxyReqInfoCtxKey{}, proxyReqInfo{
		upPath:    upPath,
		upRawPath: upRawPath,
	})
	p.reverseProxy.ServeHTTP(w, r.WithContext(ctx))
}

func (p *safeProxy) isBlockedUpstreamRequestURI(reqURI string) bool {
	if reqURI == "" || !p.stripPrefix || p.prefix == "/" {
		return false
	}
	uriPath := reqURI
	if idx := strings.IndexAny(uriPath, "?#"); idx >= 0 {
		uriPath = uriPath[:idx]
	}
	cur := uriPath
	for i := 0; i <= 3; i++ {
		if hasControlChar(cur) {
			return true
		}
		if hasPathPrefix(cur, p.prefix) {
			upPath, _ := p.computeUpstreamPath(cur, "")
			if isBlockedPathValue(upPath) {
				return true
			}
		}
		unesc, err := url.PathUnescape(cur)
		if err != nil {
			return true
		}
		if unesc == cur {
			break
		}
		cur = unesc
	}
	return false
}

func (p *safeProxy) computeUpstreamPath(reqPath, reqRawPath string) (string, string) {
	relPath := reqPath
	relRawPath := reqRawPath
	if relPath == "" {
		relPath = "/"
	}
	if p.stripPrefix && p.prefix != "/" {
		if relPath == p.prefix {
			relPath = "/"
		} else {
			relPath = strings.TrimPrefix(relPath, p.prefix)
			if !strings.HasPrefix(relPath, "/") {
				relPath = "/" + relPath
			}
		}
		if relRawPath != "" {
			if relRawPath == p.prefix {
				relRawPath = "/"
			} else if strings.HasPrefix(relRawPath, p.prefix+"/") {
				relRawPath = strings.TrimPrefix(relRawPath, p.prefix)
			} else {
				// Decoded path matched prefix via escaping; drop RawPath so upstream receives clean upPath.
				relRawPath = ""
			}
		}
	}

	upPath := joinProxyPath(p.targetBasePath, relPath)
	upRawPath := ""
	if relRawPath != "" {
		upRawPath = joinProxyPath(p.targetBasePath, relRawPath)
		if upRawPath == upPath {
			upRawPath = ""
		}
	}
	return upPath, upRawPath
}

func (p *safeProxy) rewriteRequest(pr *httputil.ProxyRequest) {
	info, _ := pr.In.Context().Value(proxyReqInfoCtxKey{}).(proxyReqInfo)
	upPath := info.upPath
	if upPath == "" {
		upPath = "/"
	}

	pr.Out.URL.Scheme = p.scheme
	pr.Out.URL.Host = p.targetURLHost
	pr.Out.URL.Path = upPath
	pr.Out.URL.RawPath = info.upRawPath

	// Always strip inbound browser cookies and CSRF tokens so host sessions never leak upstream.
	for k := range pr.Out.Header {
		if strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "X-CSRF-Token") {
			delete(pr.Out.Header, k)
		}
	}
	if p.jar != nil {
		for _, c := range p.jar.Cookies(pr.Out.URL) {
			pr.Out.AddCookie(c)
		}
	}

	if _, ok := pr.Out.Header["User-Agent"]; !ok {
		pr.Out.Header.Set("User-Agent", "")
	}

	if p.rewriteHost {
		pr.Out.Host = p.targetHeaderHost
		if pr.Out.Header.Get("Origin") != "" {
			pr.Out.Header.Set("Origin", p.targetOrigin)
		}
		if ref := pr.Out.Header.Get("Referer"); ref != "" {
			if ru, err := url.Parse(ref); err == nil {
				ru.Scheme = p.scheme
				ru.Host = p.targetHeaderHost
				if p.stripPrefix && p.prefix != "/" && hasPathPrefix(ru.Path, p.prefix) {
					stripped := strings.TrimPrefix(ru.Path, p.prefix)
					if stripped == "" {
						stripped = "/"
					}
					ru.Path = joinProxyPath(p.targetBasePath, stripped)
					ru.RawPath = ""
				}
				pr.Out.Header.Set("Referer", ru.String())
			} else {
				pr.Out.Header.Set("Referer", p.targetOrigin+"/")
			}
		}
	} else {
		pr.Out.Host = pr.In.Host
		if pr.Out.Header.Get("X-Forwarded-Host") == "" && pr.In.Host != "" {
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
		}
		if pr.Out.Header.Get("X-Forwarded-Proto") == "" {
			proto := "http"
			if pr.In.TLS != nil {
				proto = "https"
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
		}
	}
}

func (p *safeProxy) modifyResponse(resp *http.Response) error {
	// Capture upstream cookies only into the isolated in-memory jar, then always strip Set-Cookie.
	if p.jar != nil && resp.Request != nil && resp.Request.URL != nil {
		if cookies := resp.Cookies(); len(cookies) > 0 {
			p.jar.StoreResponseCookies(resp.Request.URL, cookies)
		}
	}
	resp.Header.Del("Set-Cookie")

	info, _ := resp.Request.Context().Value(proxyReqInfoCtxKey{}).(proxyReqInfo)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if !p.allowWS || !info.isWS || !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			return errors.New("unexpected protocol upgrade")
		}
		if info.wsHook != nil {
			info.wsHook.promote()
		}
		return nil
	}
	if info.isWS && info.wsHook != nil {
		// Upstream rejected upgrade (non-101): immediately release the WS slot
		// and enforce a finite downstream write deadline so a stalled client
		// reading a large non-101 HTTP body cannot starve WebSocket capacity.
		info.wsHook.releaseSem()
		info.wsHook.setNonUpgradeWriteDeadline(p.wsWrite)
	}

	if p.rewriteHost {
		if loc := resp.Header.Get("Location"); loc != "" {
			if rewritten, ok := p.rewriteLocationHeader(loc); ok {
				resp.Header.Set("Location", rewritten)
			}
		}
	}

	if resp.Header.Get("Cache-Control") == "" {
		resp.Header.Set("Cache-Control", "no-store")
	}
	if resp.Header.Get("X-Content-Type-Options") == "" {
		resp.Header.Set("X-Content-Type-Options", "nosniff")
	}

	if resp.Body != nil {
		if resp.ContentLength > p.maxRespBody {
			_ = resp.Body.Close()
			return errProxyRespTooLarge
		}
		resp.Body = &strictLimitReadCloser{
			rc:        resp.Body,
			remaining: p.maxRespBody,
		}
	}
	return nil
}

func (p *safeProxy) rewriteLocationHeader(loc string) (string, bool) {
	lu, err := url.Parse(loc)
	if err != nil {
		return "", false
	}
	sameTarget := false
	if lu.Host != "" {
		sameScheme := lu.Scheme == "" || strings.EqualFold(lu.Scheme, p.scheme)
		sameHost := strings.EqualFold(lu.Host, p.targetHeaderHost) || strings.EqualFold(lu.Host, p.targetAddrHost)
		if !sameScheme || !sameHost {
			return "", false
		}
		lu.Scheme = ""
		lu.Host = ""
		sameTarget = true
	} else if lu.Scheme == "" && strings.HasPrefix(lu.Path, "/") && p.prefix != "/" {
		sameTarget = true
	}
	if !sameTarget {
		return "", false
	}
	if lu.Path == "" {
		lu.Path = "/"
	}
	if p.prefix != "/" {
		if p.stripPrefix {
			relPath := lu.Path
			if p.targetBasePath != "" && hasPathPrefix(relPath, p.targetBasePath) {
				relPath = strings.TrimPrefix(relPath, p.targetBasePath)
				if relPath == "" {
					relPath = "/"
				}
			}
			lu.Path = joinProxyPath(p.prefix, relPath)
			lu.RawPath = ""
		} else if !hasPathPrefix(lu.Path, p.prefix) {
			lu.Path = joinProxyPath(p.prefix, lu.Path)
			lu.RawPath = ""
		}
	}
	return lu.String(), true
}

type strictLimitReadCloser struct {
	rc        io.ReadCloser
	remaining int64
	exceeded  bool
}

func (l *strictLimitReadCloser) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, errProxyRespTooLarge
	}
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.rc.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, errProxyRespTooLarge
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.rc.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func (l *strictLimitReadCloser) Close() error {
	return l.rc.Close()
}

func safeProxyDialContext(ctx context.Context, dialer *net.Dialer, network, addr string, allowLoopbackForTest bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("无效的目标端口")
	}
	if !allowLoopbackForTest && isLocalhostName(host) {
		return nil, errors.New("禁止代理到回环地址 localhost")
	}
	var addrs []netip.Addr
	if literal, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{literal}
	} else {
		resolved, rerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if (rerr != nil || len(resolved) == 0) && ctx.Err() == nil {
			if fb := netFallbackResolver(); fb != nil {
				if fbResolved, fbErr := fb.LookupNetIP(ctx, "ip", host); fbErr == nil && len(fbResolved) > 0 {
					resolved = fbResolved
					rerr = nil
				}
			}
		}
		if rerr != nil {
			return nil, rerr
		}
		if len(resolved) == 0 {
			return nil, errors.New("目标域名未解析到可用 IP")
		}
		addrs = resolved
	}
	// Validate every candidate IP before dialing any of them to prevent DNS rebinding bypass.
	for _, ip := range addrs {
		if err := validateProxyIP(ip, port, allowLoopbackForTest); err != nil {
			return nil, err
		}
	}
	var lastErr error
	for _, ip := range addrs {
		target := net.JoinHostPort(ip.Unmap().String(), portStr)
		conn, derr := dialer.DialContext(ctx, network, target)
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

func validateProxyIP(ip netip.Addr, port int, allowLoopbackForTest bool) error {
	if !ip.IsValid() || ip.Zone() != "" {
		return errors.New("无效的目标 IP 地址")
	}
	if port < 1 || port > 65535 {
		return errors.New("无效的目标端口")
	}
	ip = ip.Unmap()

	// Always block dialing $RPKG_HOST_API even when loopback testing is enabled.
	if isHostAPITarget(ip, port) {
		return errors.New("禁止代理到宿主 API 地址")
	}

	if allowLoopbackForTest && ip.IsLoopback() {
		return nil
	}

	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("禁止代理到受限地址 %s", ip)
	}
	allowed := false
	for _, prefix := range allowedProxyPrefixes {
		if prefix.Contains(ip) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("禁止代理到公网或非私有地址 %s", ip)
	}

	if port == proxyAdminPort && isLocalRouterIP(ip) {
		return fmt.Errorf("禁止代理到路由器管理端口 %s:%d", ip, port)
	}
	return nil
}

type hostAPIEndpoint struct {
	host    string
	addr    netip.Addr
	hasAddr bool
	port    int
}

func parseHostAPIEndpoints() []hostAPIEndpoint {
	var out []hostAPIEndpoint
	for _, envKey := range []string{"RPKG_HOST_API", "RPKG_NOTIFY_URL"} {
		raw := strings.TrimSpace(os.Getenv(envKey))
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		p, err := resolveURLPort(strings.ToLower(u.Scheme), u.Port())
		if err != nil {
			continue
		}
		h := u.Hostname()
		if a, perr := netip.ParseAddr(h); perr == nil {
			out = append(out, hostAPIEndpoint{host: h, addr: a.Unmap(), hasAddr: true, port: p})
		} else {
			out = append(out, hostAPIEndpoint{host: h, port: p})
		}
	}
	return out
}

func isHostAPITarget(ip netip.Addr, port int) bool {
	uip := ip.Unmap()
	for _, ep := range parseHostAPIEndpoints() {
		if port != ep.port {
			continue
		}
		if ep.hasAddr {
			if ep.addr == uip {
				return true
			}
		} else if isLocalhostName(ep.host) && uip.IsLoopback() {
			return true
		}
	}
	return false
}

func isHostAPIHostnameMatch(host string, port int) bool {
	for _, ep := range parseHostAPIEndpoints() {
		if port == ep.port && strings.EqualFold(host, ep.host) {
			return true
		}
	}
	return false
}

func isLocalRouterIP(ip netip.Addr) bool {
	target := ip.Unmap()
	if lanRaw := strings.TrimSpace(os.Getenv("RPKG_LAN_IP")); lanRaw != "" {
		if lanIP, err := netip.ParseAddr(lanRaw); err == nil && lanIP.Unmap() == target {
			return true
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, perr := netip.ParsePrefix(a.String()); perr == nil {
				if p.Addr().Unmap() == target {
					return true
				}
				continue
			}
			if addr, aerr := netip.ParseAddr(a.String()); aerr == nil && addr.Unmap() == target {
				return true
			}
		}
	}
	return false
}

func isLocalhostName(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func resolveURLPort(scheme, portStr string) (int, error) {
	if portStr == "" {
		if scheme == "https" {
			return 443, nil
		}
		return 80, nil
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("无效的目标端口 %q", portStr)
	}
	return p, nil
}

func formatProxyHostHeader(scheme, host string, port int) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func normalizeProxyPrefix(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "/", nil
	}
	if hasControlChar(p) || strings.ContainsAny(p, "?#\\") {
		return "", errors.New("无效的 proxy prefix")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if cleaned == "/" {
		return "/", nil
	}
	return strings.TrimRight(cleaned, "/"), nil
}

func hasPathPrefix(reqPath, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
}

func joinProxyPath(base, rel string) string {
	if rel == "" {
		rel = "/"
	}
	if !strings.HasPrefix(rel, "/") {
		rel = "/" + rel
	}
	if base == "" || base == "/" {
		return rel
	}
	return strings.TrimRight(base, "/") + rel
}

func isBlockedProxyPath(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if isBlockedPathValue(r.URL.Path) {
		return true
	}
	if r.URL.RawPath != "" && isBlockedPathValue(r.URL.RawPath) {
		return true
	}
	if r.RequestURI != "" {
		uriPath := r.RequestURI
		if idx := strings.IndexAny(uriPath, "?#"); idx >= 0 {
			uriPath = uriPath[:idx]
		}
		if isBlockedPathValue(uriPath) {
			return true
		}
	}
	return false
}

func isBlockedPathValue(raw string) bool {
	cur := raw
	for i := 0; i <= 3; i++ {
		if hasControlChar(cur) {
			return true
		}
		norm := strings.ReplaceAll(cur, "\\", "/")
		cleaned := strings.ToLower(path.Clean("/" + norm))
		if cleaned == "/api/v1/mcp" ||
			strings.HasPrefix(cleaned, "/api/v1/mcp/") ||
			cleaned == "/api/v1/ha" ||
			strings.HasPrefix(cleaned, "/api/v1/ha/") {
			return true
		}
		unesc, err := url.PathUnescape(cur)
		if err != nil {
			return true
		}
		if unesc == cur {
			break
		}
		cur = unesc
	}
	return false
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
