package applet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	lua "github.com/yuin/gopher-lua"
)

const (
	defaultLuaMaxReqBody       = 512 << 10
	maxLuaMaxReqBody           = 2 << 20
	maxLuaAdminProxies         = 8
	maxLuaUploadRoutes         = 8
	maxUploadDataBytes   int64 = 8 << 20
	defUploadDataBytes   int64 = 4 << 20
	maxUploadUSBBytes    int64 = 512 << 20
	defUploadUSBBytes    int64 = 128 << 20
	maxUploadTmpfsBytes  int64 = 16 << 20
	defUploadTmpfsBytes  int64 = 8 << 20
	streamTransferTTL          = 10 * time.Minute
)

func (e *luaEngine) newLuaHTTPModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("fetch", L.NewFunction(e.luaHTTPFetch))
	mod.RawSetString("serve_admin", L.NewFunction(e.luaServeAdmin))
	mod.RawSetString("serve_lan", L.NewFunction(e.luaServeLAN))
	mod.RawSetString("set_proxy", L.NewFunction(e.luaHTTPSetProxy))
	mod.RawSetString("sse_publish", L.NewFunction(e.luaHTTPSSEPublish))
	mod.RawSetString("sse_clients", L.NewFunction(e.luaHTTPSSEClients))
	return mod
}

func (e *luaEngine) luaHTTPFetch(L *lua.LState) int {
	req := fetchRequest{
		Method:          http.MethodGet,
		Timeout:         defaultFetchTimeout,
		MaxBytes:        defaultFetchMaxBytes,
		FollowRedirects: true,
	}
	first := L.CheckAny(1)
	switch v := first.(type) {
	case lua.LString:
		req.URL = string(v)
	case *lua.LTable:
		req.URL = luaTableString(v, "url")
		if m := luaTableString(v, "method"); m != "" {
			req.Method = m
		}
		if b := v.RawGetString("body"); b != lua.LNil {
			if tbl, ok := b.(*lua.LTable); ok {
				goVal, err := luaToGo(tbl, 0)
				if err != nil {
					L.Push(lua.LNil)
					L.Push(lua.LString(err.Error()))
					return 2
				}
				raw, err := json.Marshal(goVal)
				if err != nil {
					L.Push(lua.LNil)
					L.Push(lua.LString(err.Error()))
					return 2
				}
				req.Body = raw
				if req.Headers == nil {
					req.Headers = map[string]string{}
				}
				req.Headers["Content-Type"] = "application/json"
			} else {
				req.Body = []byte(b.String())
			}
		}
		if ht, ok := v.RawGetString("headers").(*lua.LTable); ok {
			if req.Headers == nil {
				req.Headers = map[string]string{}
			}
			ht.ForEach(func(k, val lua.LValue) {
				req.Headers[k.String()] = val.String()
			})
		}
		if ms, ok := v.RawGetString("timeout_ms").(lua.LNumber); ok && ms > 0 {
			req.Timeout = time.Duration(ms) * time.Millisecond
		}
		if mb, ok := v.RawGetString("max_bytes").(lua.LNumber); ok && mb > 0 {
			req.MaxBytes = int64(mb)
		}
		if fr, ok := v.RawGetString("follow_redirects").(lua.LBool); ok {
			req.FollowRedirects = bool(fr)
		}
	default:
		L.ArgError(1, "expected URL string or options table")
		return 0
	}

	callCtx := L.Context()
	if callCtx == nil {
		callCtx = e.ctx
	}
	resp, err := doFetchWithTransport(callCtx, e.fetchTransport, req)
	if err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(err.Error()))
		return 2
	}
	out := L.NewTable()
	out.RawSetString("status", lua.LNumber(resp.Status))
	out.RawSetString("body", lua.LString(string(resp.Body)))
	out.RawSetString("headers", goToLua(L, resp.Headers))
	L.Push(out)
	return 1
}

func (e *luaEngine) parseProxyOptions(prefix string, tbl *lua.LTable) (proxyOptions, error) {
	opts := proxyOptions{
		Target:               luaTableString(tbl, "target"),
		Prefix:               prefix,
		StripPrefix:          false,
		RewriteHost:          true,
		CookieJar:            false,
		InsecureSkipVerify:   false,
		MaxReqBodyBytes:      defaultProxyMaxReqBytes,
		MaxRespBodyBytes:     defaultProxyMaxRespBytes,
		ResponseTimeout:      defaultProxyTimeout,
		allowLoopbackForTest: e.opts.allowLoopbackProxyForTest,
	}
	if v, ok := tbl.RawGetString("strip_prefix").(lua.LBool); ok {
		opts.StripPrefix = bool(v)
	}
	if v, ok := tbl.RawGetString("rewrite_host").(lua.LBool); ok {
		opts.RewriteHost = bool(v)
	}
	if v, ok := tbl.RawGetString("cookie_jar").(lua.LBool); ok {
		opts.CookieJar = bool(v)
	}
	if v, ok := tbl.RawGetString("websocket").(lua.LBool); ok {
		opts.WebSocket = bool(v)
	}
	if v, ok := tbl.RawGetString("insecure_tls").(lua.LBool); ok {
		opts.InsecureSkipVerify = bool(v)
	}
	if v, ok := tbl.RawGetString("max_req_bytes").(lua.LNumber); ok && v > 0 {
		opts.MaxReqBodyBytes = int64(v)
	}
	if v, ok := tbl.RawGetString("max_resp_bytes").(lua.LNumber); ok && v > 0 {
		opts.MaxRespBodyBytes = int64(v)
	}
	if v, ok := tbl.RawGetString("timeout_ms").(lua.LNumber); ok && v > 0 {
		opts.ResponseTimeout = time.Duration(v) * time.Millisecond
	}
	return opts, nil
}

func (e *luaEngine) mountAdminProxy(prefix string, optsTbl *lua.LTable) error {
	normPrefix, err := normalizeProxyPrefix(prefix)
	if err != nil {
		return err
	}
	if normPrefix == "/health" {
		return errors.New("禁止占用 /health 作为反向代理前缀")
	}
	if optsTbl == nil {
		e.proxiesMu.Lock()
		old := e.adminProxies[normPrefix]
		delete(e.adminProxies, normPrefix)
		e.proxiesMu.Unlock()
		if old != nil {
			old.Close()
		}
		return nil
	}
	opts, err := e.parseProxyOptions(normPrefix, optsTbl)
	if err != nil {
		return err
	}
	sp, err := newSafeReverseProxy(opts)
	if err != nil {
		return err
	}
	e.proxiesMu.Lock()
	old, exists := e.adminProxies[normPrefix]
	if !exists && len(e.adminProxies) >= maxLuaAdminProxies {
		e.proxiesMu.Unlock()
		sp.Close()
		return fmt.Errorf("反向代理挂载数量超过上限（%d）", maxLuaAdminProxies)
	}
	e.adminProxies[normPrefix] = sp
	e.proxiesMu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

func (e *luaEngine) matchAdminProxy(reqPath string, rootOnly bool) *safeProxy {
	e.proxiesMu.RLock()
	defer e.proxiesMu.RUnlock()
	if rootOnly {
		return e.adminProxies["/"]
	}
	var best *safeProxy
	bestLen := 0
	for prefix, sp := range e.adminProxies {
		if prefix == "/" {
			continue
		}
		if hasPathPrefix(reqPath, prefix) && len(prefix) > bestLen {
			best = sp
			bestLen = len(prefix)
		}
	}
	return best
}

func (e *luaEngine) luaHTTPSetProxy(L *lua.LState) int {
	prefix := L.CheckString(1)
	second := L.Get(2)
	var optsTbl *lua.LTable
	if second != lua.LNil {
		tbl, ok := second.(*lua.LTable)
		if !ok {
			L.ArgError(2, "expected proxy options table or nil")
			return 0
		}
		optsTbl = tbl
	}
	if err := e.mountAdminProxy(prefix, optsTbl); err != nil {
		L.Push(lua.LBool(false))
		L.Push(lua.LString(err.Error()))
		return 2
	}
	L.Push(lua.LBool(true))
	return 1
}

func parseUploadRoutes(tbl *lua.LTable) ([]*luaUploadSpec, error) {
	n := tbl.Len()
	if n == 0 {
		return nil, nil
	}
	if n > maxLuaUploadRoutes {
		return nil, fmt.Errorf("上传路由数量超过上限（%d）", maxLuaUploadRoutes)
	}
	out := make([]*luaUploadSpec, 0, n)
	for i := 1; i <= n; i++ {
		entry, ok := tbl.RawGetInt(i).(*lua.LTable)
		if !ok {
			return nil, fmt.Errorf("uploads[%d] 必须是 table", i)
		}
		p := strings.TrimSpace(luaTableString(entry, "path"))
		if p == "" || !strings.HasPrefix(p, "/") || hasControlChar(p) || p == "/health" {
			return nil, fmt.Errorf("uploads[%d].path 无效: %q", i, p)
		}
		p = path.Clean(p)
		target := strings.ToLower(strings.TrimSpace(luaTableString(entry, "target")))
		if target == "" {
			target = "data"
		}
		var defMax, hardMax int64
		switch target {
		case "data":
			defMax, hardMax = defUploadDataBytes, maxUploadDataBytes
		case "usb":
			defMax, hardMax = defUploadUSBBytes, maxUploadUSBBytes
		case "runtime":
			defMax, hardMax = defUploadTmpfsBytes, maxUploadTmpfsBytes
		default:
			return nil, fmt.Errorf("uploads[%d].target 仅支持 data / usb / runtime", i)
		}
		dir := strings.TrimSpace(luaTableString(entry, "dir"))
		if dir == "" || dir == "." {
			dir = "."
		} else {
			cleanDir, err := cleanRelPath(dir)
			if err != nil {
				return nil, fmt.Errorf("uploads[%d].dir 无效: %w", i, err)
			}
			dir = cleanDir
		}
		field := strings.TrimSpace(luaTableString(entry, "field"))
		if field == "" {
			field = "file"
		}
		maxB := defMax
		if mb, ok := entry.RawGetString("max_bytes").(lua.LNumber); ok && mb > 0 {
			maxB = min(int64(mb), hardMax)
		}
		out = append(out, &luaUploadSpec{
			path:     p,
			target:   target,
			dir:      dir,
			field:    field,
			maxBytes: maxB,
		})
	}
	return out, nil
}

func (e *luaEngine) parseServerSpec(L *lua.LState, argIdx int, kind string, port int) *luaServerSpec {
	spec := &luaServerSpec{
		kind:         kind,
		port:         port,
		maxBodyBytes: defaultLuaMaxReqBody,
	}
	v := L.CheckAny(argIdx)
	switch x := v.(type) {
	case *lua.LFunction:
		spec.handler = x
	case *lua.LTable:
		spec.webDir = luaTableString(x, "web_dir")
		if fn, ok := x.RawGetString("handler").(*lua.LFunction); ok {
			spec.handler = fn
		}
		if ch, ok := x.RawGetString("custom_health").(lua.LBool); ok {
			spec.customHealth = bool(ch)
		}
		if mb, ok := x.RawGetString("max_body_bytes").(lua.LNumber); ok && mb > 0 {
			spec.maxBodyBytes = min(int64(mb), maxLuaMaxReqBody)
		}
		if pt, ok := x.RawGetString("proxies").(*lua.LTable); ok {
			if kind != "admin" {
				L.RaiseError("proxies 仅允许挂载在 serve_admin 上（需经宿主鉴权）")
				return nil
			}
			var mountErr error
			pt.ForEach(func(k, val lua.LValue) {
				if mountErr != nil {
					return
				}
				optsTbl, ok := val.(*lua.LTable)
				if !ok {
					mountErr = fmt.Errorf("proxies[%q] 必须是选项表", k.String())
					return
				}
				if err := e.mountAdminProxy(k.String(), optsTbl); err != nil {
					mountErr = err
				}
			})
			if mountErr != nil {
				L.RaiseError("挂载反向代理失败: %v", mountErr)
				return nil
			}
		}
		if ut, ok := x.RawGetString("uploads").(*lua.LTable); ok {
			routes, err := parseUploadRoutes(ut)
			if err != nil {
				L.RaiseError("配置上传路由失败: %v", err)
				return nil
			}
			spec.uploads = routes
		}
		if ssePath := luaTableString(x, "sse"); ssePath != "" {
			if kind != "admin" {
				L.RaiseError("sse 仅允许挂载在 serve_admin 上")
				return nil
			}
			hub, err := newSSEHub(ssePath)
			if err != nil {
				L.RaiseError("配置 sse 路由失败: %v", err)
				return nil
			}
			e.adminSSE = hub
		}
	default:
		L.ArgError(argIdx, "expected handler function or options table")
		return nil
	}
	return spec
}

func (e *luaEngine) luaServeAdmin(L *lua.LState) int {
	if e.started.Load() {
		L.RaiseError("serve_admin 必须在脚本顶层初始化阶段调用")
		return 0
	}
	for _, s := range e.servers {
		if s.kind == "admin" {
			L.RaiseError("serve_admin 不能重复注册")
			return 0
		}
	}
	spec := e.parseServerSpec(L, 1, "admin", 0)
	if spec != nil {
		if spec.webDir == "" {
			if st, err := os.Stat(filepath.Join(e.pkgDirAbs, "web")); err == nil && st.IsDir() {
				spec.webDir = "web"
			}
		}
		e.servers = append(e.servers, spec)
	}
	return 0
}

func (e *luaEngine) luaServeLAN(L *lua.LState) int {
	if e.started.Load() {
		L.RaiseError("serve_lan 必须在脚本顶层初始化阶段调用")
		return 0
	}
	port := L.CheckInt(1)
	if port < 1024 || port > 65535 {
		L.ArgError(1, "LAN 端口范围必须为 1024–65535")
		return 0
	}
	spec := e.parseServerSpec(L, 2, "lan", port)
	if spec != nil {
		e.servers = append(e.servers, spec)
	}
	return 0
}

func (e *luaEngine) startServers() error {
	for _, spec := range e.servers {
		if err := e.startOneServer(spec); err != nil {
			return err
		}
	}
	return nil
}

func (e *luaEngine) startOneServer(spec *luaServerSpec) error {
	var (
		ln        net.Listener
		desc      string
		lanSub    netip.Prefix
		checkSub  bool
		extraStop func()
		err       error
	)
	if spec.kind == "admin" {
		ln, desc, err = listenAdminEndpoint(e.opts.AdminSock, e.opts.AdminPort)
		if err != nil {
			return fmt.Errorf("serve_admin 启动失败: %w", err)
		}
		if e.opts.AdminSock != "" {
			sock := e.opts.AdminSock
			extraStop = func() { _ = os.Remove(sock) }
		}
	} else {
		ip, perr := netip.ParseAddr(strings.TrimSpace(e.opts.LANIP))
		if perr != nil {
			return errors.New("serve_lan 需要有效的 RPKG_LAN_IP")
		}
		lanSub, err = lanPrefix(ip)
		if err != nil {
			return fmt.Errorf("serve_lan: %w", err)
		}
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(spec.port))
		ln, err = net.Listen("tcp4", addr)
		if err != nil {
			return fmt.Errorf("serve_lan 无法监听 %s: %w", addr, err)
		}
		desc = "http://" + ln.Addr().String()
		checkSub = true
	}

	var (
		staticRoot *os.Root
		staticSrv  http.Handler
	)
	if spec.webDir != "" {
		cleanWeb, cerr := cleanRelPath(spec.webDir)
		if cerr != nil {
			_ = ln.Close()
			if extraStop != nil {
				extraStop()
			}
			return fmt.Errorf("无效的 web_dir %q: %w", spec.webDir, cerr)
		}
		pkgRoot, rerr := os.OpenRoot(e.pkgDirAbs)
		if rerr != nil {
			_ = ln.Close()
			if extraStop != nil {
				extraStop()
			}
			return rerr
		}
		subRoot, serr := pkgRoot.OpenRoot(cleanWeb)
		_ = pkgRoot.Close()
		if serr != nil {
			_ = ln.Close()
			if extraStop != nil {
				extraStop()
			}
			return fmt.Errorf("无法打开静态目录 %q: %w", cleanWeb, serr)
		}
		staticRoot = subRoot
		staticSrv = http.FileServer(http.FS(staticRoot.FS()))
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if checkSub {
			clientAP, perr := netip.ParseAddrPort(r.RemoteAddr)
			if perr != nil || !lanSub.Contains(clientAP.Addr().Unmap()) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				http.Error(w, "仅限局域网同网段访问", http.StatusForbidden)
				return
			}
		}
		if spec.kind == "admin" && !spec.customHealth && r.Method == http.MethodGet && r.URL.Path == "/health" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if spec.kind == "admin" {
			if sp := e.matchAdminProxy(r.URL.Path, false); sp != nil {
				if !isWebSocketUpgrade(r) {
					rc := http.NewResponseController(w)
					_ = rc.SetWriteDeadline(time.Now().Add(sp.respTimeout + 5*time.Second))
				}
				sp.ServeHTTP(w, r)
				return
			}
			if e.adminSSE != nil && path.Clean(r.URL.Path) == e.adminSSE.path {
				e.adminSSE.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if staticRoot != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			if tryServeStatic(staticRoot, staticSrv, w, r) {
				return
			}
		}
		if spec.kind == "admin" {
			if sp := e.matchAdminProxy(r.URL.Path, true); sp != nil {
				if !isWebSocketUpgrade(r) {
					rc := http.NewResponseController(w)
					_ = rc.SetWriteDeadline(time.Now().Add(sp.respTimeout + 5*time.Second))
				}
				sp.ServeHTTP(w, r)
				return
			}
		}
		if len(spec.uploads) > 0 && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
			if us := matchUploadRoute(spec.uploads, r.URL.Path); us != nil {
				e.dispatchStreamingUpload(spec, us, w, r)
				return
			}
		}
		if spec.handler == nil {
			http.NotFound(w, r)
			return
		}
		e.dispatchLuaHTTP(spec, w, r, nil, nil)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}

	e.httpSrvsMu.Lock()
	e.httpSrvs = append(e.httpSrvs, srv)
	e.closers = append(e.closers, func() {
		_ = ln.Close()
		if staticRoot != nil {
			_ = staticRoot.Close()
		}
		if extraStop != nil {
			extraStop()
		}
	})
	e.httpSrvsMu.Unlock()

	e.runningWG.Add(1)
	go func() {
		defer e.runningWG.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[lua] %s server stopped: %v", spec.kind, err)
			e.cancel()
		}
	}()
	log.Printf("[lua] %s listening on %s", spec.kind, desc)
	return nil
}

func tryServeStatic(root *os.Root, srv http.Handler, w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	if p == "/" || p == "" {
		if st, err := root.Stat("index.html"); err == nil && st.Mode().IsRegular() {
			srv.ServeHTTP(w, r)
			return true
		}
		return false
	}
	rel := strings.TrimPrefix(p, "/")
	clean, err := cleanRelPath(rel)
	if err != nil {
		return false
	}
	if st, err := root.Stat(clean); err == nil && st.Mode().IsRegular() {
		srv.ServeHTTP(w, r)
		return true
	}
	return false
}

type luaHTTPResp struct {
	status       int
	headers      map[string]string
	body         []byte
	fileScope    string // "data" | "usb" | "runtime" | "pkg"
	fileRel      string
	downloadName string
	errMsg       string
}

func matchUploadRoute(routes []*luaUploadSpec, reqPath string) *luaUploadSpec {
	cleaned := path.Clean(reqPath)
	for _, u := range routes {
		if u.path == cleaned {
			return u
		}
	}
	return nil
}

func sanitizeUploadFilename(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		// Handle both Unix and Windows client paths.
		if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
			raw = raw[i+1:]
		}
	}
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' || r == '"' || r == '*' || r == '?' || r == '<' || r == '>' || r == '|' {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > 80 {
			break
		}
		b.WriteRune(r)
	}
	clean := strings.Trim(b.String(), ". ")
	if clean == "" || clean == "." || clean == ".." {
		return "upload.bin"
	}
	return clean
}

func (e *luaEngine) resolveScopedDir(scope string) (string, uint64, error) {
	switch scope {
	case "data":
		if e.dataDir == "" {
			return "", 0, errors.New("插件数据目录不可用")
		}
		return e.dataDir, 0, nil
	case "usb":
		if e.usbDataDir == "" {
			return "", 0, errors.New("USB 数据目录不可用（未绑定或未分配 RPKG_USB_DATA_DIR）")
		}
		return e.usbDataDir, usbStorageReserve, nil
	case "runtime":
		if e.runtimeDir == "" {
			return "", 0, errors.New("临时运行目录不可用（未配置 RPKG_RUNTIME_DIR）")
		}
		return e.runtimeDir, tmpfsRuntimeReserve, nil
	case "pkg":
		if e.pkgDirAbs == "" {
			return "", 0, errors.New("插件包目录不可用")
		}
		return e.pkgDirAbs, 0, nil
	default:
		return "", 0, fmt.Errorf("未知目录作用域 %q", scope)
	}
}

func (e *luaEngine) dispatchStreamingUpload(spec *luaServerSpec, us *luaUploadSpec, w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	setShortWrite := func() {
		_ = rc.SetWriteDeadline(time.Now().Add(20 * time.Second))
	}
	baseDir, reserve, err := e.resolveScopedDir(us.target)
	if err != nil {
		setShortWrite()
		writeJSONResp(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	_ = rc.SetReadDeadline(time.Now().Add(streamTransferTTL))
	_ = rc.SetWriteDeadline(time.Now().Add(streamTransferTTL))

	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	prefix := time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(rnd[:])

	var (
		origName    string
		contentType string
		savedRel    string
		written     int64
		sumHex      string
		formFields  = map[string]string{}
	)
	cleanupSaved := func() {
		if savedRel != "" {
			_ = removeScopedFile(baseDir, savedRel)
			savedRel = ""
		}
	}

	ct := r.Header.Get("Content-Type")
	mediaType, _, _ := mime.ParseMediaType(ct)
	if mediaType == "multipart/form-data" {
		mr, merr := r.MultipartReader()
		if merr != nil {
			setShortWrite()
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "无效的 multipart 表单请求"})
			return
		}
		foundFile := false
		parts := 0
		for {
			part, perr := mr.NextPart()
			if errors.Is(perr, io.EOF) {
				break
			}
			if perr != nil {
				cleanupSaved()
				setShortWrite()
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "读取 multipart 上传流失败"})
				return
			}
			parts++
			if parts > 32 {
				_ = part.Close()
				cleanupSaved()
				setShortWrite()
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "multipart 表单字段数量超过上限"})
				return
			}
			pName := part.FormName()
			fName := part.FileName()
			if !foundFile && (pName == us.field || (us.field == "*" && fName != "")) {
				foundFile = true
				origName = sanitizeUploadFilename(fName)
				contentType = strings.TrimSpace(part.Header.Get("Content-Type"))
				relName := prefix + "-" + origName
				if us.dir != "" && us.dir != "." {
					savedRel = path.Join(us.dir, relName)
				} else {
					savedRel = relName
				}
				written, sumHex, err = streamScopedFileAtomic(baseDir, savedRel, part, -1, us.maxBytes, reserve)
				_ = part.Close()
				if err != nil {
					savedRel = ""
					setShortWrite()
					writeUploadError(w, err)
					return
				}
				continue
			}
			if len(formFields) < 16 && pName != "" && fName == "" {
				val, rerr := io.ReadAll(io.LimitReader(part, 4096))
				if rerr == nil {
					formFields[pName] = string(val)
				}
			}
			_ = part.Close()
		}
		if !foundFile {
			setShortWrite()
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("缺少上传文件字段 %q", us.field)})
			return
		}
	} else {
		rawName := r.URL.Query().Get("filename")
		if rawName == "" {
			rawName = r.Header.Get("X-Filename")
		}
		origName = sanitizeUploadFilename(rawName)
		contentType = strings.TrimSpace(mediaType)
		relName := prefix + "-" + origName
		if us.dir != "" && us.dir != "." {
			savedRel = path.Join(us.dir, relName)
		} else {
			savedRel = relName
		}
		written, sumHex, err = streamScopedFileAtomic(baseDir, savedRel, r.Body, r.ContentLength, us.maxBytes, reserve)
		if err != nil {
			setShortWrite()
			writeUploadError(w, err)
			return
		}
	}

	uploadMeta := map[string]any{
		"target":       us.target,
		"path":         savedRel,
		"filename":     origName,
		"size":         written,
		"sha256":       sumHex,
		"content_type": contentType,
	}
	setShortWrite()
	if spec.handler == nil {
		writeJSONResp(w, http.StatusOK, map[string]any{"ok": true, "upload": uploadMeta})
		return
	}
	e.dispatchLuaHTTP(spec, w, r, uploadMeta, formFields)
}

func writeUploadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errPayloadTooLarge):
		writeJSONResp(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
	case errors.Is(err, errInsufficientSpace):
		writeJSONResp(w, http.StatusInsufficientStorage, map[string]string{"error": err.Error()})
	default:
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
}

func (e *luaEngine) dispatchLuaHTTP(spec *luaServerSpec, w http.ResponseWriter, r *http.Request, uploadMeta map[string]any, formFields map[string]string) {
	var bodyBytes []byte
	if uploadMeta == nil {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(10 * time.Second))
		maxBody := spec.maxBodyBytes
		if maxBody <= 0 {
			maxBody = defaultLuaMaxReqBody
		}
		var err error
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "读取请求体失败"})
			return
		}
		if int64(len(bodyBytes)) > maxBody {
			writeJSONResp(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "请求体超过大小限制"})
			return
		}
	}

	reqHeaders := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		if len(vals) > 0 {
			lk := strings.ToLower(k)
			if lk == "authorization" || lk == "cookie" {
				continue
			}
			reqHeaders[lk] = strings.Join(vals, ", ")
		}
	}
	reqQuery := make(map[string]string, len(r.URL.Query()))
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			reqQuery[k] = vals[0]
		}
	}

	var out luaHTTPResp
	err := e.submitJob(r.Context(), luaHTTPTimeout, func(L *lua.LState) {
		reqTbl := L.NewTable()
		reqTbl.RawSetString("method", lua.LString(r.Method))
		reqTbl.RawSetString("path", lua.LString(r.URL.Path))
		reqTbl.RawSetString("raw_query", lua.LString(r.URL.RawQuery))
		reqTbl.RawSetString("remote_addr", lua.LString(r.RemoteAddr))
		reqTbl.RawSetString("body", lua.LString(string(bodyBytes)))
		reqTbl.RawSetString("headers", goToLua(L, reqHeaders))
		reqTbl.RawSetString("query", goToLua(L, reqQuery))
		if uploadMeta != nil {
			reqTbl.RawSetString("upload", goToLua(L, uploadMeta))
		}
		if len(formFields) > 0 {
			reqTbl.RawSetString("form", goToLua(L, formFields))
		}

		if err := L.CallByParam(lua.P{
			Fn:      spec.handler,
			NRet:    1,
			Protect: true,
		}, reqTbl); err != nil {
			out.errMsg = err.Error()
			return
		}
		ret := L.Get(-1)
		L.Pop(1)
		out = decodeLuaHTTPResp(ret)
	})
	if err != nil {
		writeJSONResp(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	if out.errMsg != "" {
		log.Printf("[lua] handler error (%s %s): %s", r.Method, r.URL.Path, out.errMsg)
		writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": "插件脚本处理异常"})
		return
	}
	if out.fileScope != "" {
		e.serveLuaScopedFile(w, r, out)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(20 * time.Second))
	for k, v := range out.headers {
		if k != "" {
			w.Header().Set(k, v)
		}
	}
	if out.status < 100 || out.status > 599 {
		out.status = http.StatusOK
	}
	w.WriteHeader(out.status)
	if len(out.body) > 0 {
		_, _ = w.Write(out.body)
	}
}

func (e *luaEngine) serveLuaScopedFile(w http.ResponseWriter, r *http.Request, out luaHTTPResp) {
	baseDir, _, err := e.resolveScopedDir(out.fileScope)
	if err != nil {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	clean, err := cleanRelPath(out.fileRel)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "目标文件不存在"})
		return
	}
	defer root.Close()
	f, err := root.Open(clean)
	if err != nil {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "目标文件不存在"})
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "目标不是普通文件"})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(streamTransferTTL))
	for k, v := range out.headers {
		if k != "" && !strings.EqualFold(k, "Content-Length") {
			w.Header().Set(k, v)
		}
	}
	if out.downloadName != "" {
		safeName := sanitizeUploadFilename(out.downloadName)
		asciiName := strings.Map(func(r rune) rune {
			if r >= 0x20 && r < 0x7f && r != '"' && r != '\\' {
				return r
			}
			return '_'
		}, safeName)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, url.PathEscape(safeName)))
	}
	http.ServeContent(w, r, filepath.Base(clean), st.ModTime(), f)
}

func decodeLuaHTTPResp(ret lua.LValue) luaHTTPResp {
	res := luaHTTPResp{
		status:  http.StatusOK,
		headers: map[string]string{},
	}
	switch v := ret.(type) {
	case *lua.LNilType:
		res.status = http.StatusNoContent
	case lua.LString:
		res.headers["Content-Type"] = "text/plain; charset=utf-8"
		res.body = []byte(string(v))
	case *lua.LTable:
		if st, ok := v.RawGetString("status").(lua.LNumber); ok && st >= 100 && st <= 599 {
			res.status = int(st)
		}
		if ht, ok := v.RawGetString("headers").(*lua.LTable); ok {
			ht.ForEach(func(k, val lua.LValue) {
				res.headers[k.String()] = val.String()
			})
		}
		res.downloadName = luaTableString(v, "download_name")
		for _, pair := range [][2]string{
			{"file_data", "data"},
			{"file_usb", "usb"},
			{"file_runtime", "runtime"},
			{"file_pkg", "pkg"},
		} {
			if rel := luaTableString(v, pair[0]); rel != "" {
				res.fileScope = pair[1]
				res.fileRel = rel
				return res
			}
		}
		if jv := v.RawGetString("json"); jv != lua.LNil {
			goVal, err := luaToGo(jv, 0)
			if err != nil {
				res.errMsg = err.Error()
				return res
			}
			raw, err := json.Marshal(goVal)
			if err != nil {
				res.errMsg = err.Error()
				return res
			}
			if _, ok := res.headers["Content-Type"]; !ok {
				res.headers["Content-Type"] = "application/json; charset=utf-8"
			}
			res.body = raw
			return res
		}
		if bv := v.RawGetString("body"); bv != lua.LNil {
			res.body = []byte(bv.String())
			if _, ok := res.headers["Content-Type"]; !ok {
				res.headers["Content-Type"] = "text/plain; charset=utf-8"
			}
		}
	default:
		res.headers["Content-Type"] = "text/plain; charset=utf-8"
		res.body = []byte(v.String())
	}
	return res
}

func luaTableString(t *lua.LTable, key string) string {
	if s, ok := t.RawGetString(key).(lua.LString); ok {
		return string(s)
	}
	return ""
}
