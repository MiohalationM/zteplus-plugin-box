package applet

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDispatchListHasAndRegister(t *testing.T) {
	cmds := CommandNames()
	want := []string{"fetch", "httpd", "json", "kv", "lua", "notify", "proxy", "qr"}
	if strings.Join(cmds, ",") != strings.Join(want, ",") {
		t.Fatalf("commands=%v want=%v", cmds, want)
	}
	reg := map[string]func(){}
	Register(reg)
	for _, name := range append(want, "runtime") {
		if reg[name] == nil {
			t.Fatalf("Register missing %q", name)
		}
	}
	if rc := RunCLI([]string{"zteplus-runtime", "--has", "lua"}); rc != 0 {
		t.Fatalf("--has lua=%d", rc)
	}
	if rc := RunCLI([]string{"zteplus-runtime", "--has", "proxy"}); rc != 0 {
		t.Fatalf("--has proxy=%d", rc)
	}
	if rc := RunCLI([]string{"zteplus-runtime", "--has", "qr"}); rc != 0 {
		t.Fatalf("--has qr=%d", rc)
	}
	if rc := RunCLI([]string{"zteplus-runtime", "--has", "nonexistent"}); rc == 0 {
		t.Fatalf("--has nonexistent unexpectedly succeeded")
	}
}

func TestScopedFilesystemBlocksTraversalAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(base, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", "/etc/passwd", "../secret.txt", "a/../../secret.txt", "a\\b", "bad\x00name"} {
		if _, err := readScopedFile(base, bad, 1024); err == nil {
			t.Fatalf("readScopedFile accepted %q", bad)
		}
		if err := writeScopedFileAtomic(base, bad, []byte("x"), 1024); err == nil {
			t.Fatalf("writeScopedFileAtomic accepted %q", bad)
		}
	}
	if _, err := readScopedFile(base, "escape.txt", 1024); err == nil {
		t.Fatal("readScopedFile followed symlink outside root")
	}

	if err := writeScopedFileAtomic(base, "sub/cfg.json", []byte(`{"ok":true}`), 1024); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(base, "sub", "cfg.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file, got %v %v", info, err)
	}
	got, err := readScopedFile(base, "sub/cfg.json", 1024)
	if err != nil || string(got) != `{"ok":true}` {
		t.Fatalf("read back=%q err=%v", string(got), err)
	}
}

func TestJSONPathHelpers(t *testing.T) {
	var doc any
	if err := json.Unmarshal([]byte(`{"a":{"b":42,"arr":["x","y"]}}`), &doc); err != nil {
		t.Fatal(err)
	}
	v, ok := jsonPathGet(doc, "a.arr.1")
	if !ok || v != "y" {
		t.Fatalf("get a.arr.1 = %v %v", v, ok)
	}
	doc, err := jsonPathSet(doc, "a.c.d", true)
	if err != nil {
		t.Fatal(err)
	}
	v, ok = jsonPathGet(doc, "a.c.d")
	if !ok || v != true {
		t.Fatalf("get a.c.d = %v %v", v, ok)
	}
	doc, err = jsonPathDelete(doc, "a.b")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := jsonPathGet(doc, "a.b"); ok {
		t.Fatal("a.b was not deleted")
	}
}

func TestKVStorePersistenceAndBounds(t *testing.T) {
	dir := t.TempDir()
	kv := newKVStore(dir, "kv.json")
	if err := kv.Set("mode", "fast"); err != nil {
		t.Fatal(err)
	}
	if err := kv.Set("count", 7); err != nil {
		t.Fatal(err)
	}
	v, ok, err := kv.Get("mode")
	if err != nil || !ok || v != "fast" {
		t.Fatalf("Get mode=%v %v %v", v, ok, err)
	}
	if err := kv.Delete("mode"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := kv.Get("mode"); err != nil || ok {
		t.Fatalf("expected deleted key, got %v %v", ok, err)
	}
}

func shortSockPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "zrt-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "a.sock")
}

func TestHttpdUnixSocketStaticAndConfigAPI(t *testing.T) {
	tmp := t.TempDir()
	webDir := filepath.Join(tmp, "web")
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(webDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<h1>hello</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	sock := shortSockPath(t)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- serveHttpd(ctx, httpdOptions{
			WebDir:     webDir,
			DataDir:    dataDir,
			ConfigFile: "config.json",
			SocketPath: sock,
		})
	}()

	waitSocket(t, sock)
	client := unixHTTPClient(sock)

	resp, err := client.Get("http://unix/health")
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("health=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, err = client.Get("http://unix/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("index=%v err=%v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "<h1>hello</h1>" {
		t.Fatalf("body=%q", string(body))
	}

	resp, err = client.Post("http://unix/api/config", "application/json", strings.NewReader(`{"enabled":true,"interval":60}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST config=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, err = client.Get("http://unix/api/config")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET config=%v err=%v", resp, err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"enabled":true`) && !strings.Contains(string(body), `"enabled": true`) {
		t.Fatalf("unexpected config body: %q", string(body))
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("serveHttpd err=%v", err)
	}
}

func TestLuaSandboxBlocksDangerousGlobalsAndInfiniteLoops(t *testing.T) {
	pkgDir := t.TempDir()
	dataDir := t.TempDir()

	// 1. Verify dangerous globals are absent and safe features work.
	checkScript := filepath.Join(pkgDir, "check.lua")
	src := `
assert(io == nil, "io must be nil")
assert(debug == nil, "debug must be nil")
assert(package == nil, "package must be nil")
assert(dofile == nil, "dofile must be nil")
assert(loadfile == nil, "loadfile must be nil")
assert(load == nil, "load must be nil")
assert(loadstring == nil, "loadstring must be nil")
assert(os.execute == nil, "os.execute must be nil")
assert(os.remove == nil, "os.remove must be nil")
assert(os.rename == nil, "os.rename must be nil")
assert(os.getenv == nil, "os.getenv must be nil")
assert(os.exit == nil, "os.exit must be nil")
assert(type(os.time()) == "number", "os.time must work")
assert(type(os.date("%Y")) == "string", "os.date must work")

local ok, err = zte.fs.write_data("../escape.txt", "nope")
assert(not ok and err ~= nil, "traversal must fail")

local ok2, err2 = zte.fs.write_data("hello.txt", "world")
assert(ok2 and err2 == nil, "scoped write must work")
local got, rerr = zte.fs.read_data("hello.txt")
assert(got == "world" and rerr == nil, "scoped read must work")

local h = zte.crypto.sha256("abc")
assert(h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256 mismatch: " .. h)
local b64 = zte.crypto.base64_encode("zteplus")
local dec = zte.crypto.base64_decode(b64)
assert(dec == "zteplus", "base64 roundtrip")
`
	if err := os.WriteFile(checkScript, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunLuaScript(context.Background(), luaRunOptions{
		ScriptPath: checkScript,
		PkgDir:     pkgDir,
		DataDir:    dataDir,
	}); err != nil {
		t.Fatalf("sandbox check failed: %v", err)
	}

	// 2. Verify infinite loop is cleanly aborted by context cancellation.
	loopScript := filepath.Join(pkgDir, "loop.lua")
	if err := os.WriteFile(loopScript, []byte(`while true do end`), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := RunLuaScript(ctx, luaRunOptions{
		ScriptPath: loopScript,
		PkgDir:     pkgDir,
		DataDir:    dataDir,
	}); err == nil {
		t.Fatal("expected infinite loop to be interrupted")
	}
}

func TestLuaFullServiceHTTPAdminFetchHostAPIAndTimers(t *testing.T) {
	// Mock local upstream target + mock loopback RPKG_HOST_API.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"upstream":"ok","method":"` + r.Method + `"}`))
	}))
	defer upstream.Close()

	var (
		hostMu        sync.Mutex
		notifiedTitle string
		notifiedMsg   string
		notifiedKey   string
		lastSummary   string
	)
	mockHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/devices":
			_, _ = w.Write([]byte(`{"ok":true,"devices":[{"ip":"192.168.5.10","name":"tv","online":true}]}`))
		case "/notify":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.TrimSpace(body["message"]) == "" {
				http.Error(w, `{"error":"message is required"}`, http.StatusBadRequest)
				return
			}
			hostMu.Lock()
			notifiedTitle = body["title"]
			notifiedMsg = body["message"]
			notifiedKey = body["key"]
			hostMu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/v1/summary":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			hostMu.Lock()
			lastSummary, _ = body["text"].(string)
			hostMu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockHost.Close()

	t.Setenv("RPKG_HOST_API", mockHost.URL)
	t.Setenv("RPKG_HOST_TOKEN", "test-token-123")
	t.Setenv("RPKG_PKG_ID", "demo-lua")

	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "pkg")
	dataDir := filepath.Join(tmp, "data")
	webDir := filepath.Join(pkgDir, "web")
	appDir := filepath.Join(pkgDir, "app")
	for _, d := range []string{webDir, appDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("STATIC_UI_OK"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "helper.lua"), []byte(`return { tag = "mod-ok" }`), 0o644); err != nil {
		t.Fatal(err)
	}

	mainLua := `
local helper = require("helper")
local ticks = 0

zte.timer.every(200, function()
  ticks = ticks + 1
  if ticks == 1 then
    zte.host.summary("ticks=1")
  end
end)

zte.http.serve_admin({
  web_dir = "web",
  handler = function(req)
    if req.path == "/api/info" and req.method == "GET" then
      local devs, derr = zte.host.devices()
      local dev_list = type(devs) == "table" and devs.devices or nil
      local resp, ferr = zte.http.fetch("` + upstream.URL + `")
      local up = resp and zte.json.decode(resp.body) or nil
      local saved = zte.kv.get("greeting")
      return {
        status = 200,
        json = {
          tag = helper.tag,
          pkg_id = zte.env.RPKG_PKG_ID,
          ticks = ticks,
          dev_count = dev_list and #dev_list or -1,
          derr = derr,
          ferr = ferr,
          upstream = up and up.upstream or "",
          saved = saved or "",
        },
      }
    end
    if req.path == "/api/save" and req.method == "POST" then
      local body = zte.json.decode(req.body)
      zte.kv.set("greeting", body.greeting)
      zte.host.notify("saved", body.greeting, "info", "demo")
      return { status = 200, json = { ok = true } }
    end
    return { status = 404, json = { error = "not found" } }
  end,
})
`
	entry := filepath.Join(appDir, "main.lua")
	if err := os.WriteFile(entry, []byte(mainLua), 0o644); err != nil {
		t.Fatal(err)
	}
	sock := shortSockPath(t)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunLuaScript(ctx, luaRunOptions{
			ScriptPath: entry,
			PkgDir:     pkgDir,
			DataDir:    dataDir,
			AdminSock:  sock,
		})
	}()

	waitSocket(t, sock)
	client := unixHTTPClient(sock)

	// 1) Static file served directly by Go.
	resp, err := client.Get("http://unix/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET / = %v %v", resp, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(raw) != "STATIC_UI_OK" {
		t.Fatalf("static=%q", string(raw))
	}

	// 2) Healthcheck returns 204.
	resp, err = client.Get("http://unix/health")
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("GET /health = %v %v", resp, err)
	}
	resp.Body.Close()

	// 3) POST /api/save exercises kv.set + host.notify.
	resp, err = client.Post("http://unix/api/save", "application/json", bytes.NewBufferString(`{"greeting":"hi-zte"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /api/save = %v %v", resp, err)
	}
	resp.Body.Close()

	// 4) Wait briefly for timer tick + concurrent GET /api/info calls under -race!
	time.Sleep(350 * time.Millisecond)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := client.Get("http://unix/api/info")
			if err != nil {
				t.Errorf("GET /api/info: %v", err)
				return
			}
			defer r.Body.Close()
			var got map[string]any
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Errorf("decode: %v", err)
				return
			}
			if got["tag"] != "mod-ok" || got["upstream"] != "ok" || got["saved"] != "hi-zte" || got["dev_count"] != float64(1) {
				t.Errorf("unexpected info payload: %+v", got)
			}
		}()
	}
	wg.Wait()

	hostMu.Lock()
	gotTitle, gotMsg, gotKey, gotSummary := notifiedTitle, notifiedMsg, notifiedKey, lastSummary
	hostMu.Unlock()
	if gotTitle != "saved" || gotMsg != "hi-zte" || gotKey != "demo" || gotSummary != "ticks=1" {
		t.Fatalf("host callbacks mismatch: title=%q msg=%q key=%q summary=%q", gotTitle, gotMsg, gotKey, gotSummary)
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("RunLuaScript exit err=%v", err)
	}
}

func TestLuaHostBridgeV11AndSSEEvents(t *testing.T) {
	var (
		mu             sync.Mutex
		gotMetrics     map[string]any
		gotDevicesQ    string
		sseHits        int
		sse2ClosedCh   = make(chan struct{})
		sse2ClosedOnce sync.Once
	)
	mockHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-v11" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/traffic/summary":
			_, _ = w.Write([]byte(`{"ok":true,"traffic":{"rx_bps":12345,"tx_bps":678}}`))
		case "/v1/traffic/devices":
			mu.Lock()
			gotDevicesQ = r.URL.RawQuery
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true,"report":{"days":14,"devices":[{"mac":"aa:bb:cc:dd:ee:ff","rx":1024}]}}`))
		case "/v1/dns/stats":
			_, _ = w.Write([]byte(`{"ok":true,"dns":{"queries_total":999,"blocked_total":12}}`))
		case "/v1/system/health":
			_, _ = w.Write([]byte(`{"ok":true,"health":{"version":"2.4.7","mem_free_kb":65536}}`))
		case "/v1/summary":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			gotMetrics, _ = body["metrics"].(map[string]any)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/notify":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["message"] == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/v1/events":
			mu.Lock()
			sseHits++
			hit := sseHits
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			if hit == 1 {
				_, _ = io.WriteString(w, ": heartbeat\n\nevent: wan_changed\ndata: {\"type\":\"wan_changed\",\"payload\":{\"iface\":\"ppp0\",\"up\":true}}\n\n")
				if fl != nil {
					fl.Flush()
				}
				return // close stream to exercise reconnect too
			}
			_, _ = io.WriteString(w, "event: device_online\ndata: {\"type\":\"device_online\",\"mac\":\"11:22:33:44:55:66\"}\n\n")
			if fl != nil {
				fl.Flush()
			}
			<-r.Context().Done()
			sse2ClosedOnce.Do(func() { close(sse2ClosedCh) })
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockHost.Close()

	t.Setenv("RPKG_HOST_API", mockHost.URL)
	t.Setenv("RPKG_HOST_TOKEN", "tok-v11")

	pkgDir := t.TempDir()
	dataDir := t.TempDir()
	sock := shortSockPath(t)
	script := filepath.Join(pkgDir, "main.lua")
	src := `
local events = {}
local unsub = zte.host.on_event(function(ev)
  events[#events + 1] = ev.type
end)

zte.http.serve_admin(function(req)
  if req.path == "/api/check" then
    local tr, err1 = zte.host.traffic()
    local td, err2 = zte.host.traffic_devices(14, true)
    local dn, err3 = zte.host.dns()
    local sy, err4 = zte.host.system()
    local okS, errS = zte.host.summary("ok", { rx = "12k", blocked = "12" })
    local okN, errN = zte.host.notify({ title = "t", message = "m", level = "warn", key = "k1" })
    -- Verify zte.http.fetch cannot directly dial $RPKG_HOST_API!
    local fResp, fErr = zte.http.fetch("` + mockHost.URL + `/v1/system/health")
    return {
      status = 200,
      json = {
        rx_bps = tr and tr.traffic and tr.traffic.rx_bps or -1,
        days = td and td.report and td.report.days or -1,
        dns_total = dn and dn.dns and dn.dns.queries_total or -1,
        sys_ver = sy and sy.health and sy.health.version or "",
        okS = okS, errS = errS,
        okN = okN, errN = errN,
        errs = { err1 or "", err2 or "", err3 or "", err4 or "" },
        fetch_blocked = (fResp == nil and fErr ~= nil),
        events = events,
      },
    }
  end
  if req.path == "/api/unsub" then
    unsub()
    return { status = 200, json = { ok = true } }
  end
  return { status = 404, json = { error = "not found" } }
end)
`
	if err := os.WriteFile(script, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunLuaScript(ctx, luaRunOptions{
			ScriptPath:   script,
			PkgDir:       pkgDir,
			DataDir:      dataDir,
			AdminSock:    sock,
			eventBackoff: 50 * time.Millisecond,
		})
	}()
	waitSocket(t, sock)
	client := unixHTTPClient(sock)

	// Wait until both SSE events (initial + reconnect) are received.
	deadline := time.Now().Add(3 * time.Second)
	var got map[string]any
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://unix/api/check")
		if err != nil {
			t.Fatalf("GET /api/check: %v", err)
		}
		_ = json.NewDecoder(resp.Body).Decode(&got)
		resp.Body.Close()
		if evs, ok := got["events"].([]any); ok && len(evs) >= 2 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if got["rx_bps"] != float64(12345) || got["days"] != float64(14) || got["dns_total"] != float64(999) || got["sys_ver"] != "2.4.7" {
		t.Fatalf("unexpected host bridge result: %+v", got)
	}
	if got["okS"] != true || got["okN"] != true || got["fetch_blocked"] != true {
		t.Fatalf("expected summary/notify ok & fetch blocked: %+v", got)
	}
	evs, _ := got["events"].([]any)
	if len(evs) < 2 || evs[0] != "wan_changed" || evs[1] != "device_online" {
		t.Fatalf("expected SSE reconnect events [wan_changed device_online], got %+v", evs)
	}

	mu.Lock()
	q, m := gotDevicesQ, gotMetrics
	mu.Unlock()
	if q != "days=14&daily=1" {
		t.Fatalf("traffic_devices query=%q", q)
	}
	if m["rx"] != "12k" || m["blocked"] != "12" {
		t.Fatalf("summary metrics=%+v", m)
	}

	resp, err := client.Get("http://unix/api/unsub")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("unsub failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Unsubscribing the last listener must cancel the active SSE stream immediately.
	select {
	case <-sse2ClosedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected SSE stream to close promptly after last listener unsubscribed")
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("RunLuaScript exit err=%v", err)
	}
}

func TestLuaCryptoUtilAndScopedUSBRuntimeFS(t *testing.T) {
	pkgDir := t.TempDir()
	dataDir := t.TempDir()
	usbDir := t.TempDir()
	rtDir := t.TempDir()

	// Build an oversized gzip payload (> 8 MiB uncompressed) to verify bomb cap.
	var bombBuf bytes.Buffer
	zw := gzip.NewWriter(&bombBuf)
	zeros := make([]byte, 1<<20)
	for i := 0; i < 9; i++ {
		_, _ = zw.Write(zeros)
	}
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dataDir, "bomb.gz"), bombBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	script := filepath.Join(pkgDir, "check_v11.lua")
	src := `
-- Crypto v1.1: md5, hmac_sha1, RFC 6238 TOTP (secret "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" = "12345678901234567890")
assert(zte.crypto.md5("abc") == "900150983cd24fb0d6963f7d28e17f72", "md5 mismatch")
assert(zte.crypto.hmac_sha1("key", "The quick brown fox jumps over the lazy dog") == "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9", "hmac_sha1 mismatch")
local code, terr = zte.crypto.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59)
assert(code == "287082" and terr == nil, "RFC 6238 TOTP@59 mismatch: " .. tostring(code))
assert(zte.crypto.totp_verify("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "287082", 0, 59) == true, "totp_verify exact")
assert(zte.crypto.totp_verify("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "287082", 1, 89) == true, "totp_verify window +1")
assert(zte.crypto.totp_verify("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "000000", 1, 59) == false, "totp_verify wrong")

-- Util v1.1: url, html_escape, gzip roundtrip & bomb protection
local enc = zte.util.url_encode("a b&c=1")
assert(enc == "a+b%26c%3D1", "url_encode: " .. enc)
assert(zte.util.url_decode(enc) == "a b&c=1", "url_decode")
assert(zte.util.html_escape('<script>"x"</script>') == '&lt;script&gt;&#34;x&#34;&lt;/script&gt;', "html_escape")
local gz, gzErr = zte.util.gzip_encode("hello zteplus runtime v1.1")
assert(gz and gzErr == nil, "gzip_encode")
local plain, decErr = zte.util.gzip_decode(gz)
assert(plain == "hello zteplus runtime v1.1" and decErr == nil, "gzip_decode")
local bombRaw = zte.fs.read_data("bomb.gz")
local bOut, bErr = zte.util.gzip_decode(bombRaw)
assert(bOut == nil and bErr ~= nil, "gzip bomb must be rejected")

-- Scoped USB & tmpfs runtime FS + traversal block
assert(zte.env.RPKG_USB_AVAILABLE == "1", "RPKG_USB_AVAILABLE must be 1")
assert(zte.fs.usb_available() == true, "usb_available")
assert(zte.fs.runtime_available() == true, "runtime_available")
local okU, errU = zte.fs.write_usb("drop/a.txt", "usb-ok")
assert(okU and errU == nil, "write_usb: " .. tostring(errU))
assert(zte.fs.read_usb("drop/a.txt") == "usb-ok", "read_usb")
local uList = zte.fs.list_usb("drop")
assert(#uList == 1 and uList[1] == "a.txt", "list_usb")
local badU, badUErr = zte.fs.write_usb("../escape.txt", "no")
assert(not badU and badUErr ~= nil, "usb traversal must fail")
assert(zte.fs.remove_usb("drop/a.txt") == true, "remove_usb")

local okR, errR = zte.fs.write_runtime("cache/state.json", "{\"n\":1}")
assert(okR and errR == nil, "write_runtime: " .. tostring(errR))
assert(zte.fs.read_runtime("cache/state.json") == "{\"n\":1}", "read_runtime")
assert(zte.fs.remove_runtime("cache/state.json") == true, "remove_runtime")

-- QR + Net wired into global zte namespace
local svg, qerr = zte.qr.svg("https://zteplus.org")
assert(svg and qerr == nil and string.find(svg, "<svg", 1, true) ~= nil, "zte.qr.svg")
assert(type(zte.net.dial_tcp) == "function" and type(zte.net.probe_tcp) == "function" and type(zte.net.wol) == "function" and type(zte.net.tls_info) == "function", "zte.net wired")
`
	if err := os.WriteFile(script, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunLuaScript(context.Background(), luaRunOptions{
		ScriptPath: script,
		PkgDir:     pkgDir,
		DataDir:    dataDir,
		USBDataDir: usbDir,
		RuntimeDir: rtDir,
	}); err != nil {
		t.Fatalf("v1.1 crypto/util/fs test failed: %v", err)
	}
}

func TestLuaGoLayerProxiesSetProxyAndStreamingUploadDownload(t *testing.T) {
	// Upstream #1 (mounted statically at /modem) and Upstream #2 (mounted dynamically at /alt).
	up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			http.Error(w, "leaked cookie", http.StatusBadRequest)
			return
		}
		w.Header().Set("Set-Cookie", "modem_sid=secret; Path=/")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"upstream":1,"path":"` + r.URL.Path + `"}`))
	}))
	defer up1.Close()

	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"upstream":2,"path":"` + r.URL.Path + `"}`))
	}))
	defer up2.Close()

	pkgDir := t.TempDir()
	dataDir := t.TempDir()
	usbDir := t.TempDir()
	rtDir := t.TempDir()
	sock := shortSockPath(t)

	script := filepath.Join(pkgDir, "main.lua")
	src := `
zte.http.serve_admin({
  proxies = {
    ["/modem"] = { target = "` + up1.URL + `", strip_prefix = true, rewrite_host = true },
  },
  uploads = {
    { path = "/api/upload", target = "usb", dir = "inbox", max_bytes = 65536, field = "file" },
  },
  handler = function(req)
    if req.path == "/api/upload" and req.upload then
      return { status = 200, json = { ok = true, upload = req.upload, note = req.form and req.form.note or "" } }
    end
    if req.path == "/api/download" then
      local rel = req.query.path or ""
      return { status = 200, file_usb = rel, download_name = "demo.bin" }
    end
    if req.path == "/api/mount-alt" then
      local ok, err = zte.http.set_proxy("/alt", { target = "` + up2.URL + `", strip_prefix = true })
      return { status = 200, json = { ok = ok, err = err } }
    end
    if req.path == "/api/unmount-alt" then
      local ok, err = zte.http.set_proxy("/alt", nil)
      return { status = 200, json = { ok = ok, err = err } }
    end
    return { status = 404, json = { error = "not found" } }
  end,
})
`
	if err := os.WriteFile(script, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunLuaScript(ctx, luaRunOptions{
			ScriptPath:                script,
			PkgDir:                    pkgDir,
			DataDir:                   dataDir,
			USBDataDir:                usbDir,
			RuntimeDir:                rtDir,
			AdminSock:                 sock,
			allowLoopbackProxyForTest: true,
		})
	}()
	waitSocket(t, sock)
	client := unixHTTPClient(sock)

	// 1) Static Go-layer proxy strips inbound Cookie, blocks Set-Cookie, and strips /modem prefix.
	req, _ := http.NewRequest(http.MethodGet, "http://unix/modem/status", nil)
	req.Header.Set("Cookie", "zteplus_sid=do_not_leak")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /modem/status = %v %v", resp, err)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie leaked through Go-layer proxy")
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"upstream":1`) || !strings.Contains(string(body), `"path":"/status"`) {
		t.Fatalf("unexpected proxy body: %q", string(body))
	}

	// 2) MCP traversal under proxy prefix is blocked with 403.
	resp, err = client.Get("http://unix/modem/api/v1/mcp")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /modem/api/v1/mcp, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 3) Dynamic mount/unmount via zte.http.set_proxy.
	resp, err = client.Post("http://unix/api/mount-alt", "application/json", nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("mount-alt failed: %v %v", resp, err)
	}
	resp.Body.Close()

	resp, err = client.Get("http://unix/alt/ping")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /alt/ping = %v %v", resp, err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"upstream":2`) || !strings.Contains(string(body), `"path":"/ping"`) {
		t.Fatalf("unexpected alt proxy body: %q", string(body))
	}

	resp, err = client.Post("http://unix/api/unmount-alt", "application/json", nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("unmount-alt failed: %v %v", resp, err)
	}
	resp.Body.Close()

	resp, err = client.Get("http://unix/alt/ping")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after unmount, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 4) Streaming multipart upload to USB dir + zero-copy Range download!
	payload := bytes.Repeat([]byte("0123456789abcdef"), 1024) // 16 KiB
	wantHash := sha256.Sum256(payload)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("note", "from-phone")
	fw, err := mw.CreateFormFile("file", "../evil/photo.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(payload)
	_ = mw.Close()

	resp, err = client.Post("http://unix/api/upload", mw.FormDataContentType(), &mpBuf)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("multipart upload failed: %v %v", resp, err)
	}
	var upResp struct {
		OK     bool           `json:"ok"`
		Note   string         `json:"note"`
		Upload map[string]any `json:"upload"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&upResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !upResp.OK || upResp.Note != "from-phone" {
		t.Fatalf("unexpected upload response: %+v", upResp)
	}
	savedPath, _ := upResp.Upload["path"].(string)
	if !strings.HasPrefix(savedPath, "inbox/") || !strings.HasSuffix(savedPath, "-photo.bin") {
		t.Fatalf("unexpected sanitized upload path: %q", savedPath)
	}
	if upResp.Upload["sha256"] != hex.EncodeToString(wantHash[:]) || upResp.Upload["size"] != float64(len(payload)) {
		t.Fatalf("upload hash/size mismatch: %+v", upResp.Upload)
	}

	// 5) Oversized raw PUT upload (> 64 KiB) returns 413 and leaves no partial file.
	bigReq, _ := http.NewRequest(http.MethodPut, "http://unix/api/upload?filename=too-big.bin", bytes.NewReader(make([]byte, 70<<10)))
	resp, err = client.Do(bigReq)
	if err != nil || resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized upload, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 6) Zero-copy streaming download with Content-Disposition & HTTP Range (206 Partial Content).
	dlReq, _ := http.NewRequest(http.MethodGet, "http://unix/api/download?path="+savedPath, nil)
	dlReq.Header.Set("Range", "bytes=0-15")
	resp, err = client.Do(dlReq)
	if err != nil || resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %v %v", resp, err)
	}
	partBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(partBytes) != "0123456789abcdef" {
		t.Fatalf("unexpected range bytes: %q", string(partBytes))
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `filename="demo.bin"`) {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("RunLuaScript exit err=%v", err)
	}

	// 7) Verify serve_lan rejects mounting proxies.
	badScript := filepath.Join(pkgDir, "bad_lan_proxy.lua")
	if err := os.WriteFile(badScript, []byte(`
zte.http.serve_lan(18080, {
  proxies = { ["/m"] = { target = "http://192.168.1.1" } },
})
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunLuaScript(context.Background(), luaRunOptions{
		ScriptPath: badScript,
		PkgDir:     pkgDir,
		DataDir:    dataDir,
		LANIP:      "127.0.0.1",
	}); err == nil {
		t.Fatal("expected serve_lan with proxies to fail")
	}
}

func TestLuaAdminSSEBroadcastLimitAndShutdown(t *testing.T) {
	pkgDir := t.TempDir()
	dataDir := t.TempDir()
	sock := shortSockPath(t)

	script := filepath.Join(pkgDir, "sse.lua")
	src := `
zte.http.serve_admin({
  sse = "/api/events",
  handler = function(req)
    if req.path == "/api/pub" and req.method == "POST" then
      local n, err = zte.http.sse_publish({ msg = req.query.msg or "hi" }, "status")
      if err then
        return { status = 400, json = { error = err } }
      end
      return { status = 200, json = { sent = n, clients = zte.http.sse_clients() } }
    end
    return { status = 404, json = { error = "not found" } }
  end,
})
`
	if err := os.WriteFile(script, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunLuaScript(ctx, luaRunOptions{
			ScriptPath: script,
			PkgDir:     pkgDir,
			DataDir:    dataDir,
			AdminSock:  sock,
		})
	}()
	waitSocket(t, sock)

	openSSE := func() (*http.Response, *bufio.Reader) {
		cl := &http.Client{
			Transport: &http.Transport{
				DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(c, "unix", sock)
				},
			},
		}
		resp, err := cl.Get("http://unix/api/events")
		if err != nil {
			t.Fatalf("GET /api/events: %v", err)
		}
		return resp, bufio.NewReader(resp.Body)
	}

	// Open 4 concurrent SSE clients and read initial ": connected" comment.
	var resps []*http.Response
	var readers []*bufio.Reader
	for i := 0; i < 4; i++ {
		r, br := openSSE()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("sse client %d expected 200, got %d", i, r.StatusCode)
		}
		line, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, ": connected") {
			t.Fatalf("sse client %d expected connected comment, got %q err=%v", i, line, err)
		}
		_, _ = br.ReadString('\n')
		resps = append(resps, r)
		readers = append(readers, br)
	}
	defer func() {
		for _, r := range resps {
			_ = r.Body.Close()
		}
	}()

	// 5th client returns 503 sse_client_limit.
	apiClient := unixHTTPClient(sock)
	defer apiClient.CloseIdleConnections()
	r5, err := apiClient.Get("http://unix/api/events")
	if err != nil || r5.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("5th SSE client expected 503, got %v %v", r5, err)
	}
	_, _ = io.Copy(io.Discard, r5.Body)
	r5.Body.Close()

	// Publish one event and verify all 4 clients receive it.
	pubResp, err := apiClient.Post("http://unix/api/pub?msg=hello-sse", "application/json", nil)
	if err != nil || pubResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/pub failed: %v %v", pubResp, err)
	}
	var pubOut map[string]any
	_ = json.NewDecoder(pubResp.Body).Decode(&pubOut)
	pubResp.Body.Close()
	if pubOut["sent"] != float64(4) || pubOut["clients"] != float64(4) {
		t.Fatalf("unexpected pub result: %+v", pubOut)
	}

	for i, br := range readers {
		evLine, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(evLine) != "event: status" {
			t.Fatalf("client %d event line=%q err=%v", i, evLine, err)
		}
		dataLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(dataLine, `"hello-sse"`) {
			t.Fatalf("client %d data line=%q err=%v", i, dataLine, err)
		}
		_, _ = br.ReadString('\n')
	}

	// Engine shutdown closes all open SSE streams cleanly without hanging.
	cancel()
	select {
	case err := <-errCh:
		if err != nil && err != context.Canceled {
			t.Fatalf("RunLuaScript exit err=%v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunLuaScript hung with active SSE clients")
	}

	// serve_lan rejects sse option.
	badLAN := filepath.Join(pkgDir, "bad_lan_sse.lua")
	if err := os.WriteFile(badLAN, []byte(`zte.http.serve_lan(18081, { sse = "/api/events" })`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunLuaScript(context.Background(), luaRunOptions{
		ScriptPath: badLAN,
		PkgDir:     pkgDir,
		DataDir:    dataDir,
		LANIP:      "127.0.0.1",
	}); err == nil {
		t.Fatal("expected serve_lan with sse to fail")
	}
}

func TestLuaFetchReusesTransportAndMultipartBoundaryRollback(t *testing.T) {
	// 1) Verify luaEngine reuses a single TCP connection across serial zte.http.fetch calls.
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	pkgDir := t.TempDir()
	dataDir := t.TempDir()
	usbDir := t.TempDir()
	script := filepath.Join(pkgDir, "reuse.lua")
	src := `
for i = 1, 10 do
  local r, err = zte.http.fetch("` + srv.URL + `")
  assert(r and r.status == 200 and err == nil, "fetch failed: " .. tostring(err))
end
`
	if err := os.WriteFile(script, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunLuaScript(context.Background(), luaRunOptions{
		ScriptPath: script,
		PkgDir:     pkgDir,
		DataDir:    dataDir,
	}); err != nil {
		t.Fatalf("reuse fetch failed: %v", err)
	}
	if got := newConns.Load(); got > 2 {
		t.Fatalf("expected reused transport (<=2 TCP conns for 10 serial fetches), got %d", got)
	}

	// 2) Verify multipart 32 parts passes, 33 parts fails with 400 and leaves zero orphan file.
	sock := shortSockPath(t)
	upScript := filepath.Join(pkgDir, "up.lua")
	if err := os.WriteFile(upScript, []byte(`
zte.http.serve_admin({
  uploads = { { path = "/upload", target = "usb", dir = "box", max_bytes = 65536, field = "file" } },
})
`), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunLuaScript(ctx, luaRunOptions{
			ScriptPath: upScript,
			PkgDir:     pkgDir,
			DataDir:    dataDir,
			USBDataDir: usbDir,
			AdminSock:  sock,
		})
	}()
	waitSocket(t, sock)
	client := unixHTTPClient(sock)

	sendParts := func(totalParts int) int {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "sample.txt")
		_, _ = fw.Write([]byte("payload"))
		for i := 1; i < totalParts; i++ {
			_ = mw.WriteField(fmt.Sprintf("f%d", i), "v")
		}
		_ = mw.Close()
		resp, err := client.Post("http://unix/upload", mw.FormDataContentType(), &buf)
		if err != nil {
			t.Fatalf("upload %d parts: %v", totalParts, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	if code := sendParts(32); code != http.StatusOK {
		t.Fatalf("32 multipart parts expected 200, got %d", code)
	}
	before, _ := os.ReadDir(filepath.Join(usbDir, "box"))
	if len(before) != 1 {
		t.Fatalf("expected 1 saved file after 32-part upload, got %d", len(before))
	}
	if code := sendParts(33); code != http.StatusBadRequest {
		t.Fatalf("33 multipart parts expected 400, got %d", code)
	}
	after, _ := os.ReadDir(filepath.Join(usbDir, "box"))
	if len(after) != 1 {
		t.Fatalf("33-part failure must clean up orphan file, got %d files", len(after))
	}

	// 3) Sentinel space error maps to 507 Insufficient Storage.
	rr := httptest.NewRecorder()
	writeUploadError(rr, errInsufficientSpace)
	if rr.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 for errInsufficientSpace, got %d", rr.Code)
	}

	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("RunLuaScript exit err=%v", err)
	}
}

func waitSocket(t *testing.T, sock string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			conn, err := net.DialTimeout("unix", sock, 200*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("unix socket %s did not become ready", sock)
}

func unixHTTPClient(sock string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}
