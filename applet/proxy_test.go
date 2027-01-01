package applet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxySSRFValidation(t *testing.T) {
	t.Setenv("RPKG_LAN_IP", "192.168.5.1")
	t.Setenv("RPKG_HOST_API", "http://127.0.0.1:19876")

	// Reject disallowed IPs / ports in validateProxyIP.
	blockedIPs := []struct {
		name string
		ip   string
		port int
		test bool
	}{
		{"public_cloudflare", "1.1.1.1", 80, false},
		{"public_google", "8.8.8.8", 443, false},
		{"loopback_v4", "127.0.0.1", 80, false},
		{"loopback_v4_alt", "127.0.0.2", 8080, false},
		{"loopback_v6", "::1", 80, false},
		{"mapped_loopback", "::ffff:127.0.0.1", 80, false},
		{"mapped_public", "::ffff:1.1.1.1", 80, false},
		{"link_local_meta", "169.254.169.254", 80, false},
		{"link_local_v6", "fe80::1", 80, false},
		{"link_local_v6_zone", "fe80::1%eth0", 80, false},
		{"unspecified_v4", "0.0.0.0", 80, false},
		{"unspecified_v6", "::", 80, false},
		{"multicast_v4", "224.0.0.1", 80, false},
		{"lan_ip_admin_port", "192.168.5.1", 9099, false},
		{"host_api_prod_mode", "127.0.0.1", 19876, false},
		{"host_api_test_mode", "127.0.0.1", 19876, true},
		{"public_even_test_mode", "1.1.1.1", 80, true},
	}
	for _, tc := range blockedIPs {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.ip)
			if err != nil {
				t.Fatalf("bad test IP %q: %v", tc.ip, err)
			}
			if err := validateProxyIP(addr, tc.port, tc.test); err == nil {
				t.Fatalf("expected validateProxyIP(%s, %d, %v) to fail, got nil", tc.ip, tc.port, tc.test)
			}
		})
	}

	// Local interface IP on port 9099 must also be rejected when it is a private IP.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			p, perr := netip.ParsePrefix(a.String())
			if perr != nil {
				continue
			}
			ip := p.Addr().Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			if err := validateProxyIP(ip, 9099, false); err == nil {
				t.Fatalf("expected local interface IP %s:9099 to be rejected", ip)
			}
		}
	}

	// Allowed private / CGNAT / ULA ranges.
	allowedIPs := []struct {
		ip   string
		port int
	}{
		{"192.168.1.1", 80},
		{"192.168.5.1", 80},
		{"192.168.5.42", 9099}, // another LAN device's 9099 is allowed
		{"10.0.0.1", 443},
		{"172.16.0.1", 8080},
		{"172.31.255.254", 80},
		{"100.64.0.1", 80},
		{"fd00::1", 80},
		{"::ffff:192.168.1.1", 80},
	}
	for _, tc := range allowedIPs {
		addr := netip.MustParseAddr(tc.ip)
		if err := validateProxyIP(addr, tc.port, false); err != nil {
			t.Fatalf("expected validateProxyIP(%s, %d, false) to pass, got %v", tc.ip, tc.port, err)
		}
	}

	// Invalid targets / schemes / credentials / localhost / query / fragment.
	badTargets := []string{
		"",
		"file:///etc/passwd",
		"ftp://192.168.1.1/file",
		"gopher://192.168.1.1:70/",
		"http://user:pass@192.168.1.1/",
		"http://192.168.1.1/?a=1",
		"http://192.168.1.1/#frag",
		"http://1.1.1.1/",
		"http://8.8.8.8/",
		"http://127.0.0.1:8080/",
		"http://[::1]:8080/",
		"http://localhost:8080/",
		"http://sub.localhost:8080/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/",
		"http://0.0.0.0/",
		"http://192.168.5.1:9099/",
		"http://127.0.0.1:19876/",
		"http://192.168.1.1:0/",
		"http://192.168.1.1:70000/",
		"http://192.168.1.1/api/v1/mcp",
	}
	for _, target := range badTargets {
		if _, err := newSafeReverseProxy(proxyOptions{Target: target}); err == nil {
			t.Fatalf("expected newSafeReverseProxy(%q) to fail, got nil", target)
		}
	}

	// RPKG_HOST_API hostname localhost variant must also be blocked in test mode.
	t.Setenv("RPKG_HOST_API", "http://localhost:19999")
	if _, err := newSafeReverseProxy(proxyOptions{
		Target:               "http://127.0.0.1:19999",
		allowLoopbackForTest: true,
	}); err == nil {
		t.Fatal("expected RPKG_HOST_API localhost match to be rejected even in test mode")
	}
}

func TestProxyPathBlocking(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	defer upstream.Close()

	sp, err := newSafeReverseProxy(proxyOptions{
		Target:               upstream.URL,
		Prefix:               "/upstream",
		StripPrefix:          true,
		RewriteHost:          true,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("newSafeReverseProxy: %v", err)
	}
	defer sp.Close()

	blocked := []struct {
		path    string
		rawPath string
		reqURI  string
	}{
		{"/api/v1/mcp", "", ""},
		{"/api/v1/mcp/sse", "", ""},
		{"/api/v1/ha/state", "", ""},
		{"/api/v1/ha", "", ""},
		{"/API/V1/MCP", "", ""},
		{"/api/v1/foo/../mcp", "", ""},
		{"/api/v1/mcp", "/api/v1/%6dcp", ""},
		{"/api/v1/%6dcp", "/api/v1/%256dcp", ""},
		{"/upstream/api/v1/mcp", "", ""},
		{"/upstream/api/v1/mcp/sse", "", ""},
		{"/upstream/api/v1/ha/state", "", ""},
		{"/upstream/api/v1/foo/../mcp", "", ""},
		{"/upstream/api/v1/mcp", "/upstream/api/v1/%6dcp", ""},
		{"/upstream/api/v1/%6dcp", "/upstream/api/v1/%256dcp", ""},
		{"/upstream/api/v1/foo/..%2fmcp", "/upstream/api/v1/foo/..%2fmcp", ""},
		{"/upstream/api/v1/foo/..%5cmcp", "/upstream/api/v1/foo/..%5cmcp", ""},
		{"/upstream/hello", "/upstream/hello", "/upstream/api/v1/%256dcp"},
		{"/upstream/bad\x00path", "", ""},
	}

	for _, tc := range blocked {
		req := httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/", nil)
		req.URL.Path = tc.path
		req.URL.RawPath = tc.rawPath
		req.RequestURI = tc.reqURI
		rr := httptest.NewRecorder()
		sp.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("path=%q raw=%q uri=%q: expected 403, got %d (%s)", tc.path, tc.rawPath, tc.reqURI, rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "forbidden_path") {
			t.Fatalf("expected forbidden_path JSON, got %s", rr.Body.String())
		}
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits for blocked paths, got %d", hits)
	}

	// Non-matching prefix returns 404 without hitting upstream.
	rr := httptest.NewRecorder()
	sp.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/upstream2/ok", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 outside prefix, got %d", rr.Code)
	}

	// Benign sibling paths like mcp2 / ha-status pass through.
	rr = httptest.NewRecorder()
	sp.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/upstream/api/v1/mcp2", nil))
	if rr.Code != http.StatusOK || rr.Body.String() != "ok:/api/v1/mcp2" {
		t.Fatalf("expected 200 ok:/api/v1/mcp2, got %d %q", rr.Code, rr.Body.String())
	}
}

func TestProxyCookieIsolationAndJar(t *testing.T) {
	var seenCookies []string
	var seenCSRF []string
	var reqCount int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		seenCookies = append(seenCookies, r.Header.Get("Cookie"))
		seenCSRF = append(seenCSRF, r.Header.Get("X-CSRF-Token"))
		if reqCount == 1 {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "modem123", Path: "/", HttpOnly: true})
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	t.Run("cookie_jar_enabled", func(t *testing.T) {
		seenCookies, seenCSRF, reqCount = nil, nil, 0
		sp, err := newSafeReverseProxy(proxyOptions{
			Target:               upstream.URL,
			Prefix:               "/",
			RewriteHost:          true,
			CookieJar:            true,
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatalf("newSafeReverseProxy: %v", err)
		}
		defer sp.Close()

		req1 := httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/login", nil)
		req1.Header.Set("Cookie", "zteplus_session=secret")
		req1.Header.Set("X-CSRF-Token", "abc")
		rr1 := httptest.NewRecorder()
		sp.ServeHTTP(rr1, req1)
		if rr1.Code != http.StatusOK {
			t.Fatalf("req1 status=%d body=%s", rr1.Code, rr1.Body.String())
		}
		if got := rr1.Header().Get("Set-Cookie"); got != "" {
			t.Fatalf("expected Set-Cookie stripped from browser response, got %q", got)
		}
		if seenCookies[0] != "" || seenCSRF[0] != "" {
			t.Fatalf("expected inbound Cookie and X-CSRF-Token stripped, got Cookie=%q CSRF=%q", seenCookies[0], seenCSRF[0])
		}

		req2 := httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/status", nil)
		req2.Header.Set("Cookie", "zteplus_session=secret2")
		req2.Header.Set("X-CSRF-Token", "xyz")
		rr2 := httptest.NewRecorder()
		sp.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("req2 status=%d", rr2.Code)
		}
		if seenCookies[1] != "sid=modem123" {
			t.Fatalf("expected CookieJar to send sid=modem123 only, got %q", seenCookies[1])
		}
		if seenCSRF[1] != "" {
			t.Fatalf("expected X-CSRF-Token stripped on req2, got %q", seenCSRF[1])
		}
	})

	t.Run("cookie_jar_disabled", func(t *testing.T) {
		seenCookies, seenCSRF, reqCount = nil, nil, 0
		sp, err := newSafeReverseProxy(proxyOptions{
			Target:               upstream.URL,
			Prefix:               "/",
			RewriteHost:          true,
			CookieJar:            false,
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatalf("newSafeReverseProxy: %v", err)
		}
		defer sp.Close()

		req1 := httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/login", nil)
		req1.Header.Set("Cookie", "zteplus_session=secret")
		rr1 := httptest.NewRecorder()
		sp.ServeHTTP(rr1, req1)
		if rr1.Header().Get("Set-Cookie") != "" {
			t.Fatalf("expected Set-Cookie stripped, got %q", rr1.Header().Get("Set-Cookie"))
		}

		req2 := httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/status", nil)
		rr2 := httptest.NewRecorder()
		sp.ServeHTTP(rr2, req2)
		if seenCookies[1] != "" {
			t.Fatalf("expected no cookies sent when CookieJar disabled, got %q", seenCookies[1])
		}
	})
}

func TestProxyRewritingPrefixAndBodyLimits(t *testing.T) {
	var upstreamURL string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/info":
			w.Header().Set("X-Seen-Host", r.Host)
			w.Header().Set("X-Seen-Origin", r.Header.Get("Origin"))
			w.Header().Set("X-Seen-Referer", r.Header.Get("Referer"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("info:" + r.URL.RawQuery))
		case "/redir-abs":
			w.Header().Set("Location", upstreamURL+"/login?next=1")
			w.WriteHeader(http.StatusFound)
		case "/redir-rel":
			w.Header().Set("Location", "/dashboard")
			w.WriteHeader(http.StatusFound)
		case "/redir-ext":
			w.Header().Set("Location", "https://example.com/outside")
			w.WriteHeader(http.StatusFound)
		case "/upload":
			data, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read err", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case "/exact":
			payload := bytes.Repeat([]byte("E"), 100)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/big":
			payload := bytes.Repeat([]byte("A"), 200)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", "200")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/big-chunked":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write(bytes.Repeat([]byte("B"), 80))
			if fl != nil {
				fl.Flush()
			}
			_, _ = w.Write(bytes.Repeat([]byte("C"), 40))
			if fl != nil {
				fl.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	upstreamURL = upstream.URL
	expectedHost := strings.TrimPrefix(upstream.URL, "http://")

	sp, err := newSafeReverseProxy(proxyOptions{
		Target:               upstream.URL,
		Prefix:               "/modem/",
		StripPrefix:          true,
		RewriteHost:          true,
		MaxReqBodyBytes:      64,
		MaxRespBodyBytes:     100,
		ResponseTimeout:      5 * time.Second,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("newSafeReverseProxy: %v", err)
	}
	defer sp.Close()

	// End-to-end through an httptest server to exercise real HTTP framing (Content-Length & chunked).
	front := httptest.NewServer(newProxyServerHandler(sp))
	defer front.Close()
	client := front.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Health check bypasses prefix.
	hresp, err := client.Get(front.URL + "/health")
	if err != nil {
		t.Fatalf("health GET: %v", err)
	}
	_ = hresp.Body.Close()
	if hresp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected /health 204, got %d", hresp.StatusCode)
	}

	// Prefix strip + Host/Origin/Referer rewrite + security headers.
	req, _ := http.NewRequest(http.MethodGet, front.URL+"/modem/info?k=v", nil)
	req.Header.Set("Origin", "http://192.168.5.1:9099")
	req.Header.Set("Referer", "http://192.168.5.1:9099/modem/index.html")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("info GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "info:k=v" {
		t.Fatalf("unexpected info response: %d %q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Seen-Host") != expectedHost {
		t.Fatalf("expected Host=%q, got %q", expectedHost, resp.Header.Get("X-Seen-Host"))
	}
	if resp.Header.Get("X-Seen-Origin") != upstream.URL {
		t.Fatalf("expected Origin=%q, got %q", upstream.URL, resp.Header.Get("X-Seen-Origin"))
	}
	if resp.Header.Get("X-Seen-Referer") != upstream.URL+"/index.html" {
		t.Fatalf("expected Referer=%q, got %q", upstream.URL+"/index.html", resp.Header.Get("X-Seen-Referer"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected default security headers, got cc=%q xcto=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("X-Content-Type-Options"))
	}

	// Same-origin absolute Location rewrite.
	rabs, err := client.Get(front.URL + "/modem/redir-abs")
	if err != nil {
		t.Fatalf("redir-abs GET: %v", err)
	}
	_ = rabs.Body.Close()
	if loc := rabs.Header.Get("Location"); loc != "/modem/login?next=1" {
		t.Fatalf("expected Location /modem/login?next=1, got %q", loc)
	}

	// Root-relative Location rewrite.
	rrel, err := client.Get(front.URL + "/modem/redir-rel")
	if err != nil {
		t.Fatalf("redir-rel GET: %v", err)
	}
	_ = rrel.Body.Close()
	if loc := rrel.Header.Get("Location"); loc != "/modem/dashboard" {
		t.Fatalf("expected Location /modem/dashboard, got %q", loc)
	}

	// External Location stays untouched.
	rext, err := client.Get(front.URL + "/modem/redir-ext")
	if err != nil {
		t.Fatalf("redir-ext GET: %v", err)
	}
	_ = rext.Body.Close()
	if loc := rext.Header.Get("Location"); loc != "https://example.com/outside" {
		t.Fatalf("expected external Location unchanged, got %q", loc)
	}

	// Request body exceeding MaxReqBodyBytes returns 413 (both known Content-Length and chunked).
	bigReq := bytes.Repeat([]byte("X"), 128)
	uresp, err := client.Post(front.URL+"/modem/upload", "application/octet-stream", bytes.NewReader(bigReq))
	if err != nil {
		t.Fatalf("upload POST: %v", err)
	}
	ubody, _ := io.ReadAll(uresp.Body)
	_ = uresp.Body.Close()
	if uresp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized request body, got %d (%s)", uresp.StatusCode, string(ubody))
	}

	cresp, err := client.Post(front.URL+"/modem/upload", "application/octet-stream", io.NopCloser(bytes.NewReader(bigReq)))
	if err != nil {
		t.Fatalf("chunked upload POST: %v", err)
	}
	cbody, _ := io.ReadAll(cresp.Body)
	_ = cresp.Body.Close()
	if cresp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized chunked request body, got %d (%s)", cresp.StatusCode, string(cbody))
	}

	// Exact-limit response (100 B == MaxRespBodyBytes) succeeds with 200.
	eresp, err := client.Get(front.URL + "/modem/exact")
	if err != nil {
		t.Fatalf("exact GET: %v", err)
	}
	ebody, err := io.ReadAll(eresp.Body)
	_ = eresp.Body.Close()
	if err != nil || eresp.StatusCode != http.StatusOK || len(ebody) != 100 {
		t.Fatalf("expected 200 with 100 bytes on exact limit, got %d len=%d err=%v", eresp.StatusCode, len(ebody), err)
	}

	// Known Content-Length exceeding MaxRespBodyBytes returns 502 before headers (no silent truncation).
	bresp, err := client.Get(front.URL + "/modem/big")
	if err != nil {
		t.Fatalf("big GET: %v", err)
	}
	bbody, _ := io.ReadAll(bresp.Body)
	_ = bresp.Body.Close()
	if bresp.StatusCode != http.StatusBadGateway || !strings.Contains(string(bbody), "response_body_too_large") {
		t.Fatalf("expected 502 response_body_too_large for oversized Content-Length, got %d (%s)", bresp.StatusCode, string(bbody))
	}

	// Chunked response exceeding MaxRespBodyBytes aborts stream so client receives read error (no silent truncation).
	chresp, err := client.Get(front.URL + "/modem/big-chunked")
	if err != nil {
		t.Fatalf("big-chunked GET: %v", err)
	}
	_, chErr := io.ReadAll(chresp.Body)
	_ = chresp.Body.Close()
	if chErr == nil {
		t.Fatal("expected read error (unexpected EOF) for oversized chunked response, got nil")
	}
}

func TestProxyPreserveHostAndJarCap(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
		w.Header().Set("X-Seen-XFH", r.Header.Get("X-Forwarded-Host"))
		w.Header().Set("X-Seen-XFP", r.Header.Get("X-Forwarded-Proto"))
		w.Header().Set("Location", "http://192.168.1.1/keep")
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()

	sp, err := newSafeReverseProxy(proxyOptions{
		Target:               upstream.URL,
		Prefix:               "/",
		RewriteHost:          false,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("newSafeReverseProxy: %v", err)
	}
	defer sp.Close()

	req := httptest.NewRequest(http.MethodGet, "http://panel.local:9099/check", nil)
	rr := httptest.NewRecorder()
	sp.ServeHTTP(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rr.Code)
	}
	if rr.Header().Get("X-Seen-Host") != "panel.local:9099" {
		t.Fatalf("expected preserved Host, got %q", rr.Header().Get("X-Seen-Host"))
	}
	if rr.Header().Get("X-Seen-XFH") != "panel.local:9099" || rr.Header().Get("X-Seen-XFP") != "http" {
		t.Fatalf("expected X-Forwarded-* headers, got host=%q proto=%q", rr.Header().Get("X-Seen-XFH"), rr.Header().Get("X-Seen-XFP"))
	}
	if rr.Header().Get("Location") != "http://192.168.1.1/keep" {
		t.Fatalf("expected Location untouched when RewriteHost=false, got %q", rr.Header().Get("Location"))
	}

	// Bounded cookie jar enforces maxKeys cap and supports cookie deletion.
	jar, err := newBoundedCookieJar(2)
	if err != nil {
		t.Fatalf("newBoundedCookieJar: %v", err)
	}
	u := req.URL
	u.Scheme = "http"
	u.Host = "192.168.1.1:80"
	jar.StoreResponseCookies(u, []*http.Cookie{
		{Name: "a", Value: "1", Path: "/"},
		{Name: "b", Value: "2", Path: "/"},
		{Name: "c", Value: "3", Path: "/"},
	})
	if got := len(jar.Cookies(u)); got != 2 {
		t.Fatalf("expected jar capped at 2 cookies, got %d", got)
	}
	jar.StoreResponseCookies(u, []*http.Cookie{
		{Name: "a", Value: "", Path: "/", MaxAge: -1},
		{Name: "c", Value: "3", Path: "/"},
	})
	cookies := jar.Cookies(u)
	if len(cookies) != 2 {
		t.Fatalf("expected deletion to free slot for cookie c, got %d cookies", len(cookies))
	}
}

func TestProxyBadGatewayAndCLI(t *testing.T) {
	// Closed loopback port returns clean 502 JSON without internal error leaks.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	sp, err := newSafeReverseProxy(proxyOptions{
		Target:               "http://" + closedAddr,
		Prefix:               "/",
		RewriteHost:          true,
		ResponseTimeout:      2 * time.Second,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("newSafeReverseProxy: %v", err)
	}
	defer sp.Close()

	rr := httptest.NewRecorder()
	sp.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://192.168.5.1:9099/", nil))
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d (%s)", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"bad_gateway"`) || strings.Contains(rr.Body.String(), "connection refused") {
		t.Fatalf("expected sanitized bad_gateway JSON, got %s", rr.Body.String())
	}

	// serveProxy listens on Unix socket, answers /health with 204, cleans up socket on cancel.
	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveProxy(ctx, proxyServerOptions{
			proxyOptions: proxyOptions{
				Target:      "http://192.168.1.1",
				Prefix:      "/modem",
				StripPrefix: true,
				RewriteHost: true,
			},
			SocketPath: sockPath,
		})
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	var resp *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = client.Get("http://unix/health")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("failed to reach proxy unix socket: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		cancel()
		t.Fatalf("expected /health 204, got %d", resp.StatusCode)
	}

	// Path outside prefix returns 404.
	r404, err := client.Get("http://unix/other")
	if err != nil {
		cancel()
		t.Fatalf("GET /other: %v", err)
	}
	_ = r404.Body.Close()
	if r404.StatusCode != http.StatusNotFound {
		cancel()
		t.Fatalf("expected 404 outside prefix, got %d", r404.StatusCode)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serveProxy did not shut down cleanly")
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %s to be removed on shutdown", sockPath)
	}
}

func startMockRawWSEchoServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var seenCookies atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			seenCookies.Add(1)
		}
		key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
		if key == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "not ws", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = rw.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Accept: " + accept + "\r\n" +
				"Set-Cookie: ws_leak=1; Path=/\r\n" +
				"X-Seen-Origin: " + r.Header.Get("Origin") + "\r\n" +
				"X-Seen-Path: " + r.URL.Path + "\r\n\r\n",
		)
		_ = rw.Flush()
		// Echo raw lines back until closed (tests bidirectional byte relay over upgraded conn).
		buf := make([]byte, 1024)
		for {
			n, rerr := rw.Read(buf)
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}))
	return srv, &seenCookies
}

func dialRawWSUpgrade(t *testing.T, addr, reqPath string, extraHeaders map[string]string) (net.Conn, *bufio.Reader, int, http.Header) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	var req strings.Builder
	req.WriteString("GET " + reqPath + " HTTP/1.1\r\n")
	req.WriteString("Host: " + addr + "\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
	for k, v := range extraHeaders {
		req.WriteString(k + ": " + v + "\r\n")
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		_ = conn.Close()
		t.Fatalf("write handshake: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read handshake response: %v", err)
	}
	return conn, br, resp.StatusCode, resp.Header
}

func TestProxyWebSocketOptInDoubleLayerConcurrencyAndTeardown(t *testing.T) {
	upstream, seenCookies := startMockRawWSEchoServer(t)
	defer upstream.Close()

	// 1) Default WebSocket=false rejects upgrade with 403, and non-WS Upgrade is rejected too.
	spOff, err := newSafeReverseProxy(proxyOptions{
		Target:               upstream.URL,
		Prefix:               "/ws",
		StripPrefix:          true,
		RewriteHost:          true,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer spOff.Close()
	frontOff := httptest.NewServer(newProxyServerHandler(spOff))
	defer frontOff.Close()

	cOff, _, codeOff, _ := dialRawWSUpgrade(t, strings.TrimPrefix(frontOff.URL, "http://"), "/ws/chat", nil)
	_ = cOff.Close()
	if codeOff != http.StatusForbidden {
		t.Fatalf("expected 403 when WebSocket disabled, got %d", codeOff)
	}

	// Non-WS upgrade (h2c) rejected even when WebSocket=true.
	spOn, err := newSafeReverseProxy(proxyOptions{
		Target:               upstream.URL,
		Prefix:               "/app",
		StripPrefix:          true,
		RewriteHost:          true,
		WebSocket:            true,
		wsIdleTimeout:        350 * time.Millisecond,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer spOn.Close()

	// 2) Double-layer reverse proxy simulating ZTEPlus host rpkghost/webui.go -> Unix socket -> safeProxy -> WS upstream.
	sock := shortSockPath(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	innerSrv := &http.Server{Handler: newProxyServerHandler(spOn)}
	go func() { _ = innerSrv.Serve(ln) }()
	defer func() {
		_ = innerSrv.Close()
		_ = ln.Close()
	}()

	hostTarget, _ := url.Parse("http://unix")
	outerProxy := httputil.NewSingleHostReverseProxy(hostTarget)
	outerProxy.FlushInterval = -1
	outerProxy.Transport = &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	origDir := outerProxy.Director
	outerProxy.Director = func(req *http.Request) {
		origDir(req)
		req.Header.Del("Cookie")
		req.Header.Del("X-CSRF-Token")
		req.URL.Path = strings.TrimPrefix(req.URL.Path, "/api/v1/rpkg-ui/demo")
		if req.URL.Path == "" {
			req.URL.Path = "/"
		}
		req.Host = hostTarget.Host
		req.Header.Set("Origin", hostTarget.String())
	}
	outerProxy.ModifyResponse = func(res *http.Response) error {
		res.Header.Del("Set-Cookie")
		return nil
	}
	outerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		outerProxy.ServeHTTP(w, r)
	}))
	defer outerSrv.Close()
	outerAddr := strings.TrimPrefix(outerSrv.URL, "http://")

	// MCP path blocked on WS upgrade too.
	cMCP, _, codeMCP, _ := dialRawWSUpgrade(t, outerAddr, "/api/v1/rpkg-ui/demo/app/api/v1/mcp", nil)
	_ = cMCP.Close()
	if codeMCP != http.StatusForbidden {
		t.Fatalf("expected 403 on MCP WS upgrade, got %d", codeMCP)
	}

	// Open 2 concurrent WS connections through double-layer proxy.
	c1, br1, code1, hdr1 := dialRawWSUpgrade(t, outerAddr, "/api/v1/rpkg-ui/demo/app/live", map[string]string{
		"Cookie": "zteplus_session=secret",
		"Origin": "http://192.168.5.1:9099",
	})
	defer c1.Close()
	if code1 != http.StatusSwitchingProtocols {
		t.Fatalf("ws1 expected 101, got %d", code1)
	}
	if hdr1.Get("Set-Cookie") != "" {
		t.Fatalf("ws1 leaked Set-Cookie: %q", hdr1.Get("Set-Cookie"))
	}
	if hdr1.Get("X-Seen-Origin") != upstream.URL || hdr1.Get("X-Seen-Path") != "/live" {
		t.Fatalf("ws1 rewrite mismatch: origin=%q path=%q", hdr1.Get("X-Seen-Origin"), hdr1.Get("X-Seen-Path"))
	}
	if seenCookies.Load() != 0 {
		t.Fatalf("cookie leaked to WS upstream")
	}

	// Bidirectional relay works and refreshes idle timer.
	if _, err := c1.Write([]byte("ping-1\n")); err != nil {
		t.Fatalf("ws1 write: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := br1.ReadString('\n')
	if err != nil || line != "ping-1\n" {
		t.Fatalf("ws1 echo mismatch: %q err=%v", line, err)
	}

	c2, _, code2, _ := dialRawWSUpgrade(t, outerAddr, "/api/v1/rpkg-ui/demo/app/live2", nil)
	defer c2.Close()
	if code2 != http.StatusSwitchingProtocols {
		t.Fatalf("ws2 expected 101, got %d", code2)
	}

	// 3rd concurrent WS hits process-wide cap (503).
	c3, _, code3, _ := dialRawWSUpgrade(t, outerAddr, "/api/v1/rpkg-ui/demo/app/live3", nil)
	_ = c3.Close()
	if code3 != http.StatusServiceUnavailable {
		t.Fatalf("ws3 expected 503 too_many_websockets, got %d", code3)
	}

	// Closing proxy (simulating set_proxy(prefix, nil) or shutdown) immediately tears down active WS connections!
	spOn.Close()
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br1.ReadByte(); err == nil {
		t.Fatal("expected ws1 to close promptly after spOn.Close()")
	}

	// Wait briefly for deferred semaphore releases and verify slots are completely free again.
	deadline := time.Now().Add(2 * time.Second)
	for len(proxyWSSem) > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if len(proxyWSSem) != 0 {
		t.Fatalf("expected proxyWSSem drained to 0, got %d", len(proxyWSSem))
	}

	// Idle timeout tears down inactive WS connection automatically.
	spIdle, err := newSafeReverseProxy(proxyOptions{
		Target:               upstream.URL,
		Prefix:               "/idle",
		StripPrefix:          true,
		WebSocket:            true,
		wsIdleTimeout:        120 * time.Millisecond,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer spIdle.Close()
	frontIdle := httptest.NewServer(newProxyServerHandler(spIdle))
	defer frontIdle.Close()

	ci, bri, codei, _ := dialRawWSUpgrade(t, strings.TrimPrefix(frontIdle.URL, "http://"), "/idle/test", nil)
	defer ci.Close()
	if codei != http.StatusSwitchingProtocols {
		t.Fatalf("idle ws expected 101, got %d", codei)
	}
	_ = ci.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := bri.ReadByte(); err == nil {
		t.Fatal("expected idle WS to be closed after wsIdleTimeout")
	}
}

func startMockFloodingWSServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
		if key == "" {
			http.Error(w, "not ws", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = rw.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Accept: " + accept + "\r\n\r\n",
		)
		_ = rw.Flush()
		// Continuously flood chunks to fill downstream kernel send/recv buffers.
		chunk := bytes.Repeat([]byte("Z"), 64<<10)
		for {
			if _, werr := conn.Write(chunk); werr != nil {
				return
			}
		}
	}))
}

func TestProxyWebSocketSlowConsumerUnmountAndWriteTimeoutReleaseSlots(t *testing.T) {
	floodSrv := startMockFloodingWSServer(t)
	defer floodSrv.Close()

	// Case 1: Full Lua engine + Unix socket + simulated host double-layer proxy:
	// 2 stalled clients stop reading while upstream floods; Lua unmounts proxy via
	// set_proxy(prefix, nil) WITHOUT closing client sockets -> slots must release
	// immediately and re-mounting must allow a fresh 101 connection!
	pkgDir := t.TempDir()
	dataDir := t.TempDir()
	sock := shortSockPath(t)
	script := filepath.Join(pkgDir, "ws_slow.lua")
	src := `
zte.http.serve_admin({
  proxies = {
    ["/flood"] = { target = "` + floodSrv.URL + `", strip_prefix = true, websocket = true },
  },
  handler = function(req)
    if req.path == "/api/unmount" then
      local ok, err = zte.http.set_proxy("/flood", nil)
      return { status = 200, json = { ok = ok, err = err } }
    end
    if req.path == "/api/remount" then
      local ok, err = zte.http.set_proxy("/flood", { target = "` + floodSrv.URL + `", strip_prefix = true, websocket = true })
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
			AdminSock:                 sock,
			allowLoopbackProxyForTest: true,
		})
	}()
	waitSocket(t, sock)

	// Simulated outer host reverse proxy (rpkghost/webui.go).
	hostTarget, _ := url.Parse("http://unix")
	outerProxy := httputil.NewSingleHostReverseProxy(hostTarget)
	outerProxy.FlushInterval = -1
	outerProxy.Transport = &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(c, "unix", sock)
		},
	}
	outerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		outerProxy.ServeHTTP(w, r)
	}))
	defer outerSrv.Close()
	outerAddr := strings.TrimPrefix(outerSrv.URL, "http://")

	// Open 2 WS connections and intentionally DO NOT read from them (stalled consumers).
	stalled1, _, code1, _ := dialRawWSUpgrade(t, outerAddr, "/flood/1", nil)
	defer stalled1.Close()
	stalled2, _, code2, _ := dialRawWSUpgrade(t, outerAddr, "/flood/2", nil)
	defer stalled2.Close()
	if code1 != http.StatusSwitchingProtocols || code2 != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 for stalled1/stalled2, got %d/%d", code1, code2)
	}

	// Let upstream fill buffers so downstream writes block.
	time.Sleep(150 * time.Millisecond)

	// Unmount proxy via Lua while stalled1/stalled2 remain open and unread.
	apiClient := unixHTTPClient(sock)
	resp, err := apiClient.Post("http://unix/api/unmount", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("unmount failed: %v %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// Wait up to 2s for slots to drain completely WITHOUT closing stalled1/stalled2.
	deadline := time.Now().Add(2 * time.Second)
	for len(proxyWSSem) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(proxyWSSem); got != 0 {
		t.Fatalf("expected proxyWSSem drained to 0 after unmount despite stalled clients, got %d", got)
	}

	// Remount and verify a fresh WS connection succeeds with 101 (not 503).
	resp, err = apiClient.Post("http://unix/api/remount", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("remount failed: %v %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	fresh, _, codeFresh, _ := dialRawWSUpgrade(t, outerAddr, "/flood/3", nil)
	_ = fresh.Close()
	if codeFresh != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 after remount, got %d", codeFresh)
	}

	apiClient.CloseIdleConnections()
	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("RunLuaScript exit err=%v", err)
	}

	// Case 2: Without unmount, downstream wsWriteTimeout tears down stalled clients
	// and releases all WS slots automatically.
	spSlow, err := newSafeReverseProxy(proxyOptions{
		Target:               floodSrv.URL,
		Prefix:               "/slow",
		StripPrefix:          true,
		WebSocket:            true,
		wsWriteTimeout:       200 * time.Millisecond,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer spSlow.Close()
	frontSlow := httptest.NewServer(newProxyServerHandler(spSlow))
	defer frontSlow.Close()
	slowAddr := strings.TrimPrefix(frontSlow.URL, "http://")

	s1, _, sc1, _ := dialRawWSUpgrade(t, slowAddr, "/slow/1", nil)
	defer s1.Close()
	s2, _, sc2, _ := dialRawWSUpgrade(t, slowAddr, "/slow/2", nil)
	defer s2.Close()
	if sc1 != http.StatusSwitchingProtocols || sc2 != http.StatusSwitchingProtocols {
		t.Fatalf("slow case expected 101/101, got %d/%d", sc1, sc2)
	}

	deadline = time.Now().Add(3 * time.Second)
	for len(proxyWSSem) > 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if got := len(proxyWSSem); got != 0 {
		t.Fatalf("expected downstream wsWriteTimeout to release all WS slots without client closing, got %d", got)
	}
}

func TestProxyWebSocketNon101SlowConsumerReleasesSlotsImmediately(t *testing.T) {
	// Upstream serves an 8 MiB HTTP 200 on /non101 and normal 101 WS echo on /ws.
	var wsSrvURL string
	bigBody := bytes.Repeat([]byte("M"), 8<<20)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/non101" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bigBody)
			return
		}
		key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
		if key == "" {
			http.Error(w, "bad ws", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = rw.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Accept: " + accept + "\r\n\r\n",
		)
		_ = rw.Flush()
		buf := make([]byte, 256)
		for {
			n, rerr := rw.Read(buf)
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}))
	defer up.Close()
	wsSrvURL = up.URL

	// Full Lua engine + Unix socket + simulated outer host proxy.
	pkgDir := t.TempDir()
	dataDir := t.TempDir()
	sock := shortSockPath(t)
	script := filepath.Join(pkgDir, "ws_non101.lua")
	if err := os.WriteFile(script, []byte(`
zte.http.serve_admin({
  proxies = {
    ["/p"] = { target = "`+wsSrvURL+`", strip_prefix = true, websocket = true },
  },
})
`), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunLuaScript(ctx, luaRunOptions{
			ScriptPath:                script,
			PkgDir:                    pkgDir,
			DataDir:                   dataDir,
			AdminSock:                 sock,
			allowLoopbackProxyForTest: true,
		})
	}()
	waitSocket(t, sock)

	hostTarget, _ := url.Parse("http://unix")
	outerProxy := httputil.NewSingleHostReverseProxy(hostTarget)
	outerProxy.FlushInterval = -1
	outerProxy.Transport = &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(c, "unix", sock)
		},
	}
	outerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		outerProxy.ServeHTTP(w, r)
	}))
	defer outerSrv.Close()
	outerAddr := strings.TrimPrefix(outerSrv.URL, "http://")

	// Send 2 WS upgrade requests to /p/non101 and pause reading their 8 MiB HTTP 200 bodies.
	stalled1, _, code1, _ := dialRawWSUpgrade(t, outerAddr, "/p/non101", nil)
	defer stalled1.Close()
	stalled2, _, code2, _ := dialRawWSUpgrade(t, outerAddr, "/p/non101", nil)
	defer stalled2.Close()
	if code1 != http.StatusOK || code2 != http.StatusOK {
		t.Fatalf("expected 200/200 for non-101 upstream, got %d/%d", code1, code2)
	}

	// Both WS slots must already be released immediately without closing stalled1/stalled2!
	if got := len(proxyWSSem); got != 0 {
		t.Fatalf("expected proxyWSSem == 0 immediately after non-101 headers, got %d", got)
	}

	// Two real 101 WS connections must both succeed immediately while stalled1/stalled2 stay open.
	ws1, _, wcode1, _ := dialRawWSUpgrade(t, outerAddr, "/p/ws", nil)
	defer ws1.Close()
	ws2, _, wcode2, _ := dialRawWSUpgrade(t, outerAddr, "/p/ws", nil)
	defer ws2.Close()
	if wcode1 != http.StatusSwitchingProtocols || wcode2 != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101/101 on /p/ws while non-101 clients stalled, got %d/%d", wcode1, wcode2)
	}

	_ = ws1.Close()
	_ = ws2.Close()
	_ = stalled1.Close()
	_ = stalled2.Close()
	cancel()
	if err := <-errCh; err != nil && err != context.Canceled {
		t.Fatalf("RunLuaScript exit err=%v", err)
	}
}
