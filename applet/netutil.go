package applet

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultFetchTimeout  = 15 * time.Second
	maxFetchTimeout      = 60 * time.Second
	defaultFetchMaxBytes = 4 << 20
	maxFetchMaxBytes     = 8 << 20
	maxFetchRedirects    = 5
)

type fetchRequest struct {
	Method          string
	URL             string
	Headers         map[string]string
	Body            []byte
	Timeout         time.Duration
	MaxBytes        int64
	FollowRedirects bool
}

type fetchResponse struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

func hostAPILoopbackPorts() []int {
	var ports []int
	for _, envKey := range []string{"RPKG_HOST_API", "RPKG_NOTIFY_URL"} {
		raw := strings.TrimSpace(os.Getenv(envKey))
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		var p int
		if ps := u.Port(); ps != "" {
			n, err := strconv.Atoi(ps)
			if err != nil || n < 1 || n > 65535 {
				continue
			}
			p = n
		} else {
			switch strings.ToLower(u.Scheme) {
			case "http":
				p = 80
			case "https":
				p = 443
			default:
				continue
			}
		}
		dup := false
		for _, exist := range ports {
			if exist == p {
				dup = true
				break
			}
		}
		if !dup {
			ports = append(ports, p)
		}
	}
	return ports
}

func isBlockedHostAPILoopback(host string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if !isLoopbackHost(host) {
		return false
	}
	for _, bp := range hostAPILoopbackPorts() {
		if port == bp {
			return true
		}
	}
	return false
}

func checkFetchURLAllowed(u *url.URL) error {
	if u == nil || u.Host == "" {
		return errors.New("无效的 URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("仅支持 http:// 与 https://")
	}
	port, err := resolveURLPort(scheme, u.Port())
	if err != nil {
		return err
	}
	if isBlockedHostAPILoopback(u.Hostname(), port) {
		return errors.New("禁止通过 fetch 直接访问宿主 API 回环端口，请改用 zte.host / notify")
	}
	return nil
}

func routerFallbackDNSAddr() string {
	port := strings.TrimSpace(os.Getenv("RPKG_DNS_PORT"))
	if port == "" {
		port = "1054"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "127.0.0.1:1054"
	}
	return "127.0.0.1:" + port
}

func dialWithRouterDNSFallback(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
	conn, err := d.DialContext(ctx, network, address)
	if err == nil {
		return conn, nil
	}
	host, port, splitErr := net.SplitHostPort(address)
	if splitErr != nil || net.ParseIP(host) != nil {
		return nil, err
	}
	// On cold boot /etc/resolv.conf may transiently point to [::1]:53 while
	// ZTEPlus's encrypted local DNS (:1054) is already ready.
	dnsAddr := routerFallbackDNSAddr()
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(rctx context.Context, netw, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(rctx, netw, dnsAddr)
		},
	}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, rerr := res.LookupIPAddr(rctx, host)
	if rerr != nil || len(ips) == 0 {
		return nil, err
	}
	for _, ip := range ips {
		if c, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port)); derr == nil {
			return c, nil
		}
	}
	return nil, err
}

func newSafeFetchTransport() *http.Transport {
	baseDialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   netDialControl,
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if h, pStr, err := net.SplitHostPort(address); err == nil {
				if p, perr := strconv.Atoi(pStr); perr == nil && isBlockedHostAPILoopback(h, p) {
					return nil, errors.New("禁止通过 fetch 直接访问宿主 API 回环端口")
				}
			}
			return dialWithRouterDNSFallback(ctx, baseDialer, network, address)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}
}

func newSafeHTTPClientWithTransport(tr *http.Transport, timeout time.Duration, followRedirects bool) (*http.Client, func()) {
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	if timeout > maxFetchTimeout {
		timeout = maxFetchTimeout
	}
	cleanup := func() {}
	if tr == nil {
		tr = newSafeFetchTransport()
		cleanup = tr.CloseIdleConnections
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	if !followRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxFetchRedirects {
				return errors.New("重定向次数超过限制")
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return errors.New("仅支持 http / https 重定向")
			}
			if err := checkFetchURLAllowed(req.URL); err != nil {
				return err
			}
			return nil
		}
	}
	return client, cleanup
}

func doFetch(ctx context.Context, fr fetchRequest) (fetchResponse, error) {
	return doFetchWithTransport(ctx, nil, fr)
}

func doFetchWithTransport(ctx context.Context, tr *http.Transport, fr fetchRequest) (fetchResponse, error) {
	rawURL := strings.TrimSpace(fr.URL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fetchResponse{}, errors.New("无效的 URL")
	}
	if err := checkFetchURLAllowed(u); err != nil {
		return fetchResponse{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(fr.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return fetchResponse{}, fmt.Errorf("不支持的 HTTP 方法 %q", method)
	}
	timeout := fr.Timeout
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	if timeout > maxFetchTimeout {
		timeout = maxFetchTimeout
	}
	maxBytes := fr.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultFetchMaxBytes
	}
	if maxBytes > maxFetchMaxBytes {
		maxBytes = maxFetchMaxBytes
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if len(fr.Body) > 0 {
		bodyReader = bytes.NewReader(fr.Body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, bodyReader)
	if err != nil {
		return fetchResponse{}, err
	}
	req.Header.Set("User-Agent", "zteplus-runtime/"+Version)
	for k, v := range fr.Headers {
		k = strings.TrimSpace(k)
		if k != "" {
			req.Header.Set(k, v)
		}
	}

	client, cleanup := newSafeHTTPClientWithTransport(tr, timeout, fr.FollowRedirects)
	defer cleanup()
	resp, err := client.Do(req)
	if err != nil {
		return fetchResponse{}, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fetchResponse{}, err
	}
	if int64(len(data)) > maxBytes {
		return fetchResponse{}, fmt.Errorf("响应体超过上限（%d 字节）", maxBytes)
	}
	hdrs := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			hdrs[strings.ToLower(k)] = strings.Join(vals, ", ")
		}
	}
	return fetchResponse{
		Status:  resp.StatusCode,
		Headers: hdrs,
		Body:    data,
	}, nil
}

func lanPrefix(ip netip.Addr) (netip.Prefix, error) {
	if ip.Is4() && (ip.IsGlobalUnicast() || ip.IsLoopback()) {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return netip.Prefix{}, err
		}
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err == nil && p.Addr() == ip && p.Bits() > 0 {
				return p.Masked(), nil
			}
		}
	}
	return netip.Prefix{}, errors.New("RPKG_LAN_IP 不是本机可用的 LAN IPv4 地址")
}
