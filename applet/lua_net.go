package applet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	lua "github.com/yuin/gopher-lua"
)

const (
	minNetTimeout     = 100 * time.Millisecond
	defaultNetTimeout = 2 * time.Second
	defaultTLSTimeout = 3 * time.Second
	maxNetTimeout     = 5 * time.Second
	maxProbeTargets   = 16
	probeWorkers      = 4
	maxDNSRecords     = 32
	wolTimeout        = 2 * time.Second
	defaultWOLBcast   = "255.255.255.255"
	wolPort           = 9
)

func (e *luaEngine) luaCallContext(L *lua.LState) context.Context {
	if L != nil {
		if ctx := L.Context(); ctx != nil {
			return ctx
		}
	}
	if e != nil && e.ctx != nil {
		return e.ctx
	}
	return context.Background()
}

func clampNetTimeout(ms int, def time.Duration) time.Duration {
	if ms <= 0 {
		return def
	}
	d := time.Duration(ms) * time.Millisecond
	if d < minNetTimeout {
		return minNetTimeout
	}
	if d > maxNetTimeout {
		return maxNetTimeout
	}
	return d
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func stripIPv6Brackets(host string) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

func isLoopbackHost(host string) bool {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(stripIPv6Brackets(host))), ".")
	if clean == "localhost" || strings.HasSuffix(clean, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(clean); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func isBlockedNetTarget(host string, port int) error {
	if hasControlChars(host) {
		return errors.New("host contains control characters")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("host is empty")
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d", port)
	}
	if isBlockedHostAPILoopback(host, port) {
		return errors.New("target blocked: cannot probe host API loopback port")
	}
	return nil
}

func netDialControl(network, address string, _ syscall.RawConn) error {
	h, pStr, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		return err
	}
	if isBlockedHostAPILoopback(h, p) {
		return errors.New("target blocked: cannot probe host API loopback port")
	}
	return nil
}

func netFallbackResolver() *net.Resolver {
	portStr := strings.TrimSpace(os.Getenv("RPKG_DNS_PORT"))
	if portStr == "" {
		portStr = "1054"
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return nil
	}
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 1500 * time.Millisecond}
			proto := network
			if proto != "udp" && proto != "tcp" && proto != "udp4" && proto != "tcp4" {
				proto = "udp"
			}
			return d.DialContext(ctx, proto, dnsAddr)
		},
	}
}

func lookupRecords(ctx context.Context, r *net.Resolver, host, qtype string) ([]string, error) {
	switch qtype {
	case "A":
		ips, err := r.LookupIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(ips))
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return out, nil
	case "AAAA":
		ips, err := r.LookupIP(ctx, "ip6", host)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(ips))
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return out, nil
	case "CNAME":
		cname, err := r.LookupCNAME(ctx, host)
		if err != nil {
			return nil, err
		}
		if cname == "" {
			return []string{}, nil
		}
		return []string{cname}, nil
	case "TXT":
		txts, err := r.LookupTXT(ctx, host)
		if err != nil {
			return nil, err
		}
		return txts, nil
	default:
		return nil, fmt.Errorf("unsupported query type %q (expected A, AAAA, CNAME, or TXT)", qtype)
	}
}

func netLookupWithFallback(ctx context.Context, host, qtype string) ([]string, error) {
	return netLookupWithResolvers(ctx, net.DefaultResolver, host, qtype)
}

func netLookupWithResolvers(ctx context.Context, primary *net.Resolver, host, qtype string) ([]string, error) {
	if hasControlChars(host) {
		return nil, errors.New("host contains control characters")
	}
	host = strings.TrimSpace(stripIPv6Brackets(host))
	if host == "" {
		return nil, errors.New("host is empty")
	}
	qtype = strings.ToUpper(strings.TrimSpace(qtype))
	if qtype == "" {
		qtype = "A"
	}
	switch qtype {
	case "A", "AAAA", "CNAME", "TXT":
	default:
		return nil, fmt.Errorf("unsupported query type %q (expected A, AAAA, CNAME, or TXT)", qtype)
	}

	if primary == nil {
		primary = net.DefaultResolver
	}
	records, err := lookupRecords(ctx, primary, host, qtype)
	if err != nil && ctx.Err() == nil {
		if fb := netFallbackResolver(); fb != nil {
			if fbRecords, fbErr := lookupRecords(ctx, fb, host, qtype); fbErr == nil {
				records = fbRecords
				err = nil
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if len(records) > maxDNSRecords {
		records = records[:maxDNSRecords]
	}
	return records, nil
}

func dialTCPGuarded(ctx context.Context, host string, port int) (net.Conn, error) {
	if err := isBlockedNetTarget(host, port); err != nil {
		return nil, err
	}
	cleanHost := stripIPv6Brackets(strings.TrimSpace(host))
	target := net.JoinHostPort(cleanHost, strconv.Itoa(port))
	d := &net.Dialer{
		Control: netDialControl,
	}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err == nil || ctx.Err() != nil {
		return conn, err
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		return nil, err
	}
	if _, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
		return nil, err
	}
	fb := netFallbackResolver()
	if fb == nil {
		return nil, err
	}
	addrs, fbErr := fb.LookupHost(ctx, cleanHost)
	if fbErr != nil || len(addrs) == 0 {
		return nil, err
	}
	var lastErr error = err
	for _, ip := range addrs {
		if ctx.Err() != nil {
			break
		}
		fbConn, dErr := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if dErr == nil {
			return fbConn, nil
		}
		lastErr = dErr
	}
	return nil, lastErr
}

func buildWOLMagicPacket(mac string) ([]byte, error) {
	mac = strings.TrimSpace(mac)
	if len(mac) != 17 {
		return nil, errors.New("invalid MAC address format (expected AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF)")
	}
	sep := mac[2]
	if sep != ':' && sep != '-' {
		return nil, errors.New("invalid MAC address separator (expected ':' or '-')")
	}
	parts := strings.Split(mac, string(sep))
	if len(parts) != 6 {
		return nil, errors.New("invalid MAC address format (expected 6 hex octets)")
	}
	var raw [6]byte
	for i, part := range parts {
		if len(part) != 2 {
			return nil, errors.New("invalid MAC address octet length")
		}
		b, err := hex.DecodeString(part)
		if err != nil || len(b) != 1 {
			return nil, errors.New("invalid MAC address hex digit")
		}
		raw[i] = b[0]
	}
	pkt := make([]byte, 102)
	for i := 0; i < 6; i++ {
		pkt[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(pkt[6+i*6:], raw[:])
	}
	return pkt, nil
}

func validateWOLBroadcast(broadcast string) (netip.Addr, error) {
	broadcast = strings.TrimSpace(broadcast)
	if broadcast == "" {
		broadcast = defaultWOLBcast
	}
	addr, err := netip.ParseAddr(broadcast)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("invalid IPv4 broadcast address %q", broadcast)
	}
	return addr, nil
}

func sendWOLPacket(packet []byte, ip netip.Addr, port int) error {
	raddr := &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: port}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetWriteDeadline(time.Now().Add(wolTimeout)); err != nil {
		return err
	}
	n, err := conn.Write(packet)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return fmt.Errorf("short WOL UDP write: %d/%d", n, len(packet))
	}
	return nil
}

func isCertVerifyError(err error) bool {
	if err == nil {
		return false
	}
	var certVerifyErr *tls.CertificateVerificationError
	if errors.As(err, &certVerifyErr) {
		return true
	}
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	var sr x509.SystemRootsError
	return errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) || errors.As(err, &sr)
}

type netProbeTarget struct {
	Host string
	Port int
	Name string
}

type netProbeResult struct {
	Host      string
	Port      int
	Name      string
	OK        bool
	LatencyMs int64
	Err       string
}

func (e *luaEngine) newLuaNetModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("dial_tcp", L.NewFunction(e.luaNetDialTCP))
	mod.RawSetString("probe_tcp", L.NewFunction(e.luaNetProbeTCP))
	mod.RawSetString("resolve", L.NewFunction(e.luaNetResolve))
	mod.RawSetString("wol", L.NewFunction(e.luaNetWOL))
	mod.RawSetString("tls_info", L.NewFunction(e.luaNetTLSInfo))
	return mod
}

func (e *luaEngine) luaNetDialTCP(L *lua.LState) int {
	host := L.CheckString(1)
	port := L.CheckInt(2)
	timeout := clampNetTimeout(L.OptInt(3, 0), defaultNetTimeout)

	res := L.NewTable()
	if err := isBlockedNetTarget(host, port); err != nil {
		res.RawSetString("ok", lua.LBool(false))
		res.RawSetString("error", lua.LString(err.Error()))
		L.Push(res)
		return 1
	}

	ctx, cancel := context.WithTimeout(e.luaCallContext(L), timeout)
	defer cancel()

	start := time.Now()
	conn, err := dialTCPGuarded(ctx, host, port)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		res.RawSetString("ok", lua.LBool(false))
		res.RawSetString("error", lua.LString(err.Error()))
		L.Push(res)
		return 1
	}
	_ = conn.Close()
	res.RawSetString("ok", lua.LBool(true))
	res.RawSetString("latency_ms", lua.LNumber(latency))
	L.Push(res)
	return 1
}

func (e *luaEngine) luaNetProbeTCP(L *lua.LState) int {
	tbl := L.CheckTable(1)
	timeout := clampNetTimeout(L.OptInt(2, 0), defaultNetTimeout)

	n := tbl.Len()
	if n <= 0 {
		L.Push(lua.LNil)
		L.Push(lua.LString("targets must be a non-empty array"))
		return 2
	}
	if n > maxProbeTargets {
		L.Push(lua.LNil)
		L.Push(lua.LString(fmt.Sprintf("too many targets (%d, max %d)", n, maxProbeTargets)))
		return 2
	}

	targets := make([]netProbeTarget, n)
	for i := 1; i <= n; i++ {
		entry, ok := tbl.RawGetInt(i).(*lua.LTable)
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString(fmt.Sprintf("target[%d] must be a table", i)))
			return 2
		}
		host := luaTableString(entry, "host")
		name := luaTableString(entry, "name")
		port := 0
		if pv, ok := entry.RawGetString("port").(lua.LNumber); ok && float64(int(pv)) == float64(pv) {
			port = int(pv)
		}
		targets[i-1] = netProbeTarget{Host: host, Port: port, Name: name}
	}

	results := make([]netProbeResult, n)
	ctx, cancel := context.WithTimeout(e.luaCallContext(L), timeout)
	defer cancel()

	workers := probeWorkers
	if n < workers {
		workers = n
	}
	jobs := make(chan int, n)
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				t := targets[idx]
				r := netProbeResult{Host: t.Host, Port: t.Port, Name: t.Name}
				if err := isBlockedNetTarget(t.Host, t.Port); err != nil {
					r.Err = err.Error()
					results[idx] = r
					continue
				}
				start := time.Now()
				conn, err := dialTCPGuarded(ctx, t.Host, t.Port)
				elapsed := time.Since(start).Milliseconds()
				if err != nil {
					r.Err = err.Error()
				} else {
					_ = conn.Close()
					r.OK = true
					r.LatencyMs = elapsed
				}
				results[idx] = r
			}
		}()
	}
	wg.Wait()

	out := L.NewTable()
	for i, r := range results {
		row := L.NewTable()
		row.RawSetString("host", lua.LString(r.Host))
		row.RawSetString("port", lua.LNumber(r.Port))
		if r.Name != "" {
			row.RawSetString("name", lua.LString(r.Name))
		}
		row.RawSetString("ok", lua.LBool(r.OK))
		if r.OK {
			row.RawSetString("latency_ms", lua.LNumber(r.LatencyMs))
		} else {
			row.RawSetString("error", lua.LString(r.Err))
		}
		out.RawSetInt(i+1, row)
	}
	L.Push(out)
	return 1
}

func (e *luaEngine) luaNetResolve(L *lua.LState) int {
	host := L.CheckString(1)
	qtype := L.OptString(2, "A")
	timeout := clampNetTimeout(L.OptInt(3, 0), defaultNetTimeout)

	ctx, cancel := context.WithTimeout(e.luaCallContext(L), timeout)
	defer cancel()

	start := time.Now()
	records, err := netLookupWithFallback(ctx, host, qtype)
	latency := time.Since(start).Milliseconds()

	res := L.NewTable()
	if err != nil {
		res.RawSetString("ok", lua.LBool(false))
		res.RawSetString("error", lua.LString(err.Error()))
		L.Push(res)
		return 1
	}
	recTbl := L.NewTable()
	for i, rec := range records {
		recTbl.RawSetInt(i+1, lua.LString(rec))
	}
	res.RawSetString("ok", lua.LBool(true))
	res.RawSetString("records", recTbl)
	res.RawSetString("latency_ms", lua.LNumber(latency))
	L.Push(res)
	return 1
}

func (e *luaEngine) luaNetWOL(L *lua.LState) int {
	mac := L.CheckString(1)
	broadcast := L.OptString(2, defaultWOLBcast)

	pkt, err := buildWOLMagicPacket(mac)
	if err != nil {
		L.Push(lua.LBool(false))
		L.Push(lua.LString(err.Error()))
		return 2
	}
	ip, err := validateWOLBroadcast(broadcast)
	if err != nil {
		L.Push(lua.LBool(false))
		L.Push(lua.LString(err.Error()))
		return 2
	}
	if err := sendWOLPacket(pkt, ip, wolPort); err != nil {
		L.Push(lua.LBool(false))
		L.Push(lua.LString(err.Error()))
		return 2
	}
	L.Push(lua.LBool(true))
	return 1
}

func (e *luaEngine) luaNetTLSInfo(L *lua.LState) int {
	host := L.CheckString(1)
	port := L.OptInt(2, 443)
	timeout := clampNetTimeout(L.OptInt(3, 0), defaultTLSTimeout)

	res := L.NewTable()
	if err := isBlockedNetTarget(host, port); err != nil {
		res.RawSetString("ok", lua.LBool(false))
		res.RawSetString("error", lua.LString(err.Error()))
		L.Push(res)
		return 1
	}

	ctx, cancel := context.WithTimeout(e.luaCallContext(L), timeout)
	defer cancel()

	cleanHost := stripIPv6Brackets(strings.TrimSpace(host))
	dialTLS := func(insecure bool) (*tls.ConnectionState, error) {
		rawConn, err := dialTCPGuarded(ctx, cleanHost, port)
		if err != nil {
			return nil, err
		}
		cfg := &tls.Config{
			ServerName:         cleanHost,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecure,
		}
		tconn := tls.Client(rawConn, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = tconn.Close()
			return nil, err
		}
		state := tconn.ConnectionState()
		_ = tconn.Close()
		return &state, nil
	}

	start := time.Now()
	verified := true
	verifyErr := ""
	state, err := dialTLS(false)
	if err != nil && isCertVerifyError(err) && ctx.Err() == nil {
		verified = false
		verifyErr = err.Error()
		state, err = dialTLS(true)
	}
	latency := time.Since(start).Milliseconds()

	if err != nil {
		res.RawSetString("ok", lua.LBool(false))
		res.RawSetString("error", lua.LString(err.Error()))
		L.Push(res)
		return 1
	}
	if state == nil || len(state.PeerCertificates) == 0 {
		res.RawSetString("ok", lua.LBool(false))
		res.RawSetString("error", lua.LString("server presented no peer certificates"))
		L.Push(res)
		return 1
	}

	cert := state.PeerCertificates[0]
	dnsTbl := L.NewTable()
	for i, name := range cert.DNSNames {
		dnsTbl.RawSetInt(i+1, lua.LString(name))
	}
	daysLeft := int(math.Floor(time.Until(cert.NotAfter).Hours() / 24))

	res.RawSetString("ok", lua.LBool(true))
	res.RawSetString("verified", lua.LBool(verified))
	if verifyErr != "" {
		res.RawSetString("verify_error", lua.LString(verifyErr))
	}
	res.RawSetString("subject", lua.LString(cert.Subject.String()))
	res.RawSetString("issuer", lua.LString(cert.Issuer.String()))
	res.RawSetString("dns_names", dnsTbl)
	res.RawSetString("not_before", lua.LString(cert.NotBefore.UTC().Format(time.RFC3339)))
	res.RawSetString("not_after", lua.LString(cert.NotAfter.UTC().Format(time.RFC3339)))
	res.RawSetString("days_left", lua.LNumber(daysLeft))
	res.RawSetString("latency_ms", lua.LNumber(latency))
	L.Push(res)
	return 1
}
