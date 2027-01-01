package applet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"
)

func TestQRVersionSpecsAndCapacity(t *testing.T) {
	expectedMax := []int{17, 32, 53, 78, 106, 134, 154, 192, 230, 271}
	if len(qrVersionsL) != len(expectedMax) {
		t.Fatalf("expected 10 versions, got %d", len(qrVersionsL))
	}
	for i, spec := range qrVersionsL {
		wantVer := i + 1
		if spec.version != wantVer {
			t.Fatalf("index %d: version=%d, want %d", i, spec.version, wantVer)
		}
		if spec.size != 17+4*wantVer {
			t.Fatalf("V%d: size=%d, want %d", wantVer, spec.size, 17+4*wantVer)
		}
		if gotData := spec.g1Blocks*spec.g1Data + spec.g2Blocks*spec.g2Data; gotData != spec.dataBytes {
			t.Fatalf("V%d: block data sum=%d, want %d", wantVer, gotData, spec.dataBytes)
		}
		totalBlocks := spec.g1Blocks + spec.g2Blocks
		if gotTotal := spec.dataBytes + totalBlocks*spec.ecPerBlock; gotTotal != spec.totalCodeword {
			t.Fatalf("V%d: total codeword=%d, want %d", wantVer, gotTotal, spec.totalCodeword)
		}
		if gotMax := spec.maxBytePayload(); gotMax != expectedMax[i] {
			t.Fatalf("V%d: maxBytePayload=%d, want %d", wantVer, gotMax, expectedMax[i])
		}

		// Verify exact non-function module count equals totalCodeword*8 + remBits.
		n := spec.size
		base := make([]bool, n*n)
		isFunc := make([]bool, n*n)
		for k := 0; k < n; k++ {
			setFuncFlat(base, isFunc, n, 6, k, k%2 == 0)
			setFuncFlat(base, isFunc, n, k, 6, k%2 == 0)
		}
		drawFinderFlat(base, isFunc, n, 0, 0)
		drawFinderFlat(base, isFunc, n, 0, n-7)
		drawFinderFlat(base, isFunc, n, n-7, 0)
		numAlign := len(spec.alignCenters)
		for r := 0; r < numAlign; r++ {
			for c := 0; c < numAlign; c++ {
				if (r == 0 && c == 0) || (r == 0 && c == numAlign-1) || (r == numAlign-1 && c == 0) {
					continue
				}
				drawAlignmentFlat(base, isFunc, n, spec.alignCenters[r], spec.alignCenters[c])
			}
		}
		drawFormatBitsFlat(base, isFunc, n, 0)
		drawVersionBitsFlat(base, isFunc, n, spec.version)

		free := 0
		for _, fn := range isFunc {
			if !fn {
				free++
			}
		}
		wantFree := spec.totalCodeword*8 + spec.remBits
		if free != wantFree {
			t.Fatalf("V%d: free data modules=%d, want %d", wantVer, free, wantFree)
		}
	}
}

func TestQRVersionInfoBCHAndPlacement(t *testing.T) {
	vectors := map[int]int{
		7:  0x07C94,
		8:  0x085BC,
		9:  0x09A99,
		10: 0x0A4D3,
	}
	payloadLens := map[int]int{
		7:  150,
		8:  180,
		9:  220,
		10: 271,
	}
	for ver, wantBits := range vectors {
		if got := bchVersionBits(ver); got != wantBits {
			t.Fatalf("bchVersionBits(%d) = 0x%05X, want 0x%05X", ver, got, wantBits)
		}
		m, err := encodeQR(strings.Repeat("A", payloadLens[ver]))
		if err != nil {
			t.Fatalf("encodeQR V%d failed: %v", ver, err)
		}
		if m.version != ver {
			t.Fatalf("got version %d, want %d", m.version, ver)
		}
		for i := 0; i < 18; i++ {
			wantDark := ((wantBits >> uint(i)) & 1) != 0
			a := m.size - 11 + i%3
			b := i / 3
			if m.at(a, b) != wantDark {
				t.Fatalf("V%d bottom-left version bit %d at (%d,%d) = %v, want %v", ver, i, a, b, m.at(a, b), wantDark)
			}
			if m.at(b, a) != wantDark {
				t.Fatalf("V%d top-right version bit %d at (%d,%d) = %v, want %v", ver, i, b, a, m.at(b, a), wantDark)
			}
		}
	}
}

func TestQRHeaderAndV10Interleaving(t *testing.T) {
	// V9 uses 8-bit count indicator.
	v9Spec, err := selectQRVersion(230)
	if err != nil || v9Spec.version != 9 {
		t.Fatalf("selectQRVersion(230) = V%d, %v", v9Spec.version, err)
	}
	v9CW := buildDataCodewords(bytes.Repeat([]byte{0x41}, 230), v9Spec)
	// Mode 0100 + len 0xE6 (230) + first nibble of 0x41 -> 0x4E, 0x64.
	if v9CW[0] != 0x4E || v9CW[1] != 0x64 {
		t.Fatalf("V9 header codewords = %02X %02X, want 4E 64", v9CW[0], v9CW[1])
	}

	// V10 uses 16-bit count indicator.
	v10Spec, err := selectQRVersion(271)
	if err != nil || v10Spec.version != 10 {
		t.Fatalf("selectQRVersion(271) = V%d, %v", v10Spec.version, err)
	}
	v10Payload := bytes.Repeat([]byte{0x41}, 271)
	v10CW := buildDataCodewords(v10Payload, v10Spec)
	// Mode 0100 + 16-bit len 0x010F (271) + first nibble of 0x41 -> 0x40, 0x10, 0xF4.
	if v10CW[0] != 0x40 || v10CW[1] != 0x10 || v10CW[2] != 0xF4 {
		t.Fatalf("V10 header codewords = %02X %02X %02X, want 40 10 F4", v10CW[0], v10CW[1], v10CW[2])
	}

	// Verify V10 Group 1 (2x68) + Group 2 (2x69) interleaving with sequential sentinel data.
	seq := make([]byte, v10Spec.dataBytes)
	for i := range seq {
		seq[i] = byte(i)
	}
	inter := interleaveWithECC(seq, v10Spec)
	if len(inter) != 346 {
		t.Fatalf("V10 interleaved len=%d, want 346", len(inter))
	}
	// First 4 interleaved bytes: block0[0]=0, block1[0]=68, block2[0]=136, block3[0]=205.
	wantHead := []byte{0, 68, 136, 205}
	if !bytes.Equal(inter[:4], wantHead) {
		t.Fatalf("V10 interleaved head=%v, want %v", inter[:4], wantHead)
	}
	// Last 2 data bytes (index 272, 273) must be the extra 69th byte from Group 2 blocks: 204 and 273%256=17.
	if inter[272] != seq[136+68] || inter[273] != seq[136+69+68] {
		t.Fatalf("V10 extra G2 bytes = [%d %d], want [%d %d]", inter[272], inter[273], seq[204], seq[273])
	}
	// Verify first EC byte of each block is placed at 274..277.
	gen := rsGeneratorPoly(v10Spec.ecPerBlock)
	for b, slice := range [][]byte{seq[0:68], seq[68:136], seq[136:205], seq[205:274]} {
		wantEC := rsComputeRemainder(slice, gen)
		if inter[274+b] != wantEC[0] {
			t.Fatalf("V10 block %d EC[0]=%d, want %d", b, inter[274+b], wantEC[0])
		}
	}

	// Verify capacity boundaries.
	if _, err := selectQRVersion(0); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := selectQRVersion(272); err == nil {
		t.Fatal("expected error for 272 bytes (> V10 max 271)")
	}
	for _, tc := range []struct {
		n    int
		want int
	}{
		{1, 1}, {17, 1}, {18, 2}, {32, 2}, {33, 3}, {53, 3}, {54, 4}, {78, 4},
		{79, 5}, {106, 5}, {107, 6}, {134, 6}, {135, 7}, {154, 7}, {155, 8},
		{192, 8}, {193, 9}, {230, 9}, {231, 10}, {271, 10},
	} {
		sp, err := selectQRVersion(tc.n)
		if err != nil || sp.version != tc.want {
			t.Fatalf("selectQRVersion(%d) = V%d, %v (want V%d)", tc.n, sp.version, err, tc.want)
		}
	}
}

func TestQRSVGSafetyAndDataURI(t *testing.T) {
	malicious := `"><script>alert(1)</script>`
	svg, err := renderQRSVG(malicious)
	if err != nil {
		t.Fatalf("renderQRSVG failed: %v", err)
	}
	if !strings.Contains(svg, `aria-label="QR Code"`) {
		t.Fatalf("missing generic aria-label in SVG: %s", svg[:min(len(svg), 200)])
	}
	if strings.Contains(svg, "script") || strings.Contains(svg, "alert") {
		t.Fatalf("user text leaked into SVG output")
	}
	if !strings.Contains(svg, `fill="#ffffff"`) || !strings.Contains(svg, `fill="#111214"`) {
		t.Fatalf("missing expected background/foreground colors")
	}
	// V2 (25) for 27 bytes + 4*2 quiet zone = 33 viewBox.
	if !strings.Contains(svg, `viewBox="0 0 33 33"`) {
		t.Fatalf("unexpected viewBox in SVG: %s", svg[:min(len(svg), 120)])
	}

	uri, err := qrDataURI(malicious)
	if err != nil {
		t.Fatalf("qrDataURI failed: %v", err)
	}
	const prefix = "data:image/svg+xml;base64,"
	if !strings.HasPrefix(uri, prefix) {
		t.Fatalf("unexpected data URI prefix")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, prefix))
	if err != nil {
		t.Fatalf("decode data URI failed: %v", err)
	}
	if string(decoded) != svg {
		t.Fatalf("decoded data URI SVG does not match renderQRSVG output")
	}
}

func TestQRLuaModuleAndCLI(t *testing.T) {
	eng := &luaEngine{ctx: context.Background()}
	L := lua.NewState()
	defer L.Close()
	L.SetGlobal("qr", eng.newLuaQRModule(L))

	if err := L.DoString(`
		local svg, err = qr.svg("hello")
		assert(err == nil and svg ~= nil and string.find(svg, 'aria%-label="QR Code"'), "svg failed")
		local uri, uerr = qr.data_uri("hello")
		assert(uerr == nil and uri ~= nil and string.find(uri, "^data:image/svg%+xml;base64,"), "data_uri failed")
		local bad, berr = qr.svg(string.rep("x", 272))
		assert(bad == nil and berr ~= nil, "expected error for >271 bytes")
		local ebad, eerr = qr.svg("")
		assert(ebad == nil and eerr ~= nil, "expected error for empty input")
	`); err != nil {
		t.Fatalf("lua qr test failed: %v", err)
	}

	tmpDir := t.TempDir()
	svgOut := filepath.Join(tmpDir, "out.svg")
	if code := runQRCLI([]string{"-o", svgOut, "https://example.invalid/test"}); code != 0 {
		t.Fatalf("runQRCLI -o svg exit=%d, want 0", code)
	}
	data, err := os.ReadFile(svgOut)
	if err != nil {
		t.Fatalf("read out.svg: %v", err)
	}
	if !strings.HasPrefix(string(data), "<svg ") || !strings.Contains(string(data), `aria-label="QR Code"`) {
		t.Fatalf("unexpected out.svg content")
	}

	uriOut := filepath.Join(tmpDir, "out.uri")
	origStdin := os.Stdin
	defer func() { os.Stdin = origStdin }()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("stdin-payload\r\n")
	_ = w.Close()
	os.Stdin = r
	if code := runQRCLI([]string{"-data-uri", "-o", uriOut, "-"}); code != 0 {
		t.Fatalf("runQRCLI stdin -data-uri exit=%d, want 0", code)
	}
	_ = r.Close()
	uriBytes, err := os.ReadFile(uriOut)
	if err != nil {
		t.Fatal(err)
	}
	wantURI, err := qrDataURI("stdin-payload")
	if err != nil {
		t.Fatal(err)
	}
	if string(uriBytes) != wantURI {
		t.Fatalf("stdin CRLF stripping mismatch")
	}

	// Reject stdin > 1024 bytes.
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write(bytes.Repeat([]byte("A"), 1025))
	_ = w2.Close()
	os.Stdin = r2
	if code := runQRCLI([]string{"-o", filepath.Join(tmpDir, "too-big.svg"), "-"}); code == 0 {
		t.Fatalf("expected non-zero exit for stdin > 1024 bytes")
	}
	_ = r2.Close()

	// Missing positional arg.
	if code := runQRCLI([]string{}); code != 2 {
		t.Fatalf("expected exit 2 for missing arg, got %d", code)
	}
}

func TestNetBlockedTargetAndDialProbe(t *testing.T) {
	t.Setenv("RPKG_HOST_API", "http://127.0.0.1:18080")

	for _, tc := range []struct {
		host    string
		port    int
		blocked bool
	}{
		{"", 80, true},
		{"127.0.0.1\n", 80, true},
		{"127.0.0.1", 0, true},
		{"127.0.0.1", 65536, true},
		{"127.0.0.1", 18080, true},
		{"localhost", 18080, true},
		{"::1", 18080, true},
		{"[::1]", 18080, true},
		{"::ffff:127.0.0.1", 18080, true},
		{"127.0.0.1", 18081, false},
		{"192.0.2.1", 18080, false},
	} {
		err := isBlockedNetTarget(tc.host, tc.port)
		if (err != nil) != tc.blocked {
			t.Fatalf("isBlockedNetTarget(%q, %d) err=%v, want blocked=%v", tc.host, tc.port, err, tc.blocked)
		}
	}
	if err := netDialControl("tcp", "127.0.0.1:18080", nil); err == nil {
		t.Fatal("expected netDialControl to block host API loopback port")
	}
	if err := netDialControl("tcp6", "[::ffff:127.0.0.1]:18080", nil); err == nil {
		t.Fatal("expected netDialControl to block IPv4-mapped loopback host API port")
	}
	if err := netDialControl("tcp", "127.0.0.1:18081", nil); err != nil {
		t.Fatalf("expected netDialControl to allow non-host-API port, got %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	eng := &luaEngine{ctx: context.Background()}
	L := lua.NewState()
	defer L.Close()
	L.SetGlobal("netmod", eng.newLuaNetModule(L))
	L.SetGlobal("open_port", lua.LNumber(openPort))
	L.SetGlobal("closed_port", lua.LNumber(closedPort))

	if err := L.DoString(`
		local okRes = netmod.dial_tcp("127.0.0.1", open_port, 1000)
		assert(okRes.ok == true and okRes.latency_ms >= 0, "dial_tcp open failed")

		local badRes = netmod.dial_tcp("127.0.0.1", closed_port, 500)
		assert(badRes.ok == false and type(badRes.error) == "string", "dial_tcp closed should fail")

		local blkRes = netmod.dial_tcp("127.0.0.1", 18080, 500)
		assert(blkRes.ok == false and string.find(blkRes.error, "blocked"), "dial_tcp should block host API")

		local results, perr = netmod.probe_tcp({
			{ host = "127.0.0.1", port = open_port, name = "open-svc" },
			{ host = "127.0.0.1", port = closed_port, name = "closed-svc" },
			{ host = "localhost", port = 18080, name = "blocked-svc" },
			{ host = "127.0.0.1", port = open_port },
		}, 1500)
		assert(perr == nil and #results == 4, "probe_tcp length mismatch")
		assert(results[1].name == "open-svc" and results[1].ok == true and results[1].latency_ms >= 0, "probe[1] mismatch")
		assert(results[2].name == "closed-svc" and results[2].ok == false and type(results[2].error) == "string", "probe[2] mismatch")
		assert(results[3].name == "blocked-svc" and results[3].ok == false and string.find(results[3].error, "blocked"), "probe[3] mismatch")
		assert(results[4].name == nil and results[4].ok == true, "probe[4] mismatch")

		local empty, eerr = netmod.probe_tcp({})
		assert(empty == nil and eerr ~= nil, "empty probe_tcp should error")

		local tooMany = {}
		for i = 1, 17 do
			tooMany[i] = { host = "127.0.0.1", port = open_port }
		end
		local over, oerr = netmod.probe_tcp(tooMany)
		assert(over == nil and oerr ~= nil, "17-target probe_tcp should error")
	`); err != nil {
		t.Fatalf("lua dial/probe test failed: %v", err)
	}
}

func startMockDNSServer(t *testing.T, answerIP *[4]byte) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 512)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				continue
			}
			if n < 12 {
				continue
			}
			// Walk question section to echo it cleanly.
			idx := 12
			for idx < n && buf[idx] != 0 {
				l := int(buf[idx])
				if idx+1+l > n {
					idx = n
					break
				}
				idx += 1 + l
			}
			qEnd := idx + 5 // null terminator + QTYPE(2) + QCLASS(2)
			if qEnd > n {
				continue
			}
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[0], buf[1]) // Transaction ID
			if answerIP == nil {
				resp = append(resp, 0x81, 0x83)             // Standard response, NXDOMAIN
				resp = append(resp, 0x00, 0x01, 0x00, 0x00) // QDCOUNT=1, ANCOUNT=0
				resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
				resp = append(resp, buf[12:qEnd]...)        // Original question
			} else {
				resp = append(resp, 0x81, 0x80)             // Standard response, no error
				resp = append(resp, 0x00, 0x01, 0x00, 0x01) // QDCOUNT=1, ANCOUNT=1
				resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
				resp = append(resp, buf[12:qEnd]...)        // Original question
				resp = append(resp, 0xC0, 0x0C)             // Pointer to question name
				resp = append(resp, 0x00, 0x01, 0x00, 0x01) // TYPE=A, CLASS=IN
				var ttl [4]byte
				binary.BigEndian.PutUint32(ttl[:], 60)
				resp = append(resp, ttl[:]...)      // TTL
				resp = append(resp, 0x00, 0x04)     // RDLENGTH=4
				resp = append(resp, answerIP[:]...) // RDATA
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return port, func() {
		close(stop)
		_ = pc.Close()
	}
}

func TestNetResolveAndFallback(t *testing.T) {
	nxPort, stopNX := startMockDNSServer(t, nil)
	defer stopNX()
	ans := [4]byte{203, 0, 113, 42}
	dnsPort, stop := startMockDNSServer(t, &ans)
	defer stop()
	t.Setenv("RPKG_DNS_PORT", strconv.Itoa(dnsPort))

	// Primary mock returns NXDOMAIN; fallback mock on RPKG_DNS_PORT returns 203.0.113.42.
	primary := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(nxPort)))
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	recs, err := netLookupWithResolvers(ctx, primary, "unit.test.invalid", "a")
	if err != nil {
		t.Fatalf("fallback netLookupWithResolvers failed: %v", err)
	}
	if len(recs) != 1 || recs[0] != "203.0.113.42" {
		t.Fatalf("unexpected fallback records: %v", recs)
	}

	eng := &luaEngine{ctx: context.Background()}
	L := lua.NewState()
	defer L.Close()
	L.SetGlobal("netmod", eng.newLuaNetModule(L))

	if err := L.DoString(`
		local bad = netmod.resolve("example.invalid", "MX", 500)
		assert(bad.ok == false and string.find(bad.error, "unsupported"), "expected unsupported qtype error")

		local empty = netmod.resolve("", "A", 500)
		assert(empty.ok == false, "expected empty host error")

		local ctrl = netmod.resolve("bad\nhost", "A", 500)
		assert(ctrl.ok == false, "expected control char error")

		local lit = netmod.resolve("127.0.0.1", "A", 500)
		assert(lit.ok == true and #lit.records == 1 and lit.records[1] == "127.0.0.1" and lit.latency_ms >= 0,
			"expected loopback literal A record")
	`); err != nil {
		t.Fatalf("lua resolve test failed: %v", err)
	}
}

func TestWOLPacketValidationAndSend(t *testing.T) {
	pkt, err := buildWOLMagicPacket("AA:BB:CC:DD:EE:FF")
	if err != nil {
		t.Fatalf("buildWOLMagicPacket colon failed: %v", err)
	}
	pktDash, err := buildWOLMagicPacket("aa-bb-cc-dd-ee-ff")
	if err != nil {
		t.Fatalf("buildWOLMagicPacket dash failed: %v", err)
	}
	if !bytes.Equal(pkt, pktDash) {
		t.Fatal("colon and dash MAC packets differ")
	}
	if len(pkt) != 102 {
		t.Fatalf("packet len=%d, want 102", len(pkt))
	}
	for i := 0; i < 6; i++ {
		if pkt[i] != 0xFF {
			t.Fatalf("pkt[%d]=0x%02X, want 0xFF", i, pkt[i])
		}
	}
	wantMAC := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	for i := 0; i < 16; i++ {
		chunk := pkt[6+i*6 : 6+(i+1)*6]
		if !bytes.Equal(chunk, wantMAC) {
			t.Fatalf("repeat %d = %x, want %x", i, chunk, wantMAC)
		}
	}

	for _, bad := range []string{"", "AA:BB:CC:DD:EE", "AA:BB-CC:DD:EE:FF", "AABB.CCDD.EEFF", "GG:BB:CC:DD:EE:FF"} {
		if _, err := buildWOLMagicPacket(bad); err == nil {
			t.Fatalf("expected error for invalid MAC %q", bad)
		}
	}

	if ip, err := validateWOLBroadcast(""); err != nil || ip.String() != "255.255.255.255" {
		t.Fatalf("default broadcast = %v, %v", ip, err)
	}
	for _, bad := range []string{"::1", "broadcast.local", "192.168.1.0/24", "999.0.0.1"} {
		if _, err := validateWOLBroadcast(bad); err == nil {
			t.Fatalf("expected error for invalid broadcast %q", bad)
		}
	}

	// Verify UDP packet transmission against a local UDP listener.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ip, err := validateWOLBroadcast("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := sendWOLPacket(pkt, ip, port); err != nil {
		t.Fatalf("sendWOLPacket failed: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("udp read failed: %v", err)
	}
	if !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("received UDP payload mismatch (len=%d)", n)
	}

	eng := &luaEngine{ctx: context.Background()}
	L := lua.NewState()
	defer L.Close()
	L.SetGlobal("netmod", eng.newLuaNetModule(L))
	if err := L.DoString(`
		local ok, err = netmod.wol("invalid-mac")
		assert(ok == false and err ~= nil, "expected bad MAC failure")
		local ok2, err2 = netmod.wol("AA:BB:CC:DD:EE:FF", "not-an-ipv4")
		assert(ok2 == false and err2 ~= nil, "expected bad broadcast failure")
		local ok3, err3 = netmod.wol("AA:BB:CC:DD:EE:FF", "::1")
		assert(ok3 == false and err3 ~= nil, "expected IPv6 broadcast rejection")
	`); err != nil {
		t.Fatalf("lua wol error-path test failed: %v", err)
	}
}

func makeSelfSignedCert(t *testing.T, cn string, dnsNames []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func startLocalTLSServer(t *testing.T, cert tls.Certificate) (int, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestTLSInfoSelfSignedAndExpired(t *testing.T) {
	now := time.Now().UTC()
	validCert := makeSelfSignedCert(t, "router.local", []string{"router.local", "zte.invalid"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	validPort, stopValid := startLocalTLSServer(t, validCert)
	defer stopValid()

	expiredCert := makeSelfSignedCert(t, "expired.local", []string{"expired.local"}, now.Add(-10*24*time.Hour), now.Add(-2*time.Hour))
	expiredPort, stopExpired := startLocalTLSServer(t, expiredCert)
	defer stopExpired()

	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	go func() {
		for {
			c, aErr := plainLn.Accept()
			if aErr != nil {
				return
			}
			_, _ = fmt.Fprint(c, "HTTP/1.1 200 OK\r\n\r\n")
			_ = c.Close()
		}
	}()
	plainPort := plainLn.Addr().(*net.TCPAddr).Port

	t.Setenv("RPKG_HOST_API", "http://127.0.0.1:18080")

	eng := &luaEngine{ctx: context.Background()}
	L := lua.NewState()
	defer L.Close()
	L.SetGlobal("netmod", eng.newLuaNetModule(L))
	L.SetGlobal("valid_port", lua.LNumber(validPort))
	L.SetGlobal("expired_port", lua.LNumber(expiredPort))
	L.SetGlobal("plain_port", lua.LNumber(plainPort))

	if err := L.DoString(`
		local info = netmod.tls_info("127.0.0.1", valid_port, 3000)
		assert(info.ok == true, "tls_info valid self-signed failed: " .. tostring(info.error))
		assert(info.verified == false, "self-signed cert must report verified=false")
		assert(type(info.verify_error) == "string" and #info.verify_error > 0, "expected verify_error")
		assert(string.find(info.subject, "CN=router.local"), "unexpected subject: " .. tostring(info.subject))
		assert(string.find(info.issuer, "CN=router.local"), "unexpected issuer: " .. tostring(info.issuer))
		assert(#info.dns_names == 2 and info.dns_names[1] == "router.local" and info.dns_names[2] == "zte.invalid", "unexpected dns_names")
		assert(type(info.not_before) == "string" and type(info.not_after) == "string", "missing RFC3339 timestamps")
		assert(info.days_left >= 29 and info.days_left <= 30, "unexpected days_left: " .. tostring(info.days_left))
		assert(info.latency_ms >= 0, "missing latency_ms")

		local exp = netmod.tls_info("127.0.0.1", expired_port, 3000)
		assert(exp.ok == true and exp.verified == false, "expired self-signed should still inspect metadata")
		assert(exp.days_left < 0, "expected negative days_left for expired cert, got " .. tostring(exp.days_left))

		local plain = netmod.tls_info("127.0.0.1", plain_port, 1000)
		assert(plain.ok == false and type(plain.error) == "string", "plain TCP should fail tls_info")

		local blk = netmod.tls_info("127.0.0.1", 18080, 1000)
		assert(blk.ok == false and string.find(blk.error, "blocked"), "tls_info should block host API port")
	`); err != nil {
		t.Fatalf("lua tls_info test failed: %v", err)
	}
}
