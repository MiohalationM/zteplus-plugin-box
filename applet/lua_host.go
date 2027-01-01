package applet

import (
	"compress/gzip"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"
)

const (
	maxLuaEventListeners = 8
	maxLuaGzipInput      = 4 << 20
	maxLuaGzipOutput     = 8 << 20
	maxLuaGzipDecodeHint = 1 << 20
)

var gzipWriterPool = sync.Pool{}

func (e *luaEngine) newLuaHostModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	getPath := func(path string) lua.LGFunction {
		return func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = e.ctx
			}
			val, err := e.host.GetPath(ctx, path)
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			L.Push(goToLua(L, val))
			return 1
		}
	}
	mod.RawSetString("devices", L.NewFunction(getPath("/v1/devices")))
	mod.RawSetString("network", L.NewFunction(getPath("/v1/network")))
	mod.RawSetString("plugins", L.NewFunction(getPath("/v1/plugins")))
	mod.RawSetString("traffic", L.NewFunction(getPath("/v1/traffic/summary")))
	mod.RawSetString("traffic_devices", L.NewFunction(func(L *lua.LState) int {
		days := L.OptInt(1, 7)
		daily := false
		if b, ok := L.Get(2).(lua.LBool); ok {
			daily = bool(b)
		}
		ctx := L.Context()
		if ctx == nil {
			ctx = e.ctx
		}
		val, err := e.host.GetTrafficDevices(ctx, days, daily)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(goToLua(L, val))
		return 1
	}))
	mod.RawSetString("dns", L.NewFunction(getPath("/v1/dns/stats")))
	mod.RawSetString("system", L.NewFunction(getPath("/v1/system/health")))
	mod.RawSetString("on_event", L.NewFunction(func(L *lua.LState) int {
		fn := L.CheckFunction(1)
		e.eventsMu.Lock()
		if len(e.eventListeners) >= maxLuaEventListeners {
			e.eventsMu.Unlock()
			L.RaiseError("事件监听器数量超过上限（%d）", maxLuaEventListeners)
			return 0
		}
		id := e.nextEventID.Add(1)
		e.eventListeners[id] = fn
		needStart := e.started.Load() && !e.eventStreamOn
		e.eventsMu.Unlock()

		if needStart {
			e.startRegisteredEventStream()
		}
		L.Push(L.NewFunction(func(L *lua.LState) int {
			e.eventsMu.Lock()
			delete(e.eventListeners, id)
			var cancelStream func()
			if len(e.eventListeners) == 0 && e.eventStreamCancel != nil {
				cancelStream = e.eventStreamCancel
				e.eventStreamCancel = nil
				e.eventStreamOn = false
			}
			e.eventsMu.Unlock()
			if cancelStream != nil {
				cancelStream()
			}
			return 0
		}))
		return 1
	}))
	mod.RawSetString("notify", L.NewFunction(func(L *lua.LState) int {
		var title, msg, level, key string
		if tbl, ok := L.Get(1).(*lua.LTable); ok {
			title = luaTableString(tbl, "title")
			msg = luaTableString(tbl, "message")
			if msg == "" {
				msg = luaTableString(tbl, "body")
			}
			level = luaTableString(tbl, "level")
			key = luaTableString(tbl, "key")
			if key == "" {
				key = luaTableString(tbl, "event")
			}
		} else {
			title = L.CheckString(1)
			msg = L.OptString(2, "")
			level = L.OptString(3, "info")
			key = L.OptString(4, "")
		}
		ctx := L.Context()
		if ctx == nil {
			ctx = e.ctx
		}
		if err := e.host.Notify(ctx, title, msg, level, key); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	mod.RawSetString("summary", L.NewFunction(func(L *lua.LState) int {
		text := L.CheckString(1)
		var metrics map[string]string
		if mt, ok := L.Get(2).(*lua.LTable); ok {
			metrics = make(map[string]string)
			mt.ForEach(func(k, v lua.LValue) {
				if len(metrics) < 6 {
					metrics[k.String()] = v.String()
				}
			})
		}
		ctx := L.Context()
		if ctx == nil {
			ctx = e.ctx
		}
		if err := e.host.Summary(ctx, text, metrics); err != nil {
			L.Push(lua.LBool(false))
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LBool(true))
		return 1
	}))
	return mod
}

func computeTOTP(secret string, at time.Time) (string, error) {
	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(secret)))
	if cleaned == "" {
		return "", errors.New("TOTP 密钥不能为空")
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(cleaned, "="))
	if err != nil || len(raw) == 0 {
		return "", errors.New("无效的 Base32 TOTP 密钥")
	}
	counter := uint64(at.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, raw)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f)<<24 |
		uint32(sum[off+1])<<16 |
		uint32(sum[off+2])<<8 |
		uint32(sum[off+3])) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

func (e *luaEngine) newLuaCryptoModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("sha256", L.NewFunction(func(L *lua.LState) int {
		sum := sha256.Sum256([]byte(L.CheckString(1)))
		L.Push(lua.LString(hex.EncodeToString(sum[:])))
		return 1
	}))
	mod.RawSetString("md5", L.NewFunction(func(L *lua.LState) int {
		sum := md5.Sum([]byte(L.CheckString(1)))
		L.Push(lua.LString(hex.EncodeToString(sum[:])))
		return 1
	}))
	mod.RawSetString("hmac_sha256", L.NewFunction(func(L *lua.LState) int {
		key := []byte(L.CheckString(1))
		msg := []byte(L.CheckString(2))
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(msg)
		L.Push(lua.LString(hex.EncodeToString(mac.Sum(nil))))
		return 1
	}))
	mod.RawSetString("hmac_sha1", L.NewFunction(func(L *lua.LState) int {
		key := []byte(L.CheckString(1))
		msg := []byte(L.CheckString(2))
		mac := hmac.New(sha1.New, key)
		_, _ = mac.Write(msg)
		L.Push(lua.LString(hex.EncodeToString(mac.Sum(nil))))
		return 1
	}))
	mod.RawSetString("base64_encode", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(base64.StdEncoding.EncodeToString([]byte(L.CheckString(1)))))
		return 1
	}))
	mod.RawSetString("base64_decode", L.NewFunction(func(L *lua.LState) int {
		raw, err := base64.StdEncoding.DecodeString(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(string(raw)))
		return 1
	}))
	mod.RawSetString("random_hex", L.NewFunction(func(L *lua.LState) int {
		n := L.OptInt(1, 16)
		if n < 1 || n > 64 {
			L.ArgError(1, "random_hex 字节数必须为 1..64")
			return 0
		}
		buf := make([]byte, n)
		if _, err := rand.Read(buf); err != nil {
			L.RaiseError("random_hex: %v", err)
			return 0
		}
		L.Push(lua.LString(hex.EncodeToString(buf)))
		return 1
	}))
	mod.RawSetString("totp", L.NewFunction(func(L *lua.LState) int {
		secret := L.CheckString(1)
		at := time.Now()
		if ts, ok := L.Get(2).(lua.LNumber); ok && ts > 0 {
			at = time.Unix(int64(ts), 0)
		}
		code, err := computeTOTP(secret, at)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(code))
		return 1
	}))
	mod.RawSetString("totp_verify", L.NewFunction(func(L *lua.LState) int {
		secret := L.CheckString(1)
		code := strings.TrimSpace(L.CheckString(2))
		window := L.OptInt(3, 1)
		if window < 0 {
			window = 0
		} else if window > 2 {
			window = 2
		}
		at := time.Now()
		if ts, ok := L.Get(4).(lua.LNumber); ok && ts > 0 {
			at = time.Unix(int64(ts), 0)
		}
		if len(code) != 6 {
			L.Push(lua.LBool(false))
			return 1
		}
		for delta := -window; delta <= window; delta++ {
			cand, err := computeTOTP(secret, at.Add(time.Duration(delta)*30*time.Second))
			if err != nil {
				L.Push(lua.LBool(false))
				L.Push(lua.LString(err.Error()))
				return 2
			}
			if subtle.ConstantTimeCompare([]byte(cand), []byte(code)) == 1 {
				L.Push(lua.LBool(true))
				return 1
			}
		}
		L.Push(lua.LBool(false))
		return 1
	}))
	return mod
}

func (e *luaEngine) newLuaUtilModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("url_encode", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(url.QueryEscape(L.CheckString(1))))
		return 1
	}))
	mod.RawSetString("url_decode", L.NewFunction(func(L *lua.LState) int {
		out, err := url.QueryUnescape(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(out))
		return 1
	}))
	mod.RawSetString("html_escape", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(html.EscapeString(L.CheckString(1))))
		return 1
	}))
	mod.RawSetString("gzip_encode", L.NewFunction(func(L *lua.LState) int {
		raw := L.CheckString(1)
		if len(raw) > maxLuaGzipInput {
			L.Push(lua.LNil)
			L.Push(lua.LString("gzip_encode 输入超过 4 MiB 上限"))
			return 2
		}
		var out strings.Builder
		if hint := len(raw)/2 + 64; hint > 0 {
			out.Grow(min(hint, maxLuaGzipDecodeHint))
		}
		zw, _ := gzipWriterPool.Get().(*gzip.Writer)
		if zw == nil {
			zw = gzip.NewWriter(&out)
		} else {
			zw.Reset(&out)
		}
		_, werr := io.WriteString(zw, raw)
		cerr := zw.Close()
		zw.Reset(io.Discard)
		gzipWriterPool.Put(zw)
		if werr != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(werr.Error()))
			return 2
		}
		if cerr != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(cerr.Error()))
			return 2
		}
		L.Push(lua.LString(out.String()))
		return 1
	}))
	mod.RawSetString("gzip_decode", L.NewFunction(func(L *lua.LState) int {
		raw := L.CheckString(1)
		zr, err := gzip.NewReader(strings.NewReader(raw))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		defer zr.Close()
		var out strings.Builder
		if hint := len(raw) * 4; hint > 0 {
			out.Grow(min(hint, maxLuaGzipDecodeHint))
		}
		var buf [32 << 10]byte
		lr := io.LimitReader(zr, maxLuaGzipOutput+1)
		total := 0
		for {
			n, rerr := lr.Read(buf[:])
			if n > 0 {
				total += n
				if total > maxLuaGzipOutput {
					L.Push(lua.LNil)
					L.Push(lua.LString("gzip_decode 解压体积超过 8 MiB 上限"))
					return 2
				}
				_, _ = out.Write(buf[:n])
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(rerr.Error()))
				return 2
			}
		}
		L.Push(lua.LString(out.String()))
		return 1
	}))
	return mod
}

func (e *luaEngine) newLuaTimerModule(L *lua.LState) *lua.LTable {
	mod := L.NewTable()
	register := func(every bool) lua.LGFunction {
		return func(L *lua.LState) int {
			ms := L.CheckInt(1)
			fn := L.CheckFunction(2)
			if ms < luaMinTimerMs {
				L.ArgError(1, "定时间隔至少为 200ms")
				return 0
			}
			e.timersMu.Lock()
			if len(e.timers) >= luaMaxTimers {
				e.timersMu.Unlock()
				L.RaiseError("定时器数量超过上限（%d）", luaMaxTimers)
				return 0
			}
			id := e.nextTimer.Add(1)
			spec := &luaTimerSpec{
				id:       id,
				every:    every,
				interval: time.Duration(ms) * time.Millisecond,
				fn:       fn,
				stopCh:   make(chan struct{}),
			}
			e.timers[id] = spec
			started := e.started.Load()
			e.timersMu.Unlock()

			if started {
				e.launchTimer(spec)
			}
			L.Push(L.NewFunction(func(L *lua.LState) int {
				e.timersMu.Lock()
				delete(e.timers, id)
				e.timersMu.Unlock()
				spec.stop()
				return 0
			}))
			return 1
		}
	}
	mod.RawSetString("every", L.NewFunction(register(true)))
	mod.RawSetString("after", L.NewFunction(register(false)))
	return mod
}
