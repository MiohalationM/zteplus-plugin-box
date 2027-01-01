package applet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"
)

const (
	maxSSEClients        = 4
	maxSSEEventBytes     = 4 << 10
	sseHeartbeatInterval = 20 * time.Second
	sseWriteTimeout      = 5 * time.Second
)

type sseClient struct {
	ch chan []byte
}

// sseHub manages a bounded single-channel Server-Sent Events broadcast endpoint
// on the authenticated admin server without blocking the Lua event loop.
type sseHub struct {
	mu        sync.Mutex
	path      string
	clients   map[*sseClient]struct{}
	closed    bool
	done      chan struct{}
	closeOnce sync.Once
	heartbeat time.Duration
}

func newSSEHub(rawPath string) (*sseHub, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || !strings.HasPrefix(p, "/") || hasControlChar(p) || strings.ContainsAny(p, "?#\\") {
		return nil, fmt.Errorf("无效的 sse 路径 %q", rawPath)
	}
	cleaned := path.Clean(p)
	if cleaned == "/" || cleaned == "/health" {
		return nil, fmt.Errorf("禁止使用 %q 作为 sse 路径", cleaned)
	}
	return &sseHub{
		path:      cleaned,
		clients:   make(map[*sseClient]struct{}, maxSSEClients),
		done:      make(chan struct{}),
		heartbeat: sseHeartbeatInterval,
	}, nil
}

func formatSSEFrame(event string, payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("SSE 事件内容不能为空")
	}
	if len(payload) > maxSSEEventBytes {
		return nil, fmt.Errorf("SSE 单条事件超过 %d 字节上限", maxSSEEventBytes)
	}
	ev := strings.TrimSpace(event)
	if len(ev) > 64 || hasControlChar(ev) {
		return nil, errors.New("无效的 SSE 事件名")
	}
	var buf bytes.Buffer
	buf.Grow(len(ev) + len(payload) + 32)
	if ev != "" {
		buf.WriteString("event: ")
		buf.WriteString(ev)
		buf.WriteByte('\n')
	}
	lines := strings.Split(strings.ReplaceAll(string(payload), "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		buf.WriteString("data: ")
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func (h *sseHub) Publish(event string, payload []byte) (int, error) {
	frame, err := formatSSEFrame(event, payload)
	if err != nil {
		return 0, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, errors.New("SSE 服务已关闭")
	}
	for c := range h.clients {
		select {
		case c.ch <- frame:
		default:
			// Drop stale snapshot for slow consumer and keep latest frame.
			select {
			case <-c.ch:
			default:
			}
			select {
			case c.ch <- frame:
			default:
			}
		}
	}
	return len(h.clients), nil
}

func (h *sseHub) ClientCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}

func (h *sseHub) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		h.mu.Unlock()
		close(h.done)
	})
}

func (h *sseHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": "streaming_unsupported"})
		return
	}

	client := &sseClient{ch: make(chan []byte, 1)}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		writeJSONResp(w, http.StatusServiceUnavailable, map[string]string{"error": "sse_closed"})
		return
	}
	if len(h.clients) >= maxSSEClients {
		h.mu.Unlock()
		writeJSONResp(w, http.StatusServiceUnavailable, map[string]string{"error": "sse_client_limit"})
		return
	}
	h.clients[client] = struct{}{}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.clients, client)
		h.mu.Unlock()
	}()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Accel-Buffering", "no")

	writeFrame := func(b []byte) error {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		_, err := w.Write(b)
		if err == nil {
			flusher.Flush()
		}
		_ = rc.SetWriteDeadline(time.Time{})
		return err
	}

	if err := writeFrame([]byte(": connected\n\n")); err != nil {
		return
	}

	hbInterval := h.heartbeat
	if hbInterval <= 0 {
		hbInterval = sseHeartbeatInterval
	}
	hb := time.NewTicker(hbInterval)
	defer hb.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.done:
			return
		case <-hb.C:
			if err := writeFrame([]byte(": ping\n\n")); err != nil {
				return
			}
		case frame := <-client.ch:
			if err := writeFrame(frame); err != nil {
				return
			}
		}
	}
}

func (e *luaEngine) luaHTTPSSEPublish(L *lua.LState) int {
	if e.adminSSE == nil {
		L.Push(lua.LNil)
		L.Push(lua.LString("未配置 serve_admin.sse 路由"))
		return 2
	}
	first := L.CheckAny(1)
	var payload []byte
	switch v := first.(type) {
	case lua.LString:
		payload = []byte(string(v))
	case *lua.LTable:
		goVal, err := luaToGo(v, 0)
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
		payload = raw
	default:
		L.ArgError(1, "expected string or table payload")
		return 0
	}
	event := L.OptString(2, "")
	n, err := e.adminSSE.Publish(event, payload)
	if err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(err.Error()))
		return 2
	}
	L.Push(lua.LNumber(n))
	return 1
}

func (e *luaEngine) luaHTTPSSEClients(L *lua.LState) int {
	if e.adminSSE == nil {
		L.Push(lua.LNumber(0))
		return 1
	}
	L.Push(lua.LNumber(e.adminSSE.ClientCount()))
	return 1
}
