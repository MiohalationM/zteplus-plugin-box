package applet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type hostClient struct {
	baseURL   string
	notifyURL string
	token     string
	http      *http.Client
}

func newHostClientFromEnv() *hostClient {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("RPKG_HOST_API")), "/")
	notify := strings.TrimSpace(os.Getenv("RPKG_NOTIFY_URL"))
	token := strings.TrimSpace(os.Getenv("RPKG_HOST_TOKEN"))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("RPKG_NOTIFY_TOKEN"))
	}
	if !isLoopbackHTTPURL(base) {
		base = ""
	}
	if !isLoopbackHTTPURL(notify) {
		notify = ""
	}
	return &hostClient{
		baseURL:   base,
		notifyURL: notify,
		token:     token,
		http: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy:             nil,
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func isLoopbackHTTPURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || strings.ToLower(u.Scheme) != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

func (c *hostClient) callJSON(ctx context.Context, method, fullURL string, reqBody any) (any, error) {
	if fullURL == "" || c.token == "" {
		return nil, errors.New("宿主能力桥未启用（缺少 RPKG_HOST_API / RPKG_HOST_TOKEN）")
	}
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("宿主接口返回 HTTP %d: %s", resp.StatusCode, msg)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{"ok": true}, nil
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		return string(data), nil
	}
	return out, nil
}

func (c *hostClient) GetPath(ctx context.Context, relPath string) (any, error) {
	if c.baseURL == "" {
		return nil, errors.New("宿主能力桥未启用（缺少 RPKG_HOST_API）")
	}
	return c.callJSON(ctx, http.MethodGet, c.baseURL+relPath, nil)
}

func (c *hostClient) GetTrafficSummary(ctx context.Context) (any, error) {
	return c.GetPath(ctx, "/v1/traffic/summary")
}

func (c *hostClient) GetTrafficDevices(ctx context.Context, days int, includeDaily bool) (any, error) {
	if days <= 0 {
		days = 7
	} else if days > 30 {
		days = 30
	}
	rel := "/v1/traffic/devices?days=" + strconv.Itoa(days)
	if includeDaily {
		rel += "&daily=1"
	}
	return c.GetPath(ctx, rel)
}

func (c *hostClient) GetDNSStats(ctx context.Context) (any, error) {
	return c.GetPath(ctx, "/v1/dns/stats")
}

func (c *hostClient) GetSystemHealth(ctx context.Context) (any, error) {
	return c.GetPath(ctx, "/v1/system/health")
}

func (c *hostClient) Notify(ctx context.Context, title, message, level, key string) error {
	target := c.notifyURL
	if target == "" && c.baseURL != "" {
		target = c.baseURL + "/notify"
	}
	if target == "" {
		return errors.New("宿主通知桥未启用（需在 manifest.host_api 声明 notify）")
	}
	if strings.TrimSpace(level) == "" {
		level = "info"
	}
	msg := strings.TrimSpace(message)
	if msg == "" {
		msg = strings.TrimSpace(title)
	}
	payload := map[string]string{
		"title":   title,
		"message": msg,
		"level":   level,
	}
	if strings.TrimSpace(key) != "" {
		payload["key"] = strings.TrimSpace(key)
	}
	_, err := c.callJSON(ctx, http.MethodPost, target, payload)
	return err
}

func (c *hostClient) Summary(ctx context.Context, text string, metrics map[string]string) error {
	if c.baseURL == "" {
		return errors.New("宿主能力桥未启用（需在 manifest.host_api 声明 summary:write）")
	}
	payload := map[string]any{"text": text}
	if len(metrics) > 0 {
		clean := make(map[string]string, min(len(metrics), 6))
		for k, v := range metrics {
			if len(clean) >= 6 {
				break
			}
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k != "" && v != "" {
				clean[k] = v
			}
		}
		if len(clean) > 0 {
			payload["metrics"] = clean
		}
	}
	_, err := c.callJSON(ctx, http.MethodPost, c.baseURL+"/v1/summary", payload)
	return err
}

// StreamEvents connects to $RPKG_HOST_API/v1/events (scope events:sub) and
// invokes onEvent for each decoded JSON SSE event until ctx cancels or the
// stream closes/errors.
func (c *hostClient) StreamEvents(ctx context.Context, onEvent func(ev map[string]any)) error {
	if c.baseURL == "" || c.token == "" {
		return errors.New("宿主事件流未启用（缺少 RPKG_HOST_API / RPKG_HOST_TOKEN）")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "text/event-stream")

	streamTransport := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	defer streamTransport.CloseIdleConnections()
	streamClient := &http.Client{
		Transport: streamTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := streamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("宿主事件流返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 4096), 64<<10)
	var (
		eventName string
		dataLines []string
	)
	flush := func() {
		if len(dataLines) == 0 {
			eventName = ""
			return
		}
		raw := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		evType := eventName
		eventName = ""
		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
			obj = map[string]any{"type": evType, "raw": raw}
		}
		if _, ok := obj["type"]; !ok && evType != "" {
			obj["type"] = evType
		}
		if onEvent != nil {
			onEvent(obj)
		}
	}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue // heartbeat comment
		}
		if v, ok := strings.CutPrefix(line, "event:"); ok {
			eventName = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimSpace(v))
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return err
	}
	return io.EOF
}
