# zteplus-plugin-box（ZTEPlus 官方与社区统一公共底座 · 公共组件）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`zteplus-box`** 是 ZTEPlus `v2.1.0+` 官方提供的**唯一统一公共组件底座**（RPKG v1.1 `kind: "runtime"` + `entry_mode: "xz_runtime"`）。

本底座在合编全部 9 款官方插件核心的同时，**直接内置开放社区通用运行时源码（`applet/`，原独立 `zteplus-plugin-runtime` 已合并归档入本仓，避免用户二选一或双装撑爆紧凑机型 16 MiB tmpfs 解压缓存）**。各插件仍以**完全独立的进程、独立 cgroup 与独立权限**运行，共用同一份 Go 运行时与只读代码页缓存：

- **闪存节省 ~82%**：装完这 1 个底座后，9 款官方插件与绝大多数社区轻量插件均只需 **`6–30 KiB`** 薄壳包
- **物理内存（PSS）节省 ~60%**：多进程同时在线时共享一份可执行代码页
- **社区开箱复用，免白名单审核**：社区插件无需编译进本底座，直接声明 `arch: "any"` + `requires_pkg` 依赖 `zteplus-box (>= 2.6.0)`（仅用基础能力亦可写 `>= 2.5.0`），现网面板支持一键自动链式安装与升级

---

## 包含的官方模块与开放社区运行时（`v2.6.0`）

| Applet / 命令 | 源码来源 | 源码版本 | 源码提交 |
|---|---|---|---|
| `lan-speed` | [`MiohalationM/zteplus-plugin-lan-speed`](https://github.com/MiohalationM/zteplus-plugin-lan-speed) | `v1.1.2` | `513800b` |
| `ddns` | [`MiohalationM/zteplus-plugin-ddns`](https://github.com/MiohalationM/zteplus-plugin-ddns) | `v1.1.2` | `25b28bb` |
| `home-dns` | [`MiohalationM/zteplus-plugin-home-dns`](https://github.com/MiohalationM/zteplus-plugin-home-dns) | `v1.1.1` | `4544256` |
| `net-capture` | [`MiohalationM/zteplus-plugin-net-capture`](https://github.com/MiohalationM/zteplus-plugin-net-capture) | `v1.1.1` | `926cd00` |
| `smart-qos` | [`MiohalationM/zteplus-plugin-smart-qos`](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | `v1.2.1` | `82ff4ef` |
| `tailscale-ui` | [`MiohalationM/zteplus-plugin-tailscale`](https://github.com/MiohalationM/zteplus-plugin-tailscale) | `v1.1.2` | `67d2210` |
| `wg-panel` | [`MiohalationM/zteplus-plugin-wireguard`](https://github.com/MiohalationM/zteplus-plugin-wireguard) | `v1.1.1` | `eb96328` |
| `ssh-tunnel` | [`MiohalationM/zteplus-plugin-ssh-tunnel`](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) | `v1.1.2` | `a2e7198` |
| `mcast-relay` | [`MiohalationM/zteplus-plugin-mcast-relay`](https://github.com/MiohalationM/zteplus-plugin-mcast-relay) | `v1.0.0` | `546c5ae` |
| `lua` / `httpd` / `proxy` / `qr` / `fetch` / `json` / `kv` / `notify` | 本仓库 [`applet/`](applet/)（开放通用运行时 `v1.1.0`） | `v1.1.0` | 内置 |

> 注：`tailscale-ui` 为 Tailscale 控制面板进程；`tailscaled` 主守护进程仍由 `tailscale` 插件包的精简/完整变体单独携带。

---

## 8 个开放社区通用命令（`v2.6.0` / 运行时 `v1.1.0`）

### Layer 1 · 7 个零脚本微工具（纯 Shell / 静态页 / 光猫伴侣直接调用）

| 命令 | 用途 | 常用示例 |
|---|---|---|
| `httpd` | 托管 `RPKG_ADMIN_SOCKET`（`0600`）静态页 + `/health` + `/api/config` 原子 JSON 配置读写 | `exec "$RPKG_DEP_BIN" httpd --web "$RPKG_PKG_DIR/web"` |
| `proxy` | 托管 `RPKG_ADMIN_SOCKET` 安全反向代理（仅限私网 RFC1918/CGNAT/ULA，防 SSRF / DNS Rebinding / Cookie 串话 / 宿主 `:9099` 与 MCP/HA 越权；可选 `--cookie-jar` 与显式 `--websocket` 透传） | `exec "$RPKG_DEP_BIN" proxy --target http://192.168.1.1 --rewrite-host --cookie-jar` |
| `qr` | 纯 Go ISO/IEC 18004 二维码生成器（V1–V10，最长 271 字节，支持原始 SVG 与 CSP 安全 `-data-uri`） | `"$RPKG_DEP_BIN" qr -data-uri "https://example.com"` |
| `fetch` | 带系统 CA、冷启动本机 DNS（`:1054`）回退、代理环境变量与 4 MiB 上限的 HTTPS 客户端（禁直连 `$RPKG_HOST_API` 回环端口） | `"$RPKG_DEP_BIN" fetch -f --timeout 10s https://example.com` |
| `json` | JSON 查询 / 改写 / 删除 / 格式化（替代 `jq`） | `"$RPKG_DEP_BIN" json get a.b.0 < data.json` |
| `kv` | 限域 `RPKG_DATA_DIR/kv.json` 的原子键值存储（含空间底线校验） | `"$RPKG_DEP_BIN" kv set last_ip 1.2.3.4` |
| `notify` | 一行调用宿主通知中心（`/notify`）或更新插件状态摘要 | `"$RPKG_DEP_BIN" notify --title "提醒" --message "已同步"` |

### Layer 2 · 安全沙箱 Lua 5.1 引擎（`lua <entry.lua>`）

```sh
#!/bin/sh
set -eu
for rt in "${RPKG_DEP_BIN:-}" "${RPKG_SHARED_BOX:-}"; do
  if [ -x "$rt" ] && "$rt" --has lua >/dev/null 2>&1; then
    exec "$rt" lua "$RPKG_PKG_DIR/app/main.lua"
  fi
done
echo "需要安装官方公共组件 zteplus-box (>= 2.6.0)" >&2
exit 1
```

内置全局对象 **`zte`**：

- **`zte.http`**：
  - `serve_admin(opts)`：监听 `RPKG_ADMIN_SOCKET`（`0600`）或 `127.0.0.1:$RPKG_ADMIN_PORT`；`web_dir` 静态文件、**`proxies` 反向代理前缀表**（支持可选 `websocket = true`，默认关闭，每进程最多 2 条并发、握手 10s / 空闲 120s / 存活 30min）、**`sse` 管理端实时广播路由**（20s 心跳、最多 4 客户端第 5 个返回 503、每客户端队列深 1 保最新快照、单条 ≤ 4 KiB）、**`uploads` 流式大文件上传路由**（32 KiB 固定缓冲直写落盘并算 SHA-256，支持 `multipart/form-data` 与 raw `PUT`/`POST`）均由 Go 层处理不阻塞 Lua 事件循环；默认提供 `GET /health -> 204`。Lua `handler(req)` 支持返回 `{ status, json }`、`{ status, body }` 或 `{ file_data | file_usb | file_runtime | file_pkg, download_name? }`（文件内容不进入 Lua，由 Go 直接传输并原生支持 `Range` 断点续传）。
  - `set_proxy(prefix, opts_or_nil)`：运行时动态挂载、更新或卸载 `serve_admin` 的 Go 层安全反向代理前缀（最多 8 个，禁占 `/health`；卸载时自动断开活跃 WebSocket 连接）。
  - `sse_publish(data, event?)` / `sse_clients()`：向管理端 SSE 订阅者非阻塞广播字符串或 JSON 表，或查询当前在线客户端数。
  - `serve_lan(port, opts)`：严格仅绑定 `RPKG_LAN_IP:<port>`（`1024–65535`）并校验局域网同网段来源（非同网段直接返回 `403`）；支持 `web_dir`、`uploads` 与 `file_*` 下载，禁止挂载 `proxies` 与 `sse`。
  - `fetch(url_or_opts)`：复用引擎级 `http.Transport`（空闲上限 4 / 每主机 2），支持 `http`/`https`、冷启动本机 DNS（`:1054`）回退、超时上限 60s 与响应体上限 8 MiB，禁止直连 `$RPKG_HOST_API` / `$RPKG_NOTIFY_URL` 回环端口。
- **`zte.host`**（对齐宿主 `v2.3.9+` 只读与事件能力桥，令牌不向 Lua 暴露）：
  - 只读查询：`devices()`、`network()`、`plugins()`、`traffic()`、`traffic_devices(days?, daily?)`、`dns()`、`system()`。
  - 实时事件：`on_event(fn)` 订阅宿主 `/v1/events` SSE（自动退避重连，上限 8 个监听器；最后一个监听器退订时立即断开上游连接）。
  - 通知与摘要：`notify(title, message, level?, key?)`（亦兼容表参数及旧 `body`/`event` 键）、`summary(text, metrics?)`（最多 6 组摘要指标）。
- **`zte.net`**（纯 Go 探活，禁原始套接字与宿主回环端口）：`dial_tcp`、`probe_tcp`（1–16 目标 4 并发）、`resolve`（`A`/`AAAA`/`CNAME`/`TXT`，自动 `:1054` 回退）、`wol`、`tls_info`。
- **`zte.qr`**：`svg(text)`、`data_uri(text)`（纯 Go V1–V10，最长 271 字节）。
- **`zte.fs`**：持久化 `*_data` / `read_pkg`（`/Plugin ≥ 2.5 MiB`）、USB 隔离 `usb_available()` / `*_usb`（`≥ 64 MiB`）、易失内存 `runtime_available()` / `*_runtime`（`≥ 8 MiB`，零闪存磨损），全经 Go `os.Root` 强限域。
- **`zte.kv`**（`get`/`set`/`del`/`all`）、**`zte.crypto`**（`sha256`/`md5`/`hmac_sha256`/`hmac_sha1`/`base64_*`/`random_hex`/`totp`/`totp_verify`）、**`zte.util`**（`url_*`/`html_escape`/`gzip_encode`/`gzip_decode` 8 MiB 防炸弹上限）、**`zte.json`**、**`zte.timer`**（上限 16 个）、**`zte.env`**（白名单 `RPKG_*` 含 `RPKG_USB_AVAILABLE`）、限域 `require("mod")`。

### 安全边界

- 默认禁用 Lua 的 `io`、`debug`、`package`、`dofile`、`loadfile`、`load`、`loadstring`、`os.execute`、`os.remove`、`os.rename`、`os.getenv`、`os.exit`（保留 `os.time` / `date` / `clock` / `difftime`）；单事件循环串行调度回调并带超时上下文，默认设置 `GOMEMLIMIT=22MiB` 与 `GOMAXPROCS=1`。
- 反向代理 `proxy` / `proxies` 严格限制私网目标与 DNS Rebinding，剥离宿主浏览器 `Cookie`/`X-CSRF-Token` 与上游 `Set-Cookie`，硬拒本机 `:9099`、`$RPKG_HOST_API` 及 `/api/v1/mcp`、`/api/v1/ha` 路径；响应超限返回 `502` 或中止分块流（绝不静默截断）。

---

## 本地验证与可复现构建

```bash
# 1. 运行内置开放运行时 go vet + -race 单测
bash verify.sh

# 2. 离线构建并 Go/Python 双端验签 zteplus-box .rpkg
ZTEPLUS_ROOT=/path/to/zteplus \
ZTEPLUS_PLUGINS_DIR=/path/to/official-plugins \
bash pack.sh ./zteplus-box-2.6.0-arm64.rpkg
```

## 许可

MIT License（见 [LICENSE](LICENSE)）。包含的 `github.com/yuin/gopher-lua`（MIT）、`golang.zx2c4.com/wireguard/wgctrl`（MIT）等上游依赖遵循各自开源协议。
