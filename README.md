# zteplus-plugin-box（ZTEPlus 官方与社区合体底座 · 公共组件）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`zteplus-box`** 是 ZTEPlus `v2.1.0+` 官方提供的 **合体公共组件底座**（RPKG v1.1 `kind: "runtime"` + `entry_mode: "xz_runtime"`）。

从 **`v2.5.0`** 起，本底座在内置全部 9 款官方插件的同时，**同步向全体社区插件开放通用运行时能力**（安全沙箱 Lua 5.1 引擎 `lua` + 零脚本微工具 `httpd` / `fetch` / `json` / `kv` / `notify`）。各插件仍以**完全独立的进程、独立 cgroup 与独立权限**运行，但共用同一份 Go 运行时与只读代码页缓存：

- **闪存节省 ~82%**：装完这 1 个底座后，9 款官方插件与任意社区轻量插件均只需 `6–30 KiB` 薄壳包
- **物理内存（PSS）节省 ~60%**：多进程同时在线时共享一份可执行代码页
- **社区开箱复用，免白名单审核**：社区插件无需编译进本底座，直接声明 `requires_pkg` 依赖 `zteplus-box (>= 2.5.0)`（或独立精简底座 [`zteplus-runtime`](https://github.com/MiohalationM/zteplus-plugin-runtime)）即可调用 `lua` / `httpd` / `fetch` / `json` / `kv` / `notify`

## 包含的官方模块与通用运行时（`v2.5.2`）

| Applet / 命令 | 官方仓库 | 源码版本 | 源码提交 |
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
| `lua` / `httpd` / `fetch` / `json` / `kv` / `notify` | [`MiohalationM/zteplus-plugin-runtime`](https://github.com/MiohalationM/zteplus-plugin-runtime) | `v1.0.0` | `2ea32df` |

> 注：`tailscale-ui` 为 Tailscale 控制面板进程；`tailscaled` 主守护进程仍由 `tailscale` 插件包的精简/完整变体单独携带。

## 使用方式

1. 升级路由器端 ZTEPlus 至 **`v2.1.0+`**。
2. 在 Web 控制台「插件中心 → 社区插件市场」搜索并安装 **ZTEPlus 公共组件（`zteplus-box`）**（安装任意官方插件或依赖 `zteplus-box` 的社区插件时，面板也支持一键顺带安装）。
3. 若你不安装官方插件、仅需最轻社区通用底座，也可单独安装精简版 [**`zteplus-runtime`**](https://github.com/MiohalationM/zteplus-plugin-runtime)（`2.27 MiB`，提供完全一致的 6 个通用命令）。

## 给社区插件开发者

- **直接复用 6 个开放通用能力（推荐，单包仅 6–20 KiB）**：
  - 在 `manifest.json` 声明 `requires_pkg` 指向 `zteplus-box`（`min_version: "2.5.0"`，可获得现网面板一键自动联动安装）或 `zteplus-runtime`（`min_version: "1.0.0"`）。
  - 在 `bin/run.sh` 通过 `$RPKG_DEP_BIN` 调用 `lua` / `httpd` / `fetch` / `json` / `kv` / `notify`，完整 API 与安全沙箱契约见 [`zteplus-plugin-runtime`](https://github.com/MiohalationM/zteplus-plugin-runtime) 与主仓模板 [`plugins/lua-starter/`](https://github.com/MiohalationM/zteplus/tree/main/plugins/lua-starter)。
- **自建社区共享底座（开放机制）**：RPKG v1.1 的 `kind: "runtime"` + `requires_pkg` 对所有社区插件开放，如需共享自定义非脚本核心也可独立发布自己的 `runtime` 包。

## 本地可复现构建

```bash
ZTEPLUS_ROOT=/path/to/zteplus \
ZTEPLUS_PLUGINS_DIR=/path/to/official-plugins \
bash pack.sh ./zteplus-box-2.5.2-arm64.rpkg
```

## 许可

MIT License（见 [LICENSE](LICENSE)）。包含的 `github.com/yuin/gopher-lua`（MIT）、`golang.zx2c4.com/wireguard/wgctrl`（MIT）等上游依赖遵循各自开源协议。
