# zteplus-plugin-box（ZTEPlus 共享运行时）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`zteplus-box`** 是 ZTEPlus `v2.1.0+` 官方提供的 **8 合 1 Multi-call 共享 Go 运行时**（RPKG v1.1 `kind: "runtime"` + `entry_mode: "xz_runtime"`）。

将 8 款官方插件的控制面合并为单一静态 ARM64 二进制，各插件仍以**完全独立的进程、独立 cgroup 与独立权限**运行，但共享同一份 Go 运行时与代码页缓存：

- **闪存节省 ~82%**：装齐 8 款官方插件薄壳（`-shared.rpkg`）+ 1 份 `zteplus-box`，总闪存从 ~15.8 MiB 降至 ~3.0 MiB
- **物理内存（PSS）节省 ~60%**：多进程同时在线时共享一份可执行代码页
- **零破坏兼容**：既支持配合约 `8–21 KiB` 的官方薄壳插件（`-shared.rpkg`）使用，也可被已安装的官方独立包自动软复用

## 包含的 8 个官方插件 Applet（`v2.3.0`）

| Applet | 官方插件仓库 | 源码版本 | 源码提交 |
|---|---|---|---|
| `lan-speed` | [`MiohalationM/zteplus-plugin-lan-speed`](https://github.com/MiohalationM/zteplus-plugin-lan-speed) | `v1.1.1` | `021c801` |
| `ddns` | [`MiohalationM/zteplus-plugin-ddns`](https://github.com/MiohalationM/zteplus-plugin-ddns) | `v1.1.1` | `3dc032b` |
| `home-dns` | [`MiohalationM/zteplus-plugin-home-dns`](https://github.com/MiohalationM/zteplus-plugin-home-dns) | `v1.1.0` | `981c45d` |
| `net-capture` | [`MiohalationM/zteplus-plugin-net-capture`](https://github.com/MiohalationM/zteplus-plugin-net-capture) | `v1.1.0` | `da18817` |
| `smart-qos` | [`MiohalationM/zteplus-plugin-smart-qos`](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | `v1.1.0` | `a49092e` |
| `tailscale-ui` | [`MiohalationM/zteplus-plugin-tailscale`](https://github.com/MiohalationM/zteplus-plugin-tailscale) | `v1.1.0` | `52b2da6` |
| `wg-panel` | [`MiohalationM/zteplus-plugin-wireguard`](https://github.com/MiohalationM/zteplus-plugin-wireguard) | `v1.1.0` | `61e6822` |
| `ssh-tunnel` | [`MiohalationM/zteplus-plugin-ssh-tunnel`](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) | `v1.1.0` | `182a2bd` |

> 注：`tailscale-ui` 为 Tailscale 控制面板进程；`tailscaled` 主守护进程仍由 `tailscale` 插件包的精简/完整变体单独携带。

## 使用方式

1. 升级路由器端 ZTEPlus 至 **`v2.1.0+`**。
2. 在 Web 控制台「插件中心 → 社区插件市场」搜索并安装 **ZTEPlus 共享运行时（`zteplus-box`）**。
3. 之后在市场安装或更新官方插件时，ZTEPlus 会自动优先匹配 **`-shared.rpkg` 薄壳变体**（单包仅 ~8–15 KiB，Tailscale 精简薄壳仅携带 `tailscaled`）。

## 本地可复现构建

需要本机已安装 Go 1.24+、Python 3.10+、`xz` 与主仓库 [`MiohalationM/zteplus`](https://github.com/MiohalationM/zteplus)：

```bash
ZTEPLUS_ROOT=/path/to/zteplus \
ZTEPLUS_PLUGINS_DIR=/path/to/official-plugins \
bash pack.sh ./zteplus-box-2.3.0-arm64.rpkg
```

如需仅勾选部分插件自定义编译，可通过 `ZTEPLUS_BOX_APPLETS=stdlib-5` 或逗号分隔列表指定（详见主仓库 `tools/multicall_box/README.md`）。

## 许可

MIT License（见 [LICENSE](LICENSE)）。`wg-panel` 包含的 `golang.zx2c4.com/wireguard/wgctrl` 等上游依赖遵循各自开源协议。
