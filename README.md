# zteplus-plugin-box（ZTEPlus 官方插件合体底座 · 公共组件）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`zteplus-box`** 是 ZTEPlus `v2.1.0+` 官方提供的 **9 合 1 公共组件底座**（RPKG v1.1 `kind: "runtime"` + `entry_mode: "xz_runtime"`）。

它类似 BusyBox，将 9 款官方插件的控制面静态编入单一 ARM64 二进制；各插件仍以**完全独立的进程、独立 cgroup 与独立权限**运行，但共用同一份 Go 运行时与代码页缓存：

- **闪存节省 ~82%**：装完这 1 个底座后，9 款官方插件只需装 `8–30 KiB` 轻量版（`-shared.rpkg`），总闪存从 ~17.8 MiB 降至 ~3.0 MiB
- **物理内存（PSS）节省 ~60%**：多进程同时在线时共享一份可执行代码页
- **零破坏兼容**：既支持配合轻量版插件（`-shared.rpkg`）使用，也可被已安装的官方独立包自动软复用

## 包含的 9 个官方插件 Applet（`v2.4.0`）

| Applet | 官方插件仓库 | 源码版本 | 源码提交 |
|---|---|---|---|
| `lan-speed` | [`MiohalationM/zteplus-plugin-lan-speed`](https://github.com/MiohalationM/zteplus-plugin-lan-speed) | `v1.1.2` | `513800b` |
| `ddns` | [`MiohalationM/zteplus-plugin-ddns`](https://github.com/MiohalationM/zteplus-plugin-ddns) | `v1.1.2` | `8e378f8` |
| `home-dns` | [`MiohalationM/zteplus-plugin-home-dns`](https://github.com/MiohalationM/zteplus-plugin-home-dns) | `v1.1.1` | `4544256` |
| `net-capture` | [`MiohalationM/zteplus-plugin-net-capture`](https://github.com/MiohalationM/zteplus-plugin-net-capture) | `v1.1.1` | `926cd00` |
| `smart-qos` | [`MiohalationM/zteplus-plugin-smart-qos`](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | `v1.1.1` | `bd30374` |
| `tailscale-ui` | [`MiohalationM/zteplus-plugin-tailscale`](https://github.com/MiohalationM/zteplus-plugin-tailscale) | `v1.1.1` | `051a29e` |
| `wg-panel` | [`MiohalationM/zteplus-plugin-wireguard`](https://github.com/MiohalationM/zteplus-plugin-wireguard) | `v1.1.1` | `eb96328` |
| `ssh-tunnel` | [`MiohalationM/zteplus-plugin-ssh-tunnel`](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) | `v1.1.2` | `a2e7198` |
| `mcast-relay` | [`MiohalationM/zteplus-plugin-mcast-relay`](https://github.com/MiohalationM/zteplus-plugin-mcast-relay) | `v1.0.0` | `546c5ae` |

> 注：`tailscale-ui` 为 Tailscale 控制面板进程；`tailscaled` 主守护进程仍由 `tailscale` 插件包的精简/完整变体单独携带。

## 使用方式

1. 升级路由器端 ZTEPlus 至 **`v2.1.0+`**。
2. 在 Web 控制台「插件中心 → 社区插件市场」搜索并安装 **ZTEPlus 公共组件（`zteplus-box`）**（安装任意官方插件时若未装底座，面板也支持一键顺带安装）。
3. 之后在市场安装或更新官方插件时，ZTEPlus 会自动优先匹配 **`-shared.rpkg` 轻量版**（单包仅 ~9–30 KiB，Tailscale 精简轻量版仅携带 `tailscaled`）。

## 给第三方插件开发者

- **`zteplus-box` 是静态多合一二进制（类似 BusyBox），并非通用 Go / 脚本解释器**：它仅内置上表 9 个官方插件模块，不能直接加载任意外部 Go 代码。
- **复用内置模块**：如果第三方薄壳、定制前端或编排插件底层调用的正是上述 9 个模块之一，可以直接在 `manifest.json` 声明 `requires_pkg` 依赖 `zteplus-box`。
- **自建社区共享底座（开放机制）**：RPKG v1.1 的 `kind: "runtime"` + `requires_pkg` 对所有社区插件开放。如果你有多个插件或希望把共用核心（如代理核、CLI 工具集）抽出来给多个薄壳复用以省闪存，可以按相同格式发布自己的社区 `runtime` 共享包（也欢迎参考主仓 [`tools/multicall_box/build_box.py`](https://github.com/MiohalationM/zteplus/blob/main/tools/multicall_box/build_box.py)）。

## 本地可复现构建

需要本机已安装 Go 1.24+、Python 3.10+、`xz` 与主仓库 [`MiohalationM/zteplus`](https://github.com/MiohalationM/zteplus)：

```bash
ZTEPLUS_ROOT=/path/to/zteplus \
ZTEPLUS_PLUGINS_DIR=/path/to/official-plugins \
bash pack.sh ./zteplus-box-2.4.0-arm64.rpkg
```

如需仅勾选部分插件自定义编译，可通过 `ZTEPLUS_BOX_APPLETS=stdlib-5` 或逗号分隔列表指定（详见主仓库 `tools/multicall_box/README.md`）。

## 许可

MIT License（见 [LICENSE](LICENSE)）。`wg-panel` 包含的 `golang.zx2c4.com/wireguard/wgctrl` 等上游依赖遵循各自开源协议。
