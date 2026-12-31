# Honk Android 控制组件（boxctl / boxbpf）

本仓库只负责构建和发布适配 Honk Android Wi-Fi 服务控制的 `boxctl` 与 `boxbpf` 组件，不再携带 Honk Core / Doona 源码，也不发布 Core。

- Honk Core 与示例配置由 [Wcoom/honk-android](https://github.com/Wcoom/honk-android/releases/latest) 单独发布。
- Android 控制壳（Honk Color）由 [zhongluo3543-job/Honk-Android-App](https://github.com/zhongluo3543-job/Honk-Android-App/releases/latest) 发布。
- 本仓库 Release 使用 `boxproxy-v*` 标签，资产为 `boxctl`、`boxbpf`、`SHA256SUMS.txt`、`release-manifest.json`。
- 最新可用的生产分支为 `core-release-pipeline`，其他临时实验分支不用于发布。

## IPv6 WebRTC 地址保护（boxctl，eBPF 模式）

浏览器 WebRTC 会直接枚举本机网卡上的运营商公网 IPv6 作为 ICE host candidate，单纯代理或阻断 STUN 无法隐藏该地址。`boxctl` 提供可选的本地 IPv6 地址保护，不创建 TUN、VPN 或其他虚拟数据网卡，也不增加逐包用户态转发开销：

```sh
# 启用（持久化于 /data/adb；重启后仍保留）
touch /data/adb/honk-only/run/ipv6-ula-guard
# 停用并恢复系统原有的公网 IPv6 / autoconf
rm -f /data/adb/honk-only/run/ipv6-ula-guard
```

启用后，在 root eBPF 模式的启动和网络变化时，`boxctl` 会：

- 仅处理 Android `INTERNET` 网络对应的物理接口，排除 IMS 专网、VPN 和虚拟网卡；
- 把原公网 IPv6 地址和 `autoconf` 状态原子保存到 `run/ipv6-ula.state`；
- 为当前活动接口分配稳定 ULA（`fd7a:686f:6e6b:<ifindex>::2/64`），关闭该接口 `autoconf` 并移除公网 IPv6；
- 由 Honk 现有 eBPF 数据路径继续接管流量，IPv6 目标经代理出口访问；
- 停止服务时恢复原公网 IPv6、`autoconf` 并清理 ULA 和状态；监控每秒低成本检查地址，异常或切网时自动重新应用。

### eBPF WAN NAT66（boxctl 内置）

`boxctl` 同时加载一个只作用于活动 WAN 的四字节地址改写程序（`nat66`，pinned 在 `/sys/fs/bpf/nat66`，不创建 TUN/VPN）。系统接口只显示 checksum-neutral ULA，WAN 出入口通过 TCX eBPF 在 ULA 与原运营商公网 IPv6 之间做双向翻译；UL 与公网地址校验和相同，TCP/UDP/ICMPv6 校验和无需逐包重算。

- 普通蜂窝网络：网络切换、服务重启和 pin 丢失后自动重建 ULA、映射与 TCX links；停止时恢复原地址并清理 pins。
- Wi-Fi/Ethernet 接口：同时开启 `proxy_ndp` 并添加原公网地址的 proxy NDP 邻接，处理路由器的 NS；停止时恢复原 `proxy_ndp` 设置并清理邻接。
- 若设备缺少 `bpftool` 或 NAT66 加载失败，会记录日志并退回到仅 ULA（仍不会泄露公网 IPv6，但原生 IPv6 直连不可用）。

**限制：**IPv6 经 NAT66 保留原生直连与代理能力，但物理接口不再直接持有公网 IPv6；其他应用若显式读取接口地址只会看到 ULA。Wi-Fi NDP 需要设备内核支持 `proxy_ndp`；多公网地址接口当前以一个主地址做 1:1 映射。STUN/TURN 直连策略仍由用户配置的规则决定；无 TURN 时强制 relay-only 可能导致 WebRTC 通话无法建立。

状态与日志位于 `run/ipv6-ula.state`、`run/ipv6-ula.log`。该功能目前为显式启用，不自动修改用户配置、DNS、节点或数据库。

## 本地测试

构建 `boxctl` 需要 `clang`（编译内嵌的 NAT66 eBPF 对象）和 libbpf 头文件（如 `libbpf-dev`）。

```bash
cargo +1.99.1 test --offline --manifest-path boxproxy/Cargo.toml -p boxctl -p boxbpf-rs
```

## 发布

推送到 `core-release-pipeline` 且改动 `boxproxy/` 或 `.github/workflows/boxproxy-components.yml` 时，GitHub Actions 自动测试、交叉编译 `aarch64-unknown-linux-musl` 并发布下一个 `boxproxy-v*` Release；也可手动触发 `Build Android boxproxy Components`。

## 许可

GNU GPL v3，见 [LICENSE](LICENSE)。
