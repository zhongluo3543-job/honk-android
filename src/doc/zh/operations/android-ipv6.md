# Android IPv6 接管与分流

本文说明 Honk Android 版当前的 IPv6 接管边界，并给出设备侧验证步骤。IPv6 能否被接管取决于 Android 内核、netd、网络运营商和用户配置；配置通过语法校验不代表设备已获得 IPv6 默认路由，也不代表所有应用流量都经过 Honk。

## Core 已有行为

- eBPF TC ingress/egress 程序解析 IPv4 与 IPv6 流量；WAN 接口自动跟踪由网络事件通知驱动，并订阅 IPv4/IPv6 地址、路由和策略规则变化。
- WAN 接口配置为 `auto` 时，当前默认接口探测首先依赖 IPv4 默认路由/UDP 路由探测。IPv6-only 网络可能无法解析 `auto`；请在这种设备上填写实际 WAN 接口名，并验证接口绑定状态。
- WAN 接口设为 forwarding 后，Core 将接口级 `net.ipv6.conf.<wan>.accept_ra` 设为 `2`，以允许转发设备继续接收路由通告。Core 不会强制打开设备全局 IPv6，也不应绕过 Android 对网络的管理。
- `dip(geoip:cn)` 的 GeoIP 数据集包含 IPv4 与 IPv6 地址段；规则只对实际匹配的流量生效。私网 IPv6（ULA、link-local、loopback）应按 LAN 需求优先直连。
- DNS 的 `ipversion_prefer` 是连接/答案偏好，不会启用 IPv6，也不会创建 IPv6 WAN 路由。设置为 `6` 时，解析或拨号失败仍应验证是否回退到 IPv4。

## 配置检查

1. 先保留现有 `config.dae` 备份。不要把示例节点、接口或地址直接当作真实设备值。
2. 在设备上确认蜂窝/Wi-Fi 接口名以及 IPv6 地址和默认路由。使用 `wan_interface: auto` 的设备还应检查 Honk 状态中 WAN 是否解析并绑定到活动接口。IPv6-only 或 Android 多网络设备优先使用经实机确认的接口名。
3. 若要优先 AAAA/IPv6，先在双栈网络测试 `dns { ipversion_prefer: 6 }`。验证 DNS 上游有可达 IPv6 路径、代理节点域名能解析，并确保 IPv4-only 网络仍可用；不要把此项误当作 IPv6 接管开关。
4. IPv6 内网服务可显式直连。示意规则应放在常规公网分流规则之前，并保留 DNS 接管语义：

```dae
routing {
    dip(::1/128, fc00::/7, fe80::/10, ff00::/8) && !dport(53) -> direct(must)
}
```

将该规则合并进现有顶层 `routing` 的前部，不要直接追加在已有 `fallback` 之后。若要为 IPv6 公网地址作地区分流，确认设备安装并启用了包含 IPv6 前缀的 GeoIP 数据，再按 `dip(geoip:cn)` 等规则排序；未命中规则的公网 IPv6 将走配置的最终 fallback。

5. 在 App 配置页先调用 Core 校检，再保存。运行时需重启服务才会应用需要重启的 DNS/全局设置；保存到文件与当前活动数据库/流量路径生效是两个不同状态。

## 实机验证矩阵

至少分别测试 Wi-Fi 双栈、蜂窝网络和可用时的 IPv6-only 网络。每次切网后等待接口 watcher 完成重绑定，再检查：

- Core 状态中活动 WAN 接口、eBPF 绑定和降级原因；
- 设备 IPv6 地址、默认路由和 RA 是否持续有效；
- 通过 Honk 查询的 A/AAAA 记录及 IPv6 上游连通性；
- IPv4/IPv6 国内直连、海外代理、私网 IPv6 与 DNS 端口规则；
- 切换 Wi-Fi/蜂窝后上述结果是否更新，且 IPv4-only 网络没有被 `ipversion_prefer: 6` 阻断。

若 Android 没有给接口 IPv6 地址/默认路由，应用层配置无法自行补出运营商网络能力。不要通过全局关闭 IPv6、丢弃全部 IPv6 或关闭 RA 来掩盖失败；应根据接口 watcher 状态与设备网络栈分别定位。
