# Honk for Android (`honk-android`)

将基于 Linux eBPF 的新一代透明代理核心 **[daeuniverse/honk](https://github.com/daeuniverse/honk)** 完整移植至 **Android ARM64（GKI Linux 6.1+ / 6.6+）** 平台，并深度集成 **[boxproxy/boxproxy](https://github.com/boxproxy/boxproxy)** 客户端与内嵌 **[Zakkaus/doona](https://github.com/Zakkaus/doona)** 原生面板。

> **免刷机、零环境变量、单二进制开箱即用**：全程仅在 `/data` 用户空间与内核 eBPF 子系统运行，无需刷写任何系统/boot 分区镜像。

---

## 核心特性

| 模块 | 状态与说明 |
| --- | --- |
| **Android GKI 6.1+ / 6.6+ eBPF 数据面** | 全部 8 个 L2/L3 TC 分类器 + 6 个根 cgroup 程序 + `daens` `sk_lookup` + `freplace` 路由扩展通过 GKI 6.1+ / 6.6+ Verifier；6.6+ 保持原生 TCX，6.1–6.5 自动回退 Netlink `clsact`/`cls_bpf` 并支持 BTF map-in-map 路由描述符（详见 [`ANDROID-DATAPATH.md`](./ANDROID-DATAPATH.md)） |
| **Android 网络栈自适配** | 启动时自动将根 cgroup legacy BPF 钩子无损升级为 `BPF_F_ALLOW_MULTI`；`DAE_BYPASS_MARK=0x10000000` 叠加 `sk->sk_mark` 旁路与 `TC_ACT_UNSPEC` 直连放行；`wan_interface: auto` 动态跟踪 Android 5G 蜂窝 / Wi-Fi 路由 |
| **完整 UDP / QUIC 透明代理** | 支持完整 UDP / HTTP3 (QUIC) 透明转发与 Android 内核 UDP 接收跟踪回退 |
| **数据路径实时健康校验** | 通过 `BPF_PROG_QUERY` 与 Netlink 实时核查 eBPF 附加状态 |
| **双面板协同** | 内置 Doona 原生面板，支持配置读写、`--store db` 修订历史、遥测与核心更新 |
| **双端核心在线更新** | Doona 与 BoxProxy Honk 更新入口对接本仓库 GitHub Releases，下载后校验 SHA-256 与 ELF64 架构 |

---

## 发布与 Android App

Core Release 由本仓库 `core-release-pipeline` 上的 GitHub Actions 构建并发布：

**[下载最新 Core Release](https://github.com/zhongluo3543-job/honk-android/releases/latest)**

Android ARM64 控制 App 是独立仓库 [`zhongluo3543-job/Honk-Android-App`](https://github.com/zhongluo3543-job/Honk-Android-App)，由它自己的 GitHub Actions 构建。App 不把 Core 二进制打入 APK；安装后可通过 Core Release API 在线导入，也可导入符合下列契约的本地 ZIP。

| 文件 | 说明 |
| --- | --- |
| `honk-android-arm64` | ARM64 Core 可执行文件 |
| `boxctl` | Core 服务与路由生命周期管理工具 |
| `boxbpf` | eBPF 辅助工具 |
| `config.example.dae` | Android 配置模板 |
| `SHA256SUMS.txt` | 上述文件的 SHA-256 清单 |
| `honk-android-runtime-arm64.zip` | 包含上述五个文件，均位于 ZIP 根目录 |

Release 发布工作流会验证二进制为 ELF64/AArch64，生成清单，并上传独立资产和 ZIP。App 导入器按资产名下载，验证 SHA-256 与 ELF 架构后才部署至设备。

---

## 从源码构建

Core Release 是通过 GitHub Actions 在 GitHub-hosted ARM runner 上构建，不依赖个人或项目服务器。也可以在配置了 Rust 1.100.0、Rust 1.99.1、eBPF nightly、Docker、Node.js 22 和 Android 交叉编译依赖的 Linux 环境从源码构建。

### 1. 构建 `honk-core`

```bash
./build.sh
```

### 2. 构建 `boxctl` / `boxbpf`

```bash
./build-boxctl.sh
```

### 3. 重新编译 eBPF 对象（仅修改 eBPF crate 时）

```bash
cd src/crates/honk-ebpf
env -u RUSTFLAGS CARGO_TARGET_DIR="$PWD/target" \
  cargo +nightly build --release -Zbuild-std=core --target bpfel-unknown-none
cp target/bpfel-unknown-none/release/honk-ebpf ../../target/honk-core.o
```

---

## 仓库目录结构

```text
honk-android/
├── src/                  Honk 核心源码与 Android 适配
├── webui/                嵌入式 Doona 前端
├── boxproxy/             boxctl / boxbpf 及托管后端工作区
├── config/               Android 推荐配置模板
├── patches/              上游适配补丁
├── build.sh              构建 honk-core
├── build-boxctl.sh       构建 boxctl / boxbpf / boxproxyd
├── .github/workflows/    Core Release 构建和发布
├── GUIDE.md              部署与排障指南
└── ANDROID-DATAPATH.md   Android eBPF 数据路径说明
```

## 致谢与开源协议

- 上游透明代理核心：[daeuniverse/honk](https://github.com/daeuniverse/honk)
- 原生 Web 控制面板：[Zakkaus/doona](https://github.com/Zakkaus/doona)
- Android 客户端与控制框架：[boxproxy/boxproxy](https://github.com/boxproxy/boxproxy)

本项目遵循上游 **[GNU General Public License v3.0 (GPL-3.0)](./LICENSE)** 开源协议。
