# Honk Android 控制组件（boxctl / boxbpf）

本仓库只负责构建和发布适配 Honk Android Wi-Fi 服务控制的 `boxctl` 与 `boxbpf` 组件，不再携带 Honk Core / Doona 源码，也不发布 Core。

- Honk Core 与示例配置由 [Wcoom/honk-android](https://github.com/Wcoom/honk-android/releases/latest) 单独发布。
- Android 控制壳（Honk Color）由 [zhongluo3543-job/Honk-Android-App](https://github.com/zhongluo3543-job/Honk-Android-App/releases/latest) 发布。
- 本仓库 Release 使用 `boxproxy-v*` 标签，资产为 `boxctl`、`boxbpf`、`SHA256SUMS.txt`、`release-manifest.json`。

## 本地测试

```bash
cargo +1.99.1 test --offline --manifest-path boxproxy/Cargo.toml -p boxctl -p boxbpf-rs
```

## 发布

推送到 `core-release-pipeline` 且改动 `boxproxy/` 或 `.github/workflows/boxproxy-components.yml` 时，GitHub Actions 自动测试、交叉编译 `aarch64-unknown-linux-musl` 并发布下一个 `boxproxy-v*` Release；也可手动触发 `Build Android boxproxy Components`。

## 许可

GNU GPL v3，见 [LICENSE](LICENSE)。
