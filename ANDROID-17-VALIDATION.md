# Android 17 compatibility validation

The Android 17 API level is 37. API targeting describes the Android application framework; it does not by itself identify the device kernel version or prove eBPF verifier compatibility.

## Current evidence

- This project documents Android GKI Linux 6.1+ and 6.6+ support for its eBPF data path.
- The documented device measurement is Android 16 on GKI 6.6.118, with the TC program verifier results recorded in [`ANDROID-DATAPATH.md`](./ANDROID-DATAPATH.md).
- No Android 17 device test result is recorded here. Do not interpret API 37 build success as device/kernel validation.

## Device validation still required

On each target Android 17 device, record the exact device/build fingerprint, kernel release and GKI branch, Root environment, Core version, BPF attach mode, and results for startup/shutdown, Wi-Fi and cellular routing, IPv4/IPv6, and verifier logs. Keep the existing documented kernel support scope; do not infer a new kernel guarantee from the Android release number alone.
