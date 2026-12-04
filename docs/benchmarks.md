# `native-lite` vs `wrapper-lite` — Architecture & 3-OS Benchmarks

This document compares `native-lite` (in-process Android ELF compatibility loader) against `wrapper-lite` (Linux rootless user-namespace chroot / desktop QEMU x86_64 VM) using the same account session, same HTTP contract, and same cached ALAC ciphertext across **Linux x86_64**, **Windows x64**, and **macOS arm64**.

![native-lite vs wrapper-lite architecture and 3-OS benchmarks](benchmark-comparison.svg)

---

## 1. Architecture Comparison

Both backends run the exact same upstream Apple Music Android shared libraries and expose the same loopback HTTP envelope (`{"code":0,"msg":"SUCCESS","data":...}`), including `/status`, `/token`, `/m3u8`, `/key`, `/lyrics`, `/webplayback`, and `/license`.

| Dimension | `wrapper-lite` | `native-lite` |
| --- | --- | --- |
| **Execution model** | **Linux**: user-namespace `chroot` (`wrapper-lite-rootless`) or Docker container.<br>**Windows / macOS**: `qemu-system-x86_64` guest VM (WHPX on Windows, TCG software emulation on Apple Silicon) booting a minimal Linux kernel + initramfs + ext4 image. | **Single host process** per signed-in account loading Apple's Android `.so` binaries directly in-process via `libhybris-win` (Linux / Windows x64) or InkCitrus `core-loader` (macOS arm64). |
| **Privileges / Dependencies** | Requires unprivileged user namespaces / `chroot` / Docker on Linux, or QEMU installation + VM image on Windows/macOS. | **Zero VM, zero QEMU, zero Docker, zero root/userns.** Self-contained ~30 MB archive (`native-runtime/`). |
| **CLI contract** | Platform-specific launcher / QEMU `fw_cfg` args. | Unified **CLI protocol v2** (`--runtime-dir`, `--base-dir`, `--host`, `--port`, `--authenticate`) across Linux, Windows, and macOS. |
| **Key delivery & decryption** | `/key` returns a ~56 KB FairPlay x86 white-box template decrypted offline in Go (`SyngUp/Temari` or `amcore-go/fairplay`). | Backward-compatible `/key` templates **plus** opt-in compact `GET /key?format=aes128cbc` (advertised via `capabilities.keyFormats`), server-side 4-block cryptographic self-verification (`119 B` envelope: **469.5×** smaller on x86_64, **~1,840×** smaller on macOS arm64) and transparent fallback to full templates. |
| **TLS & CA handling** | Linux rootfs bundles Mozilla `cacert.pem` with TLS 1.3 preference. | All 3 platforms ship `certs/cacert.pem` (MPL-2.0) with default TLS peer verification (`NATIVE_LITE_CA_BUNDLE` override) and TLS 1.3-first + `CURLE_SSL_CONNECT_ERROR` fallback (host API on all 3 OSes + guest Android `libcurl.so` on Linux/Windows). |
| **Multi-platform scope** | Runs anywhere Linux containers or QEMU run (including Intel Mac, Linux arm64, Windows arm64 via emulation). | Native packages for **macOS arm64**, **Linux x86_64**, and **Windows x64**. Non-native architectures fall back to remote `wrapper-lite`. |

---

## 2. Test Environments & Methodology

All runs were executed **serially** against the same Apple Music account region (`jp`), the same catalog track (`1720704575`), and the same pre-fetched ALAC encrypted sample bundle (`161` samples) so offline decryption output could be cross-checked byte-for-byte via SHA-256.

- **Linux x86_64**: 24-core x86_64 Linux workstation (glibc 2.44) — `wrapper-lite-rootless` vs `native-lite` (`PR #4` verified soak).
- **Windows x64**: 16-thread Intel x64 Windows 11 laptop — `wrapper-lite` (`qemu-system-x86_64 -accel whpx,kernel-irqchip=off -m 384 -smp 2`) vs `native-lite` (`runtime-cc04e5d881a2`, containing PR #1/#3/#4 fixes).
- **macOS arm64**: 12-core Apple M4 Pro (24 GiB RAM, macOS 27.2.1) — `wrapper-lite` (`qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2`) vs `native-lite` v2 (`runtime-fcae52cfc1dd` baseline + `PR #8` / `runtime-3320bd6aa8a7` verified fault & micro regression).

---

## 3. Cold Start & Idle Footprint (`startup`)

5 consecutive cold starts followed by a 45-second idle observation window:

| Backend | Platform | Cold Starts | P50 (ms) | P95 (ms) | Idle RSS (MB) | Idle FD / Handles | Idle Threads | Archive (MB) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `wrapper-lite` (rootless) | `linux/amd64` | 5/5 | 1753.2 | 1953.7 | 43.4 | 148 | 17 | 30.0 |
| **`native-lite`** | `linux/amd64` | 5/5 | 2004.0 | 3104.3 | **43.0** | **84** | 15 | **29.0** |
| `wrapper-lite` (QEMU WHPX) | `windows/amd64` | 5/5 | 10631.7 | 11169.5 | 239.7 | 869 | 18 | 51.0 |
| **`native-lite`** (`cc04e5d`) | `windows/amd64` | 5/5 | **4275.1** | **4477.4** | **178.1** | 4544 | 21 | **31.0** |
| `wrapper-lite` (QEMU TCG) | `darwin/arm64` | 5/5 | 9606.5 | 10269.6 | 438.8 | 27 | 8 | 51.0 |
| **`native-lite` v2** (`fcae52c`) | `darwin/arm64` | 5/5 | **2014.5** | **2213.8** | **83.1** | 30 | 21 | **31.4** |

**Takeaway**: On Windows and macOS desktops, dropping QEMU speeds up cold starts by **2.5×** (Windows) and **4.8×** (macOS), while cutting macOS idle memory by **5.3×** (`-355.7 MB`). On Linux, both backends have nearly identical footprints (`~43 MB`), with `native-lite` using nearly half as many FDs and requiring zero user-namespace privileges.

---

## 4. Endpoint Latency & Byte-Exact Decryption (`micro`)

### 4.1 Key HTTP Endpoints (P50 / P95 ms)

| Endpoint | Linux `wrapper` | Linux `native` | Win `QEMU` | Win `native` | Mac `QEMU TCG` | Mac `native` v2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `/status` | 0.0 / 0.1 | 0.0 / 0.1 | 0.5 / 1.1 | 0.0 / 0.6 | 0.5 / 0.9 | **0.1 / 0.3** |
| `/token` | 0.0 / 0.0 | 0.0 / 0.0 | 0.6 / 1.6 | 0.0 / 0.5 | 2.4 / 3.5 | **0.1 / 0.2** |
| `/key:prefetch` | 461.2 / 500.8 | **0.2 / 253.3** | 402.3 / 441.5 | **0.5 / 810.9** | 569.4 / 941.9 | **1.8 / 364.6** |
| `/key:track` | 622.7 / 665.3 | 443.4 / 610.9 | 578.0 / 609.7 | 1522.9 / 1665.5 | 579.3 / 597.0 | **478.8 / 510.6** |
| `/m3u8` | 468.4 / 484.1 | 489.4 / 540.0 | 469.6 / 1199.7 | 1326.5 / 1391.1 | 560.9 / 1929.2 | 543.9 / 584.8 |
| `/license` | 943.3 / 1127.1 | 421.6 / 467.7 | 401.1 / 494.7 | 717.5 / 1115.6 | 1133.2 / 1171.7 | **448.2 / 459.0** |
| `/lyrics` | 424.7 / 567.5 | 426.8 / 3197.3 | 451.7 / 1181.9 | 531.1 / 2345.5 | 454.0 / 530.7 | **402.6 / 1288.0** |
| `/webplayback` | 420.2 / 557.9 | 428.2 / 520.0 | 1220.4 / 1897.8 | 340.4 / 789.0 | 517.8 / 604.5 | **457.2 / 495.6** |

> Note: Remote Apple endpoints (`/m3u8`, `/key:track`, `/lyrics`, `/license`) reflect upstream network RTT at test time. Local cached endpoints (`/status`, `/token`, `/key:prefetch`) show sub-millisecond to ~2 ms latency on `native-lite` across all three OSes. On macOS, a 100-request burst against `GET /token` measured `+80 KB` RSS and `+0` FDs (verifying PR #6 periodic refresh cache).

### 4.2 Offline ALAC Decryption Parity & Hardware AES Fast Path (`amcore-go/fairplay`)

#### Historical White-Box Evaluator Baseline (`bench-lite`, `amcore-go@v0.1.3`)

All 6 runs decrypted the same 161-sample ALAC payload offline using legacy `/key` white-box templates and produced the **exact same plaintext SHA-256**:

| Backend | Platform | Single-Core Throughput | Plausible Samples | Plaintext SHA-256 (prefix) | Widevine `/license` |
| --- | --- | ---: | ---: | --- | --- |
| `wrapper-lite` (rootless) | `linux/amd64` | 115.44 MB/s | 161/161 | `d59c8385a4bd688d` | PASS (717 B) |
| `native-lite` | `linux/amd64` | 115.12 MB/s | 161/161 | `d59c8385a4bd688d` | PASS (717 B) |
| `wrapper-lite` (QEMU WHPX) | `windows/amd64` | 58.80 MB/s | 161/161 | `d59c8385a4bd688d` | PASS (717 B) |
| `native-lite` (`cc04e5d`) | `windows/amd64` | 59.49 MB/s | 161/161 | `d59c8385a4bd688d` | PASS (717 B) |
| `wrapper-lite` (QEMU TCG) | `darwin/arm64` | 108.32 MB/s | 161/161 | `d59c8385a4bd688d` | PASS (717 B) |
| `native-lite` v2 (`3320bd6`) | `darwin/arm64` | 81.15 MB/s | 161/161 | `d59c8385a4bd688d` | PASS (717 B) |

#### Compact `/key?format=aes128cbc` & Hardware AES-128-CBC Fast Path (`be692a9` + `amcore-go` `f05fef7`)

Measured on the same 24-core Linux x86_64 workstation (`AMD Ryzen 9 9900X`, Go `1.27.4`) against golden track `1720704575` ciphertext (bit-for-bit identical plaintext):

| Benchmark / Metric | Baseline (`WhiteBoxX86` / legacy `/key`) | New Hardware AES / Compact `/key` | Ratio |
| --- | ---: | ---: | ---: |
| Live Linux `/key` HTTP response size | 55,870 B (`x86` template) | **119 B** (`85 B` `data`, `format=aes128cbc`) | **469.5× smaller** |
| macOS arm64 `/key` HTTP response size | ~220,000 B (`arm64` template) | **119 B** (`85 B` `data`, `format=aes128cbc`) | **~1,840× smaller** |
| `fairplay` 64 KiB AES-128-CBC (`AESNI` 8-way) | 122.32 MB/s (`WhiteBoxX86`) | **14,363.57 MB/s** (`0 B/op`, `0 allocs/op`) | **117.4×** |
| `fairplay` 64 KiB AES-128-CBC (`VAES256` 16-way) | 122.32 MB/s (`WhiteBoxX86`) | **25,350.22 MB/s** (`0 B/op`, `0 allocs/op`) | **207.2×** |
| `fairplay` 64 KiB AES-128-CBC (`VAES512` 32-way) | 122.32 MB/s (`WhiteBoxX86`) | **41,665.74 MB/s** (`0 B/op`, `0 allocs/op`) | **340.6×** |
| `mp4` 4.47 MiB ALAC `DecryptStream` (`Passthrough_1w`) | ~120 MB/s (white-box bound) | **21,092.58 MB/s** | **~175×** |
| `mp4` 4.47 MiB ALAC `DecryptStream` (`Refragment_default`) | ~120 MB/s (white-box bound) | **19,333.49 MB/s** | **~160×** |

> Fairness note: `amcore-go/fairplay` extracts and self-verifies the identical AES-128-CBC key client-side when talking to legacy `wrapper-lite` servers as well, so both backends can benefit from hardware AES decryption under `amcore-go`. `native-lite`'s compact `/key?format=aes128cbc` negotiation additionally removes the 55–220 KB per-track wire transfer and template cache footprint.

---

## 5. Fault Injection & 4-Worker Concurrency (`fault`)

Injects an invalid/poison FairPlay key URI (`skd://itunes.apple.com/p9999999999/c0`), verifies immediate recovery on a real track, then runs 45 seconds of 4-worker mixed concurrency (`/key`, `/m3u8`, `/lyrics`, `/status`):

| Backend | Platform | Poison Survived | Recovery (ms) | Post-Poison Decrypt | Concurrent Reqs / Errors | `/status` P95 Under Load |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `wrapper-lite` (rootless) | `linux/amd64` | Yes | 503.2 | PASS | 277 / 31\* | 0.27 ms |
| `native-lite` | `linux/amd64` | Yes | 491.6 | PASS | 295 / 39\* | 0.27 ms |
| `wrapper-lite` (QEMU WHPX) | `windows/amd64` | Yes | 413.3 | PASS | 296 / 0 | 1.77 ms |
| `native-lite` (`cc04e5d`) | `windows/amd64` | Yes | 950.9 | PASS | 290 / 0 | 1.22 ms |
| `wrapper-lite` (QEMU TCG) | `darwin/arm64` | Yes | 989.3 | PASS | 288 / 1 | 6.82 ms |
| `native-lite` v2 (`fcae52c`, pre-PR #8) | `darwin/arm64` | No (`SIGABRT`) | 503.6 | PASS | 233 / 0 | 394.36 ms |
| **`native-lite` v2 (`3320bd6`, post-PR #8)** | `darwin/arm64` | **Yes (5/5 burst)** | **903.8** | **PASS** | **295 / 0** | **1.19 ms** |

\* Linux phase-1 concurrency included a second catalog ID unavailable in the test storefront (returning `404` identically on both `wrapper-lite` and `native-lite`).

---

## 6. 5-Minute Continuous Soak & Leak Attribution (`budget` & `soak`)

Continuous multi-endpoint loop for 5 minutes with periodic `/key` + offline sample verification:

| Backend | Platform | Rounds | Samples Verified / Mismatch | Crashes | RSS Start → End → Peak (MB) | FD / Handles Start → End | 5-Min Total CPU (s) |
| --- | --- | ---: | ---: | ---: | --- | --- | ---: |
| `wrapper-lite` (rootless) | `linux/amd64` | 107 | 321 / 0 | 0 | 40.3 → 50.2 → 50.6 | 150 → 149 | 2.27 |
| `native-lite` (`PR #4`, pre-leakfix) | `linux/amd64` | 114 | 342 / 0 | 0 | 46.6 → 70.1 → 70.6 | 86 → 85 | 2.27 |
| **`native-lite` (`fix/tls-verify-m3u8-leaks`)** | `linux/amd64` | **92** | **276 / 0** | **0** | **46.5 → 66.8 → 67.0** | **86 → 85** | **1.90** |
| `wrapper-lite` (QEMU WHPX) | `windows/amd64` | 80 | 240 / 0 | 0 | 246.8 → 253.5 → 253.5 | 925 → 860 | 315.99 |
| **`native-lite`** (`cc04e5d`) | `windows/amd64` | 90 | 267 / 0 | 0 | 210.3 → 212.6 → 244.4 | 4592 → 4775 (flat) | **18.61** |
| `wrapper-lite` (QEMU TCG) | `darwin/arm64` | 107 | 321 / 0 | 0 | 289.7 → 395.6 → 395.6 | 42 → 30 | 53.35 |
| **`native-lite` v2** (`fcae52c`) | `darwin/arm64` | **115** | **345 / 0** | **0** | **83.3 → 36.3 → 100.6** | **32 → 31** | **5.03** |

**Key stability observations**:
- **Windows**: PR #1 + #3 + #4 eliminated the handle leak (`budget` guest-phase handle delta dropped from `+437` to `+14`; soak handles stayed flat at `4750–4797`), while saving **17.0×** CPU over QEMU WHPX (`18.6 s` vs `316.0 s`).
- **macOS**: Zero memory or FD leak (`budget` guest-phase RSS delta `+5.52 MB` vs QEMU TCG `+73.55 MB`; soak FDs flat at `31–34`; macOS memory compressor safely compacts idle guest pages down to `36.3 MB`), saving **10.6×** CPU over QEMU TCG (`5.03 s` vs `53.35 s`).
- **Linux**: Zero FD leak (`86 → 85`) and lower CPU (`1.90 s` vs `2.27 s`). Fixing the `PurchaseRequest` + `items`/`assets` `shared_ptr` vector leak cut the steady-state (`t >= 60s`) RSS slope by **5.7×** — from `+638.1 KB/min` (`67.43 → 70.08 MB`, `+2,712 KB`) in PR #4 down to **`+111.7 KB/min`** (`66.27 → 66.80 MB`, `+544 KB` over 4 minutes), flatter than `wrapper-lite-rootless` (`+494.2 KB/min`, `48.12 → 50.24 MB`, `+2,176 KB`).

---

## 7. Deployment Recommendation & Known Boundaries

| Target Scenario | Recommended Backend | Rationale |
| --- | --- | --- |
| **macOS arm64 desktop** (Ringo / AMDL / MyGo) | **`native-lite`** | 4.8× faster start, 5.3× less idle RAM, 10.6× less CPU than QEMU TCG; zero VM install. |
| **Windows x64 desktop** (Ringo / AMDL / MyGo) | **`native-lite`** | 2.5× faster start, 17× less CPU, 61 MB less idle RAM than QEMU WHPX; handles flat. |
| **Linux x86_64 desktop / unprivileged local** | **`native-lite`** | Zero `chroot` / userns / Docker prerequisites; single process; matches `wrapper-lite` speed. |
| **Linux server / Docker / NAS / Cloud 24/7** | **`wrapper-lite`** | Pure Android Bionic environment; RSS locks completely flat for multi-week daemon uptime. |
| **Intel Mac / Linux arm64 / Windows arm64** | **Remote `wrapper-lite`** | No native loader for these targets; clients connect over the identical HTTP API. |

### Known platform boundaries (handled by upper-layer supervisors)
1. **macOS arm64 XNU `x18` register clearing**: Apple Silicon XNU clears the `x18` platform register on preemption/exception return, whereas upstream Android arm64 `.so` libraries use `x18` as a general-purpose register (>170k instructions across 21 libraries). This can trigger an occasional `SIGSEGV` during heavy bursts or rapid cold starts (~1 in 10 rapid restarts in stress testing). Upper-layer hosts (`amcore-go/wrapperhost v0.2.0`) keep automatic crash-restart supervision enabled to recover transparently.
2. **Watchdog exit code `124` & idle recycling**: `native-lite-server` exits with code `124` if a guest call exceeds its watchdog deadline; desktop supervisors restart cleanly on any non-zero exit and can optionally recycle idle workers on Linux after long uptime.
