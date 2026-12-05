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

## 7. 1-Hour End-to-End 3-OS Soak (`NativeHub` + `amcore-go v0.2.0`)

To validate multi-hour stability beyond 5-minute runs — specifically Linux RSS attribution, 30-minute periodic `token_refresh_scheduler` cycles, `NativeHub` crash recovery, and full `amcore-go v0.2.0` decryption parity — we ran a **60-minute side-by-side evaluation** on all three platforms (`2026-12-05`) using the same JP account (`143462-1,31`) and frozen 161-sample ALAC payload (`1720704575`, SHA-256 prefix `7d72326b81953a4e`):

- **Control A (Legacy stack)**: `wrapper-lite-rootless` (`lite-8885e67ac96b`) on Linux, `QEMU WHPX` on Windows, `QEMU TCG` on macOS, paired with `amcore-go v0.1.3` (white-box decryption).
- **Treatment C (New stack)**: `native-lite` v2 (`runtime-02fec7928808`) supervised by `amcore-go/wrapperhost v0.3.0` (`NativeHub`), paired with `amcore-go v0.2.0` (verified hardware AES-128-CBC fast path + `DirStore` 81 B compact cache).
- **Workload**: 3 cold starts → 60-minute concurrent soak (15 s OS process-tree sampling = 240–241 samples/OS; 60 alternating probe rounds covering `/status`, `/token`, `/key:prefetch`, `/key:track` + offline 25× ~40 MiB ALAC decrypt parity, and rotating `/m3u8`, `/lyrics?syllable=1`, `/webplayback`) → post-soak Poison URI injection (`×3`), 30 s 4-worker concurrency, and `SIGKILL` recovery of the `native-lite-server` child.

### 7.1 Cold Start, Soak Footprint, CPU & Lifecycle

| Platform | Stack | Cold Start P50 / P95 (Hub) | 60-Min Soak Memory (RSS / WS) | Steady Slope (10m–60m) | FD / Handles | 60-Min CPU | 30-Min Token Refreshes | Steady Restarts |
| --- | --- | ---: | --- | ---: | --- | ---: | --- | ---: |
| `linux/amd64` | Legacy `wrapper-lite` | 1,502.6 / 3,534.0 ms | 37.2 → 57.3 MB (Peak 58.1) | Child PrivDirty **+6.42 MB/hr** | 26 → 26 | 1.85 s | 2/2 (1801 s) | 0 |
| `linux/amd64` | **`NativeHub` + `native-lite`** | **1,509.7 / 1,729.4 ms** | Tree 55.7 → 84.4 MB<br/>Child PrivDirty **37.0 → 52.9 MB** | Child PrivDirty **+6.41 MB/hr**<br/>Tree +7.86 MB/hr | **37 → 37** | 3.27 s | **2/2 (1801 s)** | **0** |
| `windows/amd64` | Legacy QEMU WHPX | 9,397.6 / 11,618.9 ms | 247.3 → 241.7 MB (Peak 257.0) | WS +7.84 / Priv -0.25 MB/hr | 930 → 859 | 265.27 s | 2/2 (1804 s) | 0 |
| `windows/amd64` | **`NativeHub` + `native-lite`** | **3,984.3 / 4,922.2 ms** (2.36×) | **229.0 → 147.5 MB** (Min 125.7)<br/>PrivBytes 588.9 → 559.3 MB | Child Priv **+4.52 MB/hr** | **4,892 → 5,080** (flat) | **28.97 s** (9.16×) | **2/2 (1802 s)** | **0** |
| `darwin/arm64` | Legacy QEMU TCG | 9,995.2 / 10,110.7 ms | P50 222.1 / Peak 520.7 MB | +0.79 MB/hr | 26 (P50) | 180.07 s | 2/2 (1803 s) | 0 |
| `darwin/arm64` | **`NativeHub` + `native-lite`** | **2,011.0 / 2,132.7 ms** (4.97×) | **P50 50.0 / Peak 109.3 MB**<br/>Child **P50 32.4 / End 32.8 MB** | Child **+1.84 MB/hr**<br/>Tree +2.33 MB/hr | **40 (P50, flat)** | **7.35 s** (24.5×) | **2/2 (1801 s)** | **0**\* |

\* On macOS arm64, `NativeHub` automatically recovered 1 pre-ready XNU `x18` `SIGSEGV` (`signal 11` in `libmediaplatform.so` during initial `account_tokens`) before the soak started; once ready, the child PID stayed constant for the full 60.0 minutes (`0` restarts) while intercepting 1 guest `SIGABRT` in-place.

### 7.2 End-to-End Decryption, Concurrency, Fault Injection & Kill-Recovery

| Platform | Stack | `/key:prefetch` P50 | 40 MiB ALAC Decrypt (1C) | `FastPath` / `DirStore` | Byte-Exact SHA-256 | 30s 4-Worker Concurrency (`/status` P95) | Poison URI (`×3`) | `NativeHub` `SIGKILL` Recovery |
| --- | --- | ---: | ---: | --- | --- | --- | --- | --- |
| `linux/amd64` | Legacy + `v0.1.3` | 498.20 ms | 330.69 ms (118.5 MB/s) | 0/60 / 55,752 B | 60/60 (`0` mismatch) | 154 reqs / 0 err (0.73 ms) | Alive / 451.8 ms | — |
| `linux/amd64` | **New + `v0.2.0`** | **0.35 ms (1,423×)** | **1.20 ms (32,644 MB/s, 275×)** | **60/60 / 81 B (688×)** | **60/60 (`0` mismatch)** | **318 reqs / 0 err (2.06×, 0.71 ms)** | **Alive / 430.8 ms** | **2.54 s** (`epoch 2→3`, cb=1, decrypt PASS) |
| `windows/amd64` | Legacy + `v0.1.3` | 930.98 ms | 517.34 ms (75.7 MB/s) | 0/60 / 55,752 B | 60/60 (`0` mismatch) | 143 reqs / 0 err (28.37 ms) | Alive / 594.6 ms | — |
| `windows/amd64` | **New + `v0.2.0`** | **15.05 ms (61.9×)** | **3.17 ms (12,359 MB/s, 163×)** | **60/60 / 81 B (688×)** | **60/60 (`0` mismatch)** | **470 reqs / 0 err (3.29×, 26.65 ms)** | **Alive / 973.4 ms** | **5.72 s** (`epoch 2→3`, cb=1, decrypt PASS) |
| `darwin/arm64` | Legacy + `v0.1.3` | 643.81 ms | 347.16 ms (112.9 MB/s) | 0/59 / ~56 KB | 58/58 (`0` mismatch) | 123 reqs / 1 err (5.67 ms) | Alive / 6.83 ms | — |
| `darwin/arm64` | **New + `v0.2.0`** | **2.14 ms (301×)** | **2.46 ms (15,901 MB/s, 141×)** | **59/59 / 81 B (688×)** | **58/58 (`0` mismatch)** | **225 reqs / 0 err (1.83×, 1.19 ms)** | **Alive / 1.34 ms** | **0.70 s** (`epoch 1→2`, cb=1, decrypt PASS) |

### 7.3 Key 1-Hour Findings & Follow-up Fixes

1. **Linux memory slope mystery resolved**: Splitting per-process `/proc/<pid>/smaps_rollup` `Private_Dirty` over 60 minutes showed that `native-lite-server` (`+6.41 MB/hr`, ending at `52.92 MB`) has the **exact same** steady-state memory growth as `wrapper-lite-rootless` (`+6.42 MB/hr`, ending at `55.38 MB`) — the growth originates inside Apple's Android `.so` libraries rather than `native-lite`'s loader. The extra ~19 MB in the total process tree is the Go `NativeHub` supervisor itself.
2. **End-to-end Linux soft recycling closed**: Following the 1-hour soak, `amcore-go/wrapperhost` (`PR #7`) enabled a default `512 MiB` per-child RSS recycle budget on Linux (disable via `WRAPPERHOST_MAX_RSS_MB=0`), paired with periodic `[stats] rss_kb=…` emission in `linux/native_lite_server.cpp` (`PR #13`). Live end-to-end verification confirmed default 512 MiB non-triggering (`rss_kb=48256`), compact `GET /key?format=aes128cbc` (`85 B` data), and over-budget automatic soft recycle with `keyEpoch 1→2`, `OnEpochChange → ClearTemplates()`, and byte-exact post-recycle decryption.
3. **macOS `runtime-02fec7928808` host `libcurl` TLS regression identified & fixed (`PR #15`)**: While `/status`, `/token`, `/m3u8`, `/key` (including `format=aes128cbc` at `119 B` wire / `85 B` data), and `SIGKILL` recovery all succeeded on macOS arm64, `/lyrics` (`0/10`) and `/webplayback` (`0/10`) failed under `runtime-02fec7928808` because macOS `/usr/lib/libcurl.dylib` defaults to Apple SecureTransport and returns `CURLE_NOT_BUILT_IN (4)` on `CURLOPT_SSLVERSION=CURL_SSLVERSION_TLSv1_3 (7)`, which previously bypassed the `rc == 35`-only fallback. `PR #15` caches per-process fallback to `CURL_SSLVERSION_DEFAULT (0)` on `rc == 4` / `48` (keeping certificate errors fail-closed); live macOS arm64 verification confirmed `/lyrics` (`3/3`, `329–389 ms` warm), `/webplayback` (`3/3`, `384–488 ms`), `/m3u8`, and `/key?format=aes128cbc` all pass under default settings.

---

## 8. Deployment Recommendation & Known Boundaries

| Target Scenario | Recommended Backend | Rationale |
| --- | --- | --- |
| **macOS arm64 desktop** (Ringo / AMDL / MyGo) | **`native-lite`** | 4.8× faster start, 5.3× less idle RAM, 10.6× less CPU than QEMU TCG; zero VM install. |
| **Windows x64 desktop** (Ringo / AMDL / MyGo) | **`native-lite`** | 2.5× faster start, 17× less CPU, 61 MB less idle RAM than QEMU WHPX; handles flat. |
| **Linux x86_64 desktop / unprivileged local** | **`native-lite`** | Zero `chroot` / userns / Docker prerequisites; single process; matches `wrapper-lite` speed. |
| **Linux server / Docker / NAS / Cloud 24/7** | **`wrapper-lite` or `native-lite` (with `NativeHub` 512 MiB recycle)** | Both share the same ~6.4 MB/hr Apple `.so` private-dirty slope; `wrapper-lite` runs in pure Bionic rootfs, while `native-lite` requires zero `chroot`/userns/Docker privileges and automatically recycles at `512 MiB` RSS under `amcore-go/wrapperhost`. |
| **Intel Mac / Linux arm64 / Windows arm64** | **Remote `wrapper-lite`** | No native loader for these targets; clients connect over the identical HTTP API. |

### Known platform boundaries (handled by upper-layer supervisors)
1. **macOS arm64 XNU `x18` register clearing**: Apple Silicon XNU clears the `x18` platform register on preemption/exception return, whereas upstream Android arm64 `.so` libraries use `x18` as a general-purpose register (>170k instructions across 21 libraries). This can trigger an occasional `SIGSEGV` during heavy bursts or rapid cold starts (~1 in 10 rapid restarts in stress testing; observed once pre-ready and zero times during the 60-minute steady soak). Upper-layer hosts (`amcore-go/wrapperhost`) keep automatic crash-restart supervision enabled to recover transparently (~0.7 s).
2. **Watchdog exit code `124` & RSS soft recycling**: `native-lite-server` exits with code `124` if a guest call exceeds its watchdog deadline and emits periodic `[stats] rss_kb=…` lines across all three platforms. `amcore-go/wrapperhost` restarts cleanly on any non-zero exit and enforces per-child RSS recycle defaults (`512 MiB` on Linux, `1536 MiB` / `500,000` handles on Windows; overridable via `MaxRSSBytes` or `WRAPPERHOST_MAX_RSS_MB=0`).
