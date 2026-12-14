# native-lite

Runs Apple Music's Android libraries natively (no Linux VM, QEMU, or user-namespace chroot) on macOS arm64, Linux x86_64, and Windows x86_64 through a compatibility loader.

## CLI protocol v2 (unified across Linux, Windows, and macOS)

All three platforms ship `native-lite-server` (or `native-lite-server.exe`) with the same command-line contract:

```sh
# Server mode (default): bind loopback HTTP service
native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] [--host HOST] [--port PORT] [--proxy URL] [--cors]

# Interactive terminal login + 2FA mode (for manual/standalone use)
native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] --login [--proxy URL]

# Machine-readable authentication + 2FA mode (for supervisors/wrapperhost)
native-lite-server [--runtime-dir ROOT] --base-dir SESSION --authenticate [--proxy URL]
```

- `--runtime-dir ROOT`: unpacked runtime root containing `native-lite-server` (defaults to the executable directory; macOS automatically resolves `ROOT/runtime`).
- `--base-dir SESSION`: writable account session directory (default: `data`).
- `--host` / `--port`: server bind address (defaults: `127.0.0.1` / `12340`). Readiness is determined by `GET /status` returning `{"code":0,...}`.
- Pass `--cors` to allow browser pages from any origin to read API responses, including on loopback. CORS is disabled by default.
- `--login`: interactive one-shot login in the current terminal — prompts for Apple ID, reads the password with terminal echo disabled (never accepted in `argv`), and prompts for any 6-digit 2FA code in the same terminal window (180s timeout), then saves the session to `SESSION` and exits `0`.
- `--authenticate`: machine-readable mode that reads one JSON line `{"username":"...","password":"..."}` from `stdin` (never passes passwords in `argv`), writes only compact single-line JSON events to `stdout` (`twoFactorRequired` and final `authResult`), logs diagnostics to `stderr`, and polls `SESSION/2fa.txt` (180s timeout, deleted immediately after read).
- Exit codes: `0` success, `1` auth/runtime error, `2` invalid CLI args or login/`stdin` input, `124` auth/2FA (180s) or guest watchdog timeout.

## Performance vs `wrapper-lite`

Measured serially on the same Apple Music account (`jp`), same track (`1720704575`), and same cached 161-sample ALAC payload with byte-exact SHA-256 verification (full methodology and raw tables in [docs/benchmarks.md](docs/benchmarks.md)):

### 3-OS 1-Hour End-to-End Soak (`NativeHub` + `native-lite` v2 + `amcore-go v0.2.0` vs Legacy `wrapper-lite` + `amcore-go v0.1.3`)

Measured side-by-side for **60 minutes** on each OS using the same JP account, frozen 161-sample ALAC track (`1720704575`), 15 s OS process-tree sampling (`240` samples/OS), 60-round alternating probes spanning two 30-minute `token_refresh_scheduler` cycles, followed by Poison URI injection, 30 s 4-worker concurrency, and `NativeHub` child `SIGKILL` recovery (full details in [docs/benchmarks.md](docs/benchmarks.md#7-1-hour-end-to-end-3-os-soak-nativehub--amcore-go-v020)):

| Platform | Stack | Cold Start P50 (Hub) | 60-Min Soak RSS / WorkingSet | Steady Slope (10m–60m) | 60-Min CPU | 40 MiB ALAC Decrypt (1C) | 30s 4-Worker Reqs (0 err) | Byte-Exact SHA-256 | `SIGKILL` Auto-Recovery |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- | --- |
| `linux/amd64` | Legacy `wrapper-lite` + `v0.1.3` | 1,503 ms | 37.2 → 57.3 MB (FD 26) | +6.42 MB/hr | 1.85 s | 330.7 ms (118.5 MB/s) | 154 | 60/60 (`0` mismatch) | — |
| `linux/amd64` | **`NativeHub` + `native-lite` + `v0.2.0`** | **1,510 ms** | Tree 55.7 → 84.4 MB<br/>Child PrivDirty **37.0 → 52.9 MB** (FD 37) | Child **+6.41 MB/hr** | 3.27 s | **1.20 ms (32.6 GB/s, 275×)** | **318 (2.06×)** | **60/60 (`0` mismatch)** | **2.54 s** (`epoch 2→3`) |
| `windows/amd64` | Legacy QEMU WHPX + `v0.1.3` | 9,398 ms | 247.3 → 241.7 MB (H 859) | +7.84 MB/hr (WS) | 265.27 s | 517.3 ms (75.7 MB/s) | 143 | 60/60 (`0` mismatch) | — |
| `windows/amd64` | **`NativeHub` + `native-lite` + `v0.2.0`** | **3,984 ms (2.4×)** | **229.0 → 147.5 MB** (H 5080 flat) | Child **+4.52 MB/hr** (Priv) | **28.97 s (9.2×)** | **3.17 ms (12.4 GB/s, 163×)** | **470 (3.29×)** | **60/60 (`0` mismatch)** | **5.72 s** (`epoch 2→3`) |
| `darwin/arm64` | Legacy QEMU TCG + `v0.1.3` | 9,995 ms | P50 222.1 / Peak 520.7 MB (FD 26) | +0.79 MB/hr | 180.07 s | 347.2 ms (112.9 MB/s) | 123 (1 err) | 58/58 (`0` mismatch) | — |
| `darwin/arm64` | **`NativeHub` + `native-lite` + `v0.2.0`** | **2,011 ms (5.0×)** | **P50 50.0 / Peak 109.3 MB** (Child **32.4 MB**, FD 40) | Child **+1.84 MB/hr** | **7.35 s (24.5×)** | **2.46 ms (15.9 GB/s, 141×)** | **225 (1.83×)** | **58/58 (`0` mismatch)**\* | **0.70 s** (`epoch 1→2`) |

\* Across all 3 OSes, `amcore-go v0.2.0` achieved **100% `FastPath()` hit rate** (`179/179` rounds) with `81 B` `DirStore` cache persistence (`688×` smaller) and `119 B` (`85 B` data) compact `GET /key?format=aes128cbc` wire transfer. On macOS arm64, `NativeHub` transparently recovered 1 pre-ready XNU `x18` `SIGSEGV` before soak start and completed the entire 60-minute soak with `0` steady-state restarts; a macOS-only host `libcurl.dylib` SecureTransport `CURLE_NOT_BUILT_IN` (`rc=4`) regression spotted on `runtime-02fec7928808` affecting `/lyrics` and `/webplayback` was fixed and live-verified (`3/3` `/lyrics`, `3/3` `/webplayback`) in `PR #15`.

### 3-OS Runtime Footprint (`bench-lite`, 5-Min Baseline)

| Platform | Backend | Cold Start P50 | Idle RSS | 5-Min Soak CPU |
| --- | --- | ---: | ---: | ---: |
| `linux/amd64` (24-core Ryzen 9 9900X) | `wrapper-lite` (rootless chroot) | 1,753 ms | 43.4 MB | 2.27 s |
| `linux/amd64` | **`native-lite`** (zero userns/chroot) | 2,004 ms | **43.0 MB** | **1.90 s**\* |
| `windows/amd64` (16-thread Intel Win11) | `wrapper-lite` (QEMU WHPX) | 10,632 ms | 239.7 MB | 315.99 s |
| `windows/amd64` | **`native-lite`** | **4,275 ms** (2.5×) | **178.1 MB** | **18.61 s** (17.0×) |
| `darwin/arm64` (Apple M4 Pro) | `wrapper-lite` (QEMU TCG) | 9,607 ms | 438.8 MB | 53.35 s |
| `darwin/arm64` | **`native-lite`** | **2,015 ms** (4.8×) | **83.1 MB** (5.3×) | **5.03 s** (10.6×) |

\* Linux 5-minute soak re-measured after `PurchaseRequest` / `shared_ptr` vector leak fixes (`fix/tls-verify-m3u8-leaks`): `92` rounds, `276/276` samples verified, `0` crashes, steady-state (`t >= 60s`) RSS slope `+111.7 KB/min` (`66.3 → 66.8 MB`, FDs flat `86 → 85`).

### Compact `/key` Wire Protocol & Hardware AES Decryption (`amcore-go/fairplay`)

When paired with `amcore-go` (`capabilities.keyFormats` includes `"aes128cbc"`), `native-lite` extracts and cryptographically self-verifies the equivalent AES-128-CBC `(key, iv)` against 4 live white-box blocks (64 B) before serving `GET /key?format=aes128cbc` (transparently falling back to full legacy white-box templates on any mismatch):

| Metric | Legacy `wrapper-lite` + `SyngUp/Temari` white-box | `native-lite` + `amcore-go/fairplay` (`aes128cbc`) | Speedup / Reduction |
| --- | ---: | ---: | ---: |
| `/key` wire envelope (`x86_64`, live Linux) | 55,870 B | **119 B** (`85 B` data) | **469.5× smaller** |
| `/key` wire envelope (`darwin/arm64`) | ~220,000 B | **119 B** (`85 B` data) | **~1,840× smaller** |
| Single-core 64 KiB ALAC decrypt (Ryzen 9 9900X) | 122.3 MB/s (`WhiteBoxX86`) | **14.4 GB/s** (AES-NI) / **25.4 GB/s** (VAES-256) / **41.7 GB/s** (VAES-512) | **117× – 341×** (`0 allocs/op`) |
| End-to-end 4.47 MiB ALAC MP4 stream (`amcore-go/mp4`) | White-box bound (~120 MB/s) | **21.1 GB/s** (passthrough) / **19.3 GB/s** (refragment) | **~160× – 175×** |

> Fairness note: `amcore-go/fairplay` also extracts and verifies the same AES-128-CBC fast path client-side from legacy `wrapper-lite` templates; `native-lite` adds server-side extraction so clients negotiate the 119 B compact `/key` payload directly while eliminating VM/QEMU/chroot runtime overhead.

## TLS & Security Defaults

- Host Apple API requests verify TLS certificates by default using the bundled Mozilla CA root store (`certs/cacert.pem`, MPL-2.0) with host CA fallback, and prefer TLS 1.3 with automatic one-shot fallback to default TLS on `CURLE_SSL_CONNECT_ERROR` (also applied to guest Android `libcurl.so` on Linux and Windows).
- Environment overrides: `NATIVE_LITE_CA_BUNDLE` (explicit CA bundle path, fail-closed), `NATIVE_LITE_TLS_MODE` (`auto` | `1.3` | `default`), and debug-only `NATIVE_LITE_INSECURE_TLS=1`.

## Published release assets

`.github/workflows/release.yml` builds and publishes self-contained runtime archives for all three supported platforms on every runtime change to `main` (`runtime-<commit12>`) and on `v*` tags:

- `native-runtime-darwin-arm64.zip` + `.sha256`
- `native-runtime-linux-amd64.zip` + `.sha256`
- `native-runtime-windows-amd64.zip` + `.sha256`
- `manifest.json` (`"protocol_version": 2`, release tag, source commit, and each platform's asset URL, SHA-256 digest, and byte size)

Each archive unpacks into a single `native-runtime/` directory containing `native-lite-server` (or `native-lite-server.exe`), its host loader libraries, checksum-pinned Android runtime libraries fetched at packaging time (never committed to git), third-party notices, and `SHA256SUMS`.

## Documentation

- [Benchmarks & architecture comparison vs wrapper-lite](docs/benchmarks.md)
- [Native backend API & CLI v2 contract](docs/native-backend.md)
- [macOS arm64 notes](docs/macos.md)
- [Linux x86_64 notes](docs/linux.md)
- [Windows x86_64 notes](docs/windows.md)
