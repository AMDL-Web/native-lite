# native-lite

Runs Apple Music's Android libraries natively (no Linux VM, QEMU, or user-namespace chroot) on macOS arm64, Linux x86_64, and Windows x86_64 through a compatibility loader.

## CLI protocol v2 (unified across Linux, Windows, and macOS)

All three platforms ship `native-lite-server` (or `native-lite-server.exe`) with the same command-line contract:

```sh
# Server mode (default): bind loopback HTTP service
native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] [--host HOST] [--port PORT] [--proxy URL]

# One-shot authentication + 2FA mode
native-lite-server [--runtime-dir ROOT] --base-dir SESSION --authenticate [--proxy URL]
```

- `--runtime-dir ROOT`: unpacked runtime root containing `native-lite-server` (defaults to the executable directory; macOS automatically resolves `ROOT/runtime`).
- `--base-dir SESSION`: writable account session directory (default: `data`).
- `--host` / `--port`: server bind address (defaults: `127.0.0.1` / `12340`). Readiness is determined by `GET /status` returning `{"code":0,...}`.
- `--authenticate`: reads one JSON line `{"username":"...","password":"..."}` from `stdin` (never passes passwords in `argv`), writes only compact single-line JSON events to `stdout` (`twoFactorRequired` and final `authResult`), logs diagnostics to `stderr`, and polls `SESSION/2fa.txt` (180s timeout, deleted immediately after read).
- Exit codes: `0` success, `1` auth/runtime error, `2` invalid CLI args or `stdin` JSON, `124` auth/2FA (180s) or guest watchdog timeout.

## Performance vs `wrapper-lite`

Measured serially on the same Apple Music account (`jp`), same track (`1720704575`), and same cached 161-sample ALAC payload with byte-exact SHA-256 verification (full methodology and raw tables in [docs/benchmarks.md](docs/benchmarks.md)):

### 3-OS Runtime Footprint (`bench-lite`)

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
