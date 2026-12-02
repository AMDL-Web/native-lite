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
