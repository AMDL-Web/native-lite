# native-lite

Runs Apple Music's Android libraries natively (no Linux VM, QEMU, or user-namespace chroot) on macOS arm64, Linux x86_64, and Windows x86_64 through a compatibility loader.

## Published release assets

`.github/workflows/release.yml` builds and publishes self-contained runtime archives for all three supported platforms on every runtime change to `main` (`runtime-<commit12>`) and on `v*` tags:

- `native-runtime-darwin-arm64.zip` + `.sha256`
- `native-runtime-linux-amd64.zip` + `.sha256`
- `native-runtime-windows-amd64.zip` + `.sha256`
- `manifest.json` (release tag, source commit, and each platform's asset URL, SHA-256 digest, and byte size)

Each archive unpacks into a single `native-runtime/` directory containing `native-lite-server` (or `native-lite-server.exe`), its host loader libraries, checksum-pinned Android runtime libraries fetched at packaging time (never committed to git), third-party notices, and `SHA256SUMS`.

## Documentation

- [Native backend API contract](docs/native-backend.md)
- [macOS arm64 notes](docs/macos.md)
- [Linux x86_64 notes](docs/linux.md)
- [Windows x86_64 notes](docs/windows.md)
