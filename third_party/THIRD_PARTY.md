# Third-party sources, licenses, and runtime provenance

The `AMDL-Web/native-lite` project itself is licensed under the GNU Affero General Public License v3.0 (see root `LICENSE` / `notices/LICENSE`). Third-party components retain their respective upstream licenses and copyright notices below; preserve all notices when redistributing source or binary packages.

## Open-source components

| Component | Platforms | Source / Pin | License & Notice |
| --- | --- | --- | --- |
| `cpp-httplib` v0.18.2 | Linux, Windows, macOS | `common/httplib.h` (`yhirose/cpp-httplib`) | MIT (`third_party/LICENSE.cpp-httplib`) |
| `cJSON` | Linux, Windows, macOS | `third_party/cJSON.{c,h}` (`DaveGamble/cJSON`) | MIT (`third_party/LICENSE.cJSON`) |
| Mozilla CA Root Certificates (`cacert.pem`) | Linux, Windows, macOS | `third_party/certs/cacert.pem` (Mozilla NSS `certdata.txt` via `curl.se/docs/caextract.html`, 2026-11-05) | MPL-2.0 (`third_party/LICENSE.MPL-2.0` -> `notices/LICENSE.MPL-2.0`) |
| `adam-drm` (locally patched) | Linux, Windows | `linux/third_party/adam-drm/`, `windows/third_party/adam-drm/` (upstream `silentone12725/apple-music-linux` @ `dea30e5e56a05d742feb4f21c4f982b2bbd59c41`) | MIT (`third_party/LICENSE.Adam`); preserve nested source headers |
| `Dobby` (locally patched) | Linux, Windows | `third_party/dobby/` (`BepInEx/Dobby` @ `9d271803881f467aabfc24593c7dcaeb710fe861`, see `VERSION.native-lite`) | Apache-2.0 (`third_party/dobby/LICENSE` -> `notices/LICENSE.Dobby`) |
| `libhybris-win` & Android Q linker (locally patched) | Linux, Windows | `third_party/libhybris-win/` (`silentone12725/libhybris-win` @ `606bae7cdb49eaf8be79828de6cda0ce9d414295`) | LGPL-2.1, Apache-2.0, BSD-2/3/4, ISC, MIT, GPL-3.0 (`third_party/libhybris-win/LICENSE.*`) |
| InkCitrus macOS loader & bridge | macOS | `macos/inkcitrus/` (`InkCitrus/apple-music-native-core`) | MIT (`macos/inkcitrus/LICENSE` -> `notices/LICENSE.InkCitrus`) |
| `minecraft-linux` macOS ELF loader & shims | macOS | Build-time checkouts pinned in `macos/inkcitrus/native/macos/dependencies-lock.json` (`mcpelauncher-linker`, `libc-shim`, `logger`, `epoll-shim`, `osx-elf-header`) | Upstream licenses copied into `notices/LICENSE.<dep>` at package time |
| MinGW-w64 / GCC runtime DLLs | Windows | Bundled from MSYS2 UCRT64 (`libstdc++-6.dll`, `libgcc_s_seh-1.dll`, `libwinpthread-1.dll`) | GPL-3.0 with GCC Runtime Library Exception 3.1 (`libstdc++`, `libgcc`); MIT/BSD (`winpthreads`) |

## LGPL-2.1 compliance (`libhybris-win`)

On Linux x86_64 and Windows x86_64, `libhybris-win` is built and distributed as separate dynamically linked shared libraries (`libhybris-core.so` / `libhybris-core.dll` and `hybris-linker/q.so`), never statically linked into `native-lite-server` or `libdrm_client`. Users may rebuild and replace those dynamic loader libraries with modified versions under the terms of LGPL-2.1 Section 6.

Complete corresponding source code (including all local patches) for any released binary package is available in `https://github.com/AMDL-Web/native-lite` at the exact Git commit recorded in `VERSION.txt` and `notices/PINS.txt`.

## Proprietary Android runtime dependencies (not in Git)

Apple's Android shared libraries (`libCoreFP.so`, `libCoreADI.so`, `libCoreLSKD.so`, `libstoreservicescore.so`, `libandroidappmusic.so`, etc.) and the macOS `wrapper-main` helper are proprietary third-party runtime dependencies. They are **never committed to Git** and are **not covered** by the open-source licenses above. Release packaging fetches checksum-verified copies only at packaging time according to `linux/runtime-lock.json`, `windows/scripts/fetch-wrapper-lib64.py`, and `macos/inkcitrus/native/macos/runtime-lock.json`.

The tiny Android dependency stubs (`libandroid.so`, `libOpenSLES.so`, `libdl.so`) are open-source empty ELF stubs built from `adam-drm/stubs/` or `windows/scripts/make-libdl-stub.py` and contain no Apple code.

No Apple credentials, cached accounts, ADI state, playback plans, subscriber audio, or signed CDN links belong in source repositories or packaged release archives.
