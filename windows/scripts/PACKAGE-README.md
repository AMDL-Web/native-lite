# native-lite (Windows x64)

One native Windows PE process per signed-in Apple Music account. It loads the
x86_64 Apple Music Android libraries from this folder in-process (libhybris-win
+ Dobby), resumes a copied wrapper-lite session, and serves wrapper-lite's
per-account HTTP API on loopback. There is no VM, chroot, QEMU or WSL process
involved.

## Layout

```
native-lite-server.exe          the HTTP backend (the only process a supervisor starts)
native-helper.exe               JSON-lines helper for diagnostics/probe/resume
key-capture-harness.exe         one-shot /key template capture (research)
m3u8-url-harness.exe            one-shot signed-playlist fetch (research)
decrypt-sample-harness.exe      one-shot native sample decrypt (research)
auth-fake-sdk-tests.exe         fake-SDK test for the login/2FA answer path
libdrm_client.dll               FairPlay/session client (adam-drm) + cJSON
libhybris-core.dll              Android loader core
hybris-linker/q.so              Android q linker plugin (a PE DLL, despite the name)
libstdc++-6.dll libgcc_s_seh-1.dll libwinpthread-1.dll   MinGW runtime
rootfs/system/lib64/*.so        the Apple Music Android libraries (runtime inputs)
notices/                        third-party licenses and the Dobby version pin
SHA256SUMS                      checksums of everything above
VERSION.txt                     build stamp
```

Everything the executables need is in this folder or in Windows itself. The
server looks for its runtime assets next to `native-lite-server.exe`, so it can
live anywhere — a different drive, a directory with spaces, or a profile that
has never had a compiler installed.

## Start command (CLI protocol v2)

```
native-lite-server.exe [--runtime-dir ROOT] [--base-dir SESSION] [--host 127.0.0.1] [--port 12340] [--cors]
native-lite-server.exe [--runtime-dir ROOT] [--base-dir SESSION] --login
native-lite-server.exe [--runtime-dir ROOT] --base-dir SESSION --authenticate
```

* `--runtime-dir` defaults to the directory containing `native-lite-server.exe`.
* `--base-dir` (default `data`) is that account's private session directory
  (`ANDROID_ID`, `APPLE_ID`, `mpl_db/`, `token_cache.json`, and cached tokens).
  Create it per account, keep it `0700`-equivalent (an ACL granting only the
  service account), and never point two processes at the same directory.
* `--host` defaults to `127.0.0.1` and `--port` defaults to `12340`.
* Readiness is a successful `GET /status`, not the process starting: a cold
  start loads ~20 Android images and takes several seconds.
* Interactive terminal sign-in: pass `--login` (optionally `--base-dir SESSION`),
  then enter your Apple ID, hidden password (never passed in `argv`), and 6-digit
  2FA code in the same terminal window.
* Supervisor/machine sign-in: pass `--base-dir SESSION --authenticate`,
  write one JSON line `{"username":"...","password":"..."}` to stdin, read
  single-line JSON events (`twoFactorRequired`, `authResult`) from stdout, and
  deliver any 6-digit 2FA code by atomically writing `<base-dir>/2fa.txt`.
* Exit codes: `0` success, `1` auth/runtime failure, `2` invalid CLI args or
  login/stdin input, `124` auth/2FA (180s) or guest watchdog timeout (supervisor
  should treat `124` in service mode as "restart", not "crash").

Optional environment variables:

| variable | default | meaning |
| --- | --- | --- |
| `NATIVE_GUEST_INIT_TIMEOUT_MS` | 90000 | bound on session/FairPlay init |
| `NATIVE_GUEST_M3U8_TIMEOUT_MS` | 30000 | bound on `/m3u8` |
| `NATIVE_GUEST_KEY_TIMEOUT_MS` | 45000 | bound on `/key` |
| `NATIVE_GUEST_MAX_THREADS` | 256 | hard cap on guest-created threads |
| `NATIVE_STATS_INTERVAL_MS` | 60000 | period of the `[stats]` log line |
| `all_proxy` | unset | outbound proxy for Apple requests |

## Endpoints

`GET /status`, `GET /token`, `GET /m3u8?adamId=`, `GET /key?adamId=&uri=`,
`GET /lyrics?adamId=&language=&syllable=&script=`, `GET /webplayback?adamId=`,
and `POST /license` with `{adamId,challenge,uri,drm-type}`.

Success is `{"code":0,"msg":"SUCCESS","data":{...}}`, failure
`{"code":<n>,"msg":"..."}`. Nothing is authenticated on this port: keep it on
loopback and let wrapper-manager own API keys and account selection.

Diagnostics go to stderr: `[INFO] wrapper state: …` phase lines, one
`TLS-rewrite: <module> rewritten=…` summary per guest image, `[threads] guest
total=… live=… peak=…`, and the periodic `[stats] rss_kb=… threads=… handles=…
key_ctx=… kd_epoch=…`. No tokens, licenses, key templates or signed URLs are
logged.
