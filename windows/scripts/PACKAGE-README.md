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

## Start command (supervisor)

```
native-lite-server.exe --serve <session-dir> <loopback-port>
```

* `<session-dir>` is that account's private session copy (its `ANDROID_ID`,
  `APPLE_ID`, `mpl_db/` and cached tokens). Create it per account, keep it
  `0700`-equivalent (an ACL granting only the service account), and never point
  two processes at the same directory.
* `<loopback-port>` is bound on `127.0.0.1` only.
* Readiness is a successful `GET /status`, not the process starting: a cold
  start loads ~20 Android images and takes several seconds.
* Exit code `124` means a guest call hit its watchdog and the process gave up so
  the supervisor can restart it; treat it as "restart", not "crash".
* Sign-in is a separate, one-shot invocation (the manager owns the prompt):
  `native-lite-server.exe --serve <session-dir> <port> --login user:pass
  --code-from-file` writes `<session-dir>/2fa.txt` polling instructions to stderr
  and exits after caching the tokens.

Optional environment variables:

| variable | default | meaning |
| --- | --- | --- |
| `NATIVE_GUEST_INIT_TIMEOUT_MS` | 90000 | bound on session/FairPlay init |
| `NATIVE_GUEST_M3U8_TIMEOUT_MS` | 30000 | bound on `/m3u8` |
| `NATIVE_GUEST_KEY_TIMEOUT_MS` | 45000 | bound on `/key` |
| `NATIVE_GUEST_DECRYPT_TIMEOUT_MS` | 45000 | bound on `/decrypt-sample` |
| `NATIVE_GUEST_MAX_THREADS` | 256 | hard cap on guest-created threads |
| `NATIVE_KD_LRU` | 16 | bound on cached FairPlay key contexts |
| `NATIVE_STATS_INTERVAL_MS` | 60000 | period of the `[stats]` log line |
| `all_proxy` | unset | outbound proxy for Apple requests |

## Endpoints

`GET /status`, `GET /token`, `GET /m3u8?adamId=`, `GET /key?adamId=&uri=`,
`GET /lyrics?adamId=&language=&syllable=&script=`, `GET /webplayback?adamId=`,
`POST /license` with `{adamId,challenge,uri,drm-type}`, and
`POST /decrypt-sample` with `{adamId,uri,sample}` (base64, up to 4 MiB).

Success is `{"code":0,"msg":"SUCCESS","data":{...}}`, failure
`{"code":<n>,"msg":"..."}`. Nothing is authenticated on this port: keep it on
loopback and let wrapper-manager own API keys and account selection.

Diagnostics go to stderr: `[INFO] wrapper state: …` phase lines, one
`TLS-rewrite: <module> rewritten=…` summary per guest image, `[threads] guest
total=… live=… peak=…`, and the periodic `[stats] rss_kb=… threads=… handles=…
key_ctx=… kd_epoch=…`. No tokens, licenses, key templates or signed URLs are
logged.
