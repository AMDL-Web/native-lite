# Native backend API contract

This document describes the HTTP interface that the native macOS arm64 and
Linux x86_64 backends should expose, and the integration changes needed in
`amcore-go/amhelper` and `amcore-go/wrapperhost`. It is written so the two
platform workers converge on one contract rather than inventing backend-specific
APIs.

## Process model

A native backend is one host process per signed-in Apple Music account. It
loads Apple's Android libraries in-process, resumes that account's copied
session directory, and listens on loopback only. wrapper-manager remains the
multi-account supervisor: it starts/stops native account processes, owns the
account registry and login flow, and exposes the existing manager API to
clients.

The per-account native process should not be exposed directly to host apps.
Host apps continue to talk to wrapper-manager/wrapperhost. This keeps account
selection, retry behavior, API-key handling, and panel/login semantics in one
place.

## Per-account native HTTP API

All successful responses use wrapper-lite's envelope:

```json
{"code":0,"data":{...}}
```

Failures use `{"code":<nonzero>,"message":"..."}`. Secret values (tokens,
licenses, templates, signed URLs) are returned only over the loopback API and
must never be logged.

### Existing wrapper-lite-compatible routes

These routes must keep the same query/body/response shape as wrapper-lite:

- `GET /status`
- `GET /token`
- `GET /m3u8?adamId=<id>`
- `GET /lyrics?adamId=<id>&language=<lang>&syllable=<bool>&script=<script>`
- `GET /webplayback?adamId=<id>`
- `POST /license`
- `GET /key?adamId=<id>&uri=<skd uri>` when the platform can produce a Temari
  template in the x86 layout

Storefront normalization is part of the contract. Android session state stores
values such as `143465-2,31`; web API calls need the two-letter storefront
(`cn` for that example). `/status` and `/token` should report the normalized
region, as wrapper-lite does.

### `/status` capability block

A native backend whose verified `/key` support differs from another platform
must say so in `/status` instead of letting a supervisor guess from the
platform. The field is additive and optional for old clients; `data` keeps its
existing `regions` and `name` members:

```json
{
  "code": 0,
  "data": {
    "regions": ["cn"],
    "name": "",
    "capabilities": { "key": false, "decryptSample": true }
  }
}
```

- `key`: the backend can serve `/key` templates in the x86 Temari layout that
  `amcore-go/fairplay` decrypts byte-exactly. A backend must report `false`
  here unless that has been verified against real samples for the session it
  is serving; an unverified capture is not a template.
- `decryptSample`: the backend serves `POST /decrypt-sample` and the returned
  plaintext is verified for the codecs it advertises (on macOS: ALAC and
  AAC-LC, content and prefetch lanes).

Current values by platform:

- macOS arm64: `key: false`, `decryptSample: true` (arm64 `/key` is not
  achieved; see docs/macos.md).
- Windows x64: `key: true`, `decryptSample: true` — the x86 Dobby capture is
  verified with Go Temari (161/161 ALAC samples), so the implementation must
  report `key: true` once it emits the field.
- Linux x86_64: `key: true` for the same reason (real Dobby `/key` verified
  with Temari); `decryptSample: true` once its service is up.

Clients pick the path per account process, not per platform string:

- `key: true` → keep the existing `/key` + pure-Go Temari path unchanged.
- `key: false` and `decryptSample: true` → batch encrypted samples by
  `(adamId, uri)` and use `/decrypt-sample` (or the local bulk protocol).
- Field absent → treat as the legacy behaviour, i.e. request `/key` and fall
  back to `/decrypt-sample` only when the call fails.

`/lyrics`, `/webplayback`, and `/license` require the music.apple.com web
developer token scraped from the site's JavaScript, not the Android
storeservices developer token. The web token may be cached in memory and
refreshed after failure or expiry.

### Native decrypt fallback route

When `/key` templates are unavailable or not yet verified on a platform, the
native backend must still provide sample decryption:

```text
POST /decrypt-sample
Content-Type: application/json

{
  "adamId": "1720704575",
  "uri": "skd://itunes.apple.com/...",
  "sample": "<base64 encrypted sample bytes>"
}
```

Success:

```json
{
  "code": 0,
  "data": {
    "adamId": "1720704575",
    "keyUri": "skd://itunes.apple.com/...",
    "decryptedBytes": 735,
    "sample": "<base64 decrypted sample bytes>"
  }
}
```

Semantics:

- `sample` is the encrypted media sample bytes exactly as extracted from the
  fmp4 sample entry. For the tested Apple Music ALAC/AAC streams there are no
  subsample clear/protected ranges to strip.
- The backend decrypts the 16-byte-aligned prefix in place and leaves the
  short unaligned tail unchanged.
- `decryptedBytes` is the aligned prefix length.
- The response `sample` is the complete sample byte string, including any
  unaligned tail.
- Maximum request size is implementation-defined but must be at least 1 MiB;
  the macOS prototype currently accepts a 4 MiB HTTP body. Larger streaming
  plaintext should use the optional bulk protocol below or a chunked streaming
  HTTP variant if one is added.

This endpoint is intentionally simple and stateless at the HTTP level. The
backend should internally cache bounded key contexts by `(adamId, uri)`;
clients must not assume every request performs a fresh license acquisition.

### Optional local bulk-decrypt protocol

For in-process or same-machine high-volume use, the macOS prototype also has a
small length-prefixed protocol over a connected socket/pipe:

```text
[len adam:u8][adam bytes][len uri:u8][uri bytes]
then repeated:
  [sample byte count:u32le][ciphertext] -> [plaintext same length]
  sample byte count 0 ends this key lane
adam length 0 ends the protocol
```

This is not required for cross-platform parity. It is useful for local soak
tests because it avoids HTTP/base64 overhead, but `/decrypt-sample` is the
portable fallback contract.

## `/key` availability matrix

`/key` is architecturally special because the existing template format is not
merely a serialized logical key. It captures x86_64 register/frame layout and
the pure-Go Temari rounds transcribe that layout exactly.

- Linux x86_64: real `/key` templates are available and verified with Temari.
- macOS arm64: machine-code capture is possible, but the captured arm64 stack
  layout is not the x86 template layout. Exhaustive byte-valued register scans
  over contiguous reverse-frame candidates and a sparse table-index hypothesis
  did not decrypt the same-license oracle pair. Until a verified transliteration
  or arm64-native Temari exists, the backend must report `/key` as unsupported
  and clients must use `/decrypt-sample` (or keep using an x86 wrapper backend).

A native backend must not return an unverified arm64 capture as if it were an
x86 `/key` template: consumers would accept the shape and then produce bad
plaintext silently.

## wrapper-manager changes

wrapper-manager currently knows how to supervise wrapper-lite inside the
Android rootfs/chroot payload. It needs a new native launcher backend with the
same account-process abstraction:

1. Process start command becomes approximately:
   `core-loader <android-lib-dir> wrapper-main --serve <account-session-dir> <loopback-port>`
   (platform-specific executable/path names may differ).
2. The manager keeps its existing HTTP proxy/resource logic unchanged because
   the native process exposes wrapper-lite's per-account routes.
3. Readiness is the backend's loopback server plus a successful `/status`, not
   merely process spawn.
4. Account session preparation must copy/convert the native session format for
   the platform. The session copy remains private (`0700`) and is never the
   app's live original.
5. Login/2FA should use the native process's in-process auth flow. The manager
   still owns the user-facing code prompt and cancellation semantics.

## wrapperhost/amhelper changes

`wrapperhost` should not need to know whether the local wrapper is the vz/QEMU
backend or a native backend if wrapper-manager presents the same manager API.
The productization boundary should therefore be below wrapper-manager whenever
possible.

Two changes are still needed for full native support:

1. **Backend selection/process assets.** `wrapperhost` currently prepares and
   starts the vz-backed local wrapper. Add a `native` local backend mode that
   installs/selects the native runtime and starts wrapper-manager configured
   for native account processes. Keep `auto` conservative until stability and
   `/key` support are proven.
2. **Decrypt fallback for platforms without `/key`.** amhelper's fmp4 decrypt
   path currently expects `/key` templates and pure-Go Temari. It needs a
   backend capability branch:
   - if manager/native backend advertises or returns verified `/key`, keep the
     existing Temari path unchanged;
   - otherwise extract encrypted samples as today, batch them by `(adamId,
     uri)`, call `/decrypt-sample`, and write the returned plaintext into the
     decrypt stream pipeline.

   The batching layer should live in amcore-go, not in every host app. It
   should preserve codec plausibility checks and test the ALAC/AAC/prefetch
   cases. A future streaming endpoint can replace per-sample HTTP if profiling
   shows overhead, but correctness should come first.

## Security and privacy requirements

- Never print or log tokens, licenses, key templates, content keys, signed
  media URLs, cookies, or ADI/device state. Tests may record lengths, hashes,
  and byte-equality booleans.
- Session copies are private (`0700`) and are moved to Trash/deleted when the
  experiment ends; originals are read-only inputs.
- Native endpoints bind to loopback. wrapper-manager remains responsible for
  API-key enforcement on any externally visible port.
- FairPlay/key-context calls must be serialized per process unless the Apple
  runtime is proven thread-safe for concurrent use.

## FairPlay context ownership requirements

The native backend must not call the upstream fire-and-forget context opener
once per sample/request. It must implement wrapper-lite's ownership discipline:

- reuse a persistent-key/decrypt context while it is valid;
- release non-prefetch persistent-key shared pointers after context creation;
- release the PContext owner reference when discarding a context;
- call `SVFootHillSessionCtrl::resetAllContexts()` when invalidating entries,
  because the controller map owns additional references;
- bound the cache (the macOS prototype uses a small LRU) and treat reset as
  invalidating every cached kd pointer;
- serialize license/context creation and decrypt calls with one mutex.

Without this discipline, the macOS prototype reproduced upstream's crash after
hundreds of rapid context acquisitions. With it, decrypt remains byte-exact and
the cache stays bounded.

## arm64 templates (`arch: "arm64"`)

macOS arm64 cannot produce wrapper-lite's x86 template: its white box keeps state
in an arm64 frame that no byte permutation turns into the x86 stack image. The macOS
backend therefore serves `/key` with an arm64 template and advertises
`capabilities.key: true`:

```json
{"arch":"arm64","adamId":"…","keyUri":"skd://…",
 "ctx":"<base64 0x8000 table>","frame":"<base64 0x20000 frame image>",
 "x":["0x…" ×31],"spBase":"0x…","ctxBase":"0x…","blkBase":"0x…"}
```

`/status` also reports `keyEpoch`. A lease refresh invalidates every key template,
arm64 ones included, so a client may cache a template only while the epoch it was
served under is unchanged.

`amcore-go/fairplay` parses both shapes through one entry point: `ParseTemplate`
dispatches on `arch`, and `DecryptSample` runs either the x86 rounds over the
template's state or the lifted arm64 rounds over the frame image — callers do not
branch on the platform. Capturing a template needs one dummy decrypt of four blocks
of random bytes (a zero or single-block sample takes a different runtime path), and
`NATIVE_KEY_VERIFY=1` makes the response carry that sample and the plaintext the same
context produced, so a client can check a served template end to end.

## Command line

The macOS runtime takes the shared spelling, and still accepts the older positional
form it was developed with:

```sh
core-loader --runtime-dir DIR --base-dir DIR --serve [--host H] [--port P]
core-loader --runtime-dir DIR --base-dir DIR --authenticate [--login user:pass] [--code-from-file FILE]
```

`--proxy` is accepted and reported as unimplemented. `--base-dir` may hold a
wrapper-lite layout: `mpl_db/*.sqlitedb` is flattened into the directory and
`ANDROID_ID` is copied to `device-id` on startup, so a session can be pointed at the
runtime without a conversion step.
