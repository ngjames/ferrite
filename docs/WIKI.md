# Ferrite Wiki

This wiki collects the practical details behind Ferrite's Send-to-TV security model, HTTP redirects, and XMLTV parsing. For the full feature list and build commands, see [README.md](../README.md). For system diagrams and crate boundaries, see [ARCHITECTURE.md](ARCHITECTURE.md). For release notes, see [CHANGELOG.md](../CHANGELOG.md).

---

## Security and LAN Send-to-TV Pairing

Ferrite has an opt-in Send-to-TV HTTP portal on port `8765`. The portal is OFF by default and never starts on launch or backup restore. This page describes the current pairing-code design and the related network hardening.

### 1. Core portal pairing (`crates/ferrite-core/src/send_to_tv.rs`)

Each portal session creates a random six-digit pairing code from OS entropy (`/dev/urandom`, with a time/pid/hash fallback). The TV shows the code. A browser must pair before it can change state.

```text
http://<TV-IP>:8765/
```

- The root path `/` and `/index.html` serve the portal HTML only. The HTML shows a pairing form until the browser is paired.
- `POST /api/pair` with JSON `{"code":"<6 digits>"}` checks the code with a constant-time compare.
  - A wrong code returns `403` `{"error":"invalid_pairing_code"}`.
  - After 5 failed attempts from one IP in 300 seconds, `/api/pair` returns `429` `{"error":"too_many_pairing_attempts"}`.
  - A correct code returns `200` with `Set-Cookie: ferrite_session=<token>; HttpOnly; SameSite=Strict; Path=/` and `{"ok":true,"csrf":"<token>"}`.
- `GET /api/session` returns `{"paired":true,"csrf":"<token>"}` when the cookie is valid, or `{"paired":false}` when it is not.
- `POST /api/play-now`, `/api/upload`, `/api/restore-backup`, and `/api/import-m3u` need a valid `ferrite_session` cookie and an `X-Ferrite-Csrf` header that matches the cookie token. Without both, they return `403` `{"error":"pairing_required"}`. The server checks this before it reads the body.
- The portal keeps up to 64 paired sessions. It removes the oldest session when the list is full.
- `Host` must be an IP literal (with optional port) or `localhost`. Other values return `400` `{"error":"invalid_host"}` to block DNS rebinding.
- Non-GET/HEAD requests with an `Origin` header must be same-origin. Other values return `403` `{"error":"cross_origin_forbidden"}`.
- Request bodies over 64 MiB return `413` `{"error":"payload_too_large"}`. The upload inbox has a 256 MiB quota and returns `507` when full.
- Upload filenames use an extension allowlist and path-traversal sanitization. New files use unique names and never overwrite an existing inbox file.
- `GET /stream/<token>` serves a registered local file with HTTP Range (`206 Partial Content`) support. Tokens are random 128-bit hex values and the list is capped at 128 entries.
- The UDP discovery port `8766` answers `FERRITE_DISCOVER_V1` with the device name, port, and platform.

The earlier `/s/<access-code>` path design is gone. The root page is public HTML only; the pairing gate protects every state-changing call.

### 2. Peer push from another Ferrite client

`push_payload_to_tv_with_code(store, endpoint, payload_json, pairing_code)`:

1. If a code is given, it sends `POST <endpoint>/api/pair` with `{"code":...}`.
2. It keeps the `ferrite_session` cookie and the `csrf` token from the response.
3. It sends `POST <endpoint>/api/play-now` with the `Cookie` and `X-Ferrite-Csrf` headers.
4. A `403` or `429` from `/api/pair` returns the message "Target TV rejected the pairing code (check the 6-digit code shown on the TV)".
5. A `403` from `/api/play-now` returns "Target TV requires pairing: enter the 6-digit code shown on the TV".

`push_payload_to_tv` calls `push_payload_to_tv_with_code` with no code, so the target rejects it with `403` unless the endpoint was already paired some other way.

The C-ABI exposes `ferrite_send_to_tv_pairing_code`, `ferrite_send_to_tv_push_json`, and `ferrite_send_to_tv_push_json_with_code` (`crates/ferrite-ffi/include/ferrite.h`, `crates/ferrite-ffi/src/universal_ffi.rs`). The Android JNI bridge exposes `nativeSendToTvPushJsonWithCode` (`crates/ferrite-ffi/src/universal_jni.rs`).

### 3. Per-platform behavior

| Component | File | Current behavior |
| :--- | :--- | :--- |
| Core portal | `crates/ferrite-core/src/send_to_tv.rs` | Generates the six-digit code, serves `/`, `/api/session`, `/api/pair`, `/stream/<token>`, and the paired API endpoints. |
| Core peer push | `crates/ferrite-core/src/send_to_tv.rs` | `push_payload_to_tv_with_code` pairs with `/api/pair`, then sends cookie and CSRF header. |
| C-ABI | `crates/ferrite-ffi/src/universal_ffi.rs`, `include/ferrite.h` | Exposes `ferrite_send_to_tv_pairing_code` and `ferrite_send_to_tv_push_json_with_code`. |
| Apple clients | `apps/apple/Sources/Ferrite/Bridge/UniversalCatalogBridge.swift`, `App/UniversalViewModelState.swift` | `RustSendToTvBridge.pairingCode` reads the code. The status line shows `Portal active on :<port> · Pairing code <code>`. `pushToTvPeer(endpoint:url:title:pairingCode:)` calls the `_with_code` FFI function when a code is non-empty. |
| Apple client peer list | `apps/apple/Sources/Ferrite/UI/SettingsTabView.swift` | Each peer row has a `Pairing code` text field. `Send Current` passes the trimmed code to `pushToTvPeer(...)`; the code stays in memory for the session only. |
| Apple TV LAN playlist portal | `apps/apple/Sources/Ferrite/Bridge/TvOSRemoteImportServer.swift` | Separate portal for M3U/Xtream/paste import on `:8765`. It does not use the pairing-code flow. It uses one random process-lifetime CSRF token in a hidden `csrf` field; forms post to `/`; a wrong token returns `403`. Host checks are not done here. The body limit is 512 KiB. Responses send `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. |
| Android / Android TV | `apps/android/app/src/main/java/io/ngjames/ferrite/LanDropServer.kt`, `ui/MainActivity.kt`, `CatalogRepository.kt` | Random six-digit `pairingCode` (`SecureRandom`). `POST /pair` with form field `code` issues the `ferrite_session` cookie (`HttpOnly; SameSite=Strict`). State-changing `POST /` or `/import` needs a valid session cookie and a `csrf` form field equal to the session token. Uses the same `403`/`429` rate-limit pattern, Host-header check, same-origin POST check, 512 KiB body limit, and remote URL validation that blocks loopback and metadata addresses. The portal dialog shows the URL and `Pairing code: <code>`. The Preferences row `Send to TV (Discover LAN Ferrite TVs)` scans for peers and shows a `Choose LAN TV` list. After the user picks a peer, a pairing-code dialog opens (6-digit numeric field). `Send` calls `CatalogRepository.pushToTvPeer(..., pairingCode)`, which sends the current stream through the JNI `_with_code` function. A rejected pairing code or push error reopens the same peer's dialog with the error text at the top. |
| Windows | `apps/windows/src/state.rs`, `win32_ui.rs` | The Send-to-TV status banner and Preferences row `01` show `· Pairing code <code>`. Row `35. Send to TV Pairing Code` enters edit mode: type digits (max 6) or press Ctrl+V to paste digits, `Enter` saves, `Esc` cancels. Row `02` pushes the active stream through `push_payload_to_tv_with_code` with that code. The code stays in memory for the session only. The Preferences panel has 35 rows. |
| Linux | `apps/linux/src/gtk_ui.rs` | The Preferences tab has a `TV pairing code` entry field above the rows. It keeps digits only (max 6). Row `36. Send to TV Pairing Code` shows the value. Row `03` pushes the active stream through `push_payload_to_tv_with_code` with that code. The code stays in memory for the session only. |

Current design note:

- The Android and Apple TV LAN import portals use their own session/CSRF checks. They are not the core pairing-code portal.
- Apple stream auth and errors (`Models/FerritePlatform.swift`, `Player/RustSampleBufferEngine.swift`, `Player/AVPlayerFallbackEngine.swift`): when a stream URL has `user:pass@`, Apple targets send a Basic `Authorization` header and answer HTTP Basic/Digest challenges with those credentials. AVPlayer gets the URL without user info. A `401` push or a `-1013` URL error now shows a clear login message instead of `NSURLErrorDomain error -1013`. Common network errors (no internet, host not found, timeout, certificate) also show short messages.
- Apple player layout and controls (`UI/VideoSurfaceViews.swift`, `UI/VideoPlayerTabView.swift`, `UI/MainWorkspaceView.swift`, `Player/HybridPlayerCoordinator.swift`): the stage fits the real video aspect ratio from the player, with black bars around the video, on macOS, iOS, iPadOS and tvOS. AVPlayer plays through a layer-backed `AVPlayerLayer` view, so it cannot take touches or focus from the controls. The Video tab has a compact phone control deck: timeline, −10/+10, play/pause, a More menu for speed, resolution, audio, subtitles, mute, HUD and stop, plus a pinned Full Screen button. On a phone, the queue opens in a sheet instead of taking side space.

---

## HTTP Redirect Hardening

`crates/ferrite-core/src/http_client.rs` handles redirects in Ferrite instead of `curl -L`:

- Each redirect is handled as one hop, with a limit of five hops.
- An HTTPS URL cannot redirect to HTTP. The request fails with an error.
- Cross-origin redirects keep only an allowlist of safe headers: `Accept`, `Accept-Encoding`, `Accept-Language`, `User-Agent`, `Range`, `If-Modified-Since`, `If-None-Match`, `Cache-Control`, and `Pragma`. Sensitive headers such as `Authorization`, `Cookie`, proxy credentials, platform tokens, `Api-Key`, and `X-Ferrite-Csrf` are removed.
- A `303 See Other` redirect changes the request to `GET` and removes the body.
- Relative, root-relative, scheme-relative, and query-only `Location` values are resolved.

Tests live in `http_client::security_tests`.

---

## XMLTV Parsing and `quick-xml`

The workspace uses `quick-xml` `0.43` (`Cargo.toml`). This replaces the earlier `0.37` version and the short-lived `0.41` update from the pre-master access-code branch.

`crates/ferrite-core/src/epg.rs` streams XMLTV guides (raw `.xml` or `.xml.gz`) through `flate2::read::MultiGzDecoder` and `quick-xml`:

- `XmltvReader` counts decompressed bytes once and stops at 128 MiB.
- It keeps a split UTF-8 character across read chunks and gzip members.
- Invalid UTF-8 bytes become U+FFFD in guide values. Invalid UTF-8 in a tag name fails the parse.
- `trim_text(false)` keeps text intact. `allow_dangling_amp = true` keeps accepting guide titles with a literal `&`.
- `Event::GeneralRef` resolves predefined entities and numeric character references. Unknown references stay as literal text (for example `&unknown;`).
- CDATA stays literal.

`crates/ferrite-core/src/cast.rs` also uses the `quick-xml` `0.43` str `QName` API and keeps unknown entities in UPnP descriptions.

Tests live in `crates/ferrite-core/tests/xmltv.rs` (including `raw_and_compressed_guides_decode_references_once_and_keep_cdata_literal`) and in the `epg::tests` unit tests.

---

## Verification Notes

The following checks passed in the Linux build environment for this tree:

```bash
cargo test --locked -p ferrite-core --lib send_to_tv::tests
cargo test --locked -p ferrite-core --lib http_client::security_tests
cargo test --locked -p ferrite-core --test xmltv
cargo test --locked -p ferrite-core --test security_audit_tests
cargo check --locked --workspace --tests
```

Additional checks that passed earlier for the same commit line:

- `cargo test --locked -p ferrite-core --lib` (`send_to_tv::tests` includes `pairing_gate_requires_code_and_valid_host` and `host_header_and_cookie_helpers`).
- Android `LanDropServer.kt` and `SecurityAuditTests.kt` compiled with Kotlin 2.0.21 on JRE 17. The host-header test passed.
- GitHub Actions run `52341660740` on PR #1 passed for Core Tests, Fuzz Smoke, Linux arm64/x86_64, Windows, Apple, and Android/Android TV.
- After adding the peer pairing-code fields: `cargo check --locked -p ferrite-ffi -p ferrite-linux --tests` and `cargo check --locked --target x86_64-pc-windows-gnu -p ferrite-windows --tests` passed.

Not verified in this environment:

- Swift builds for Apple platforms (`swiftc` is not available here).
- Kotlin/Gradle full builds for Android.
- The Windows Win32 GUI (`win32_ui.rs` is `cfg(windows)` and needs a Windows runtime).

---

## Build and Test Quick Reference

Use the build commands in [README.md](../README.md#building-testing--native-packaging). The main Rust checks are:

```bash
cargo test --workspace
cargo check --locked --workspace --tests
```

For focused security checks:

```bash
cargo test --locked -p ferrite-core --lib send_to_tv::tests
cargo test --locked -p ferrite-core --lib http_client::security_tests
cargo test --locked -p ferrite-core --test xmltv
```
