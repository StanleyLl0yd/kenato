# Kenato

**Talk freely.**

[Official project page](https://stanleyll0yd.github.io/en/apps/kenato/)

Kenato is a privacy-first mobile app for private 1-to-1 end-to-end encrypted voice, video and text communication without phone numbers. Minimal text messaging is available in the closed release; voice is under development, and video is planned.

## Product principles

- No phone number or email required.
- Contacts are invite-only.
- Calls and messages are end-to-end encrypted.
- The server must never need plaintext user content or private identity keys.
- Lightweight client and minimal server architecture.
- Android first; iOS is planned after the Android protocol and calling experience are stable.
- RuStore first, Google Play later.

## Target stack

- Android: Kotlin + Jetpack Compose
- Media: WebRTC + Opus
- Server: Go
- Realtime signaling: WSS
- Server storage: SQLite
- NAT traversal: direct P2P ICE in M5; any STUN/TURN or relay requires separate approval
- Wire format: Protocol Buffers
- CI/CD: GitHub Actions

## Repository layout

```text
android/    Android application
branding/   Canonical brand assets and platform-derivative records
server/     Go backend
protocol/   Versioned wire protocol and test vectors
docs/       Architecture, security and ADRs
scripts/    Project tooling
```

**M0 — Foundation**, **M1 — Local Identity**, **M2 — Invite + Contact Establishment**, **M3 — E2EE Session**, and **M4 — Minimal Messaging** are complete. M4 implementation slices #50–#53 and final repository-wide end-to-end/security verification #54 completed with the final audit merged in #60 and closure status merged in #62; the resulting exact `main` revision was independently green.

M4 provides minimal E2EE text messaging on the reviewed M3 Double Ratchet boundary: bounded authenticated WSS routing, offline mailbox behavior, exact retry/ACK semantics, crash-safe Android message handoffs, and app-private bounded conversation history. It did not start WebRTC/calling work. **M4.5/#59** is complete: the signed `v0.0.4` acceptance build passed physical Android 10 and Android 13 messaging/recovery checks, and the reviewed TLS/WSS deployment gate #77 is closed. **M5/#84 Voice Core** is active. Draft #217 integrates the isolated ARM64 foreground audio candidate and existing encrypted signaling; native/security/license evidence review and two-phone physical acceptance remain open. No voice release is available yet. Published pre-1.0 versions use ordinary numeric versions (`0.0.1`, `0.0.2`, ...), with no alpha/beta/rc suffixes.

After M5 voice acceptance and the authorized `0.0.5` release, development of private one-to-one video calls and the fuller text chat will proceed in parallel, with shared security foundations and independently gated releases. See [ROADMAP.md](ROADMAP.md) for scope and sequencing. Neither feature expansion is part of M5.

## Security

Security and privacy are architectural constraints, not optional features. See [SECURITY.md](SECURITY.md) and [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md).

## Brand

- Name: **Kenato**
- Direction: **Zen Minimal**
- Primary tagline: **Talk freely.**
- Product descriptor: **Private calls & messages**

## License

For distributions containing the controlled upstream WebRTC dependency: This software is based in part on the work of the Independent JPEG Group. Product acknowledgments and the full WebRTC third-party notices are available in Setup → Third-party licenses (WebRTC).

No open-source license has been selected yet. Until a license is added, no rights are granted to copy, modify, or redistribute the source code.
