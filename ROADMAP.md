# Kenato Roadmap

Kenato is developed product-first, with milestone exit criteria preserving security and scope. Prioritize usable releases, existing component integration and actual user scenarios over research volume. After M5 exits, the owner-approved video and text workstreams below may proceed in parallel; shared prerequisites and release gates still apply.

## Release path (owner direction 2026-12-04)

| Target (indicative) | Product outcome |
|---|---|
| v0.0.5 / M5 | Verified foreground one-to-one Opus voice on ARM64, existing E2EE messaging, closed physical cohort, direct P2P limitations |
| v0.1.0 / M6 | Mobile incoming calls, background/lock-screen lifecycle, notifications and audio routing |
| v0.2.0 / M7 | Reviewed STUN/TURN decision, reliable network traversal and recovery |
| v0.5.0 / M8–M10 | Wider device cohort, quality, battery, UX, install/update, security and release preparation |
| v1.0.0 / M11 | Verified signed Android release, reviewed deployment and RuStore readiness |

Targets are indicative, not a change to immutable numeric release conventions. M6 and later feature work remain deferred until M5 exits. The indicative release allocation is subject to the owner-approved post-M5 parallel video and text plan below; Google Play and iOS follow separately. No new server, TURN or implicit STUN for M5.

## M0 — Foundation

Status: **Complete** (2026-09-09).

- repository structure and operating contract;
- Android and Go skeletons;
- versioned protocol foundation;
- CI/security/dependency baseline;
- release/signing conventions;
- architecture, threat model, brand, and ADR baseline.

Exit: buildable, testable foundation with security gates and no unresolved foundation inconsistency.

## M1 — Local Identity

Status: **Complete** (2026-09-10).

- device-generated cryptographic identity;
- Android Keystore-backed long-lived key protection;
- signed prekey and one-time prekey lifecycle;
- local identity persistence and failure handling;
- deterministic protocol/crypto test vectors where applicable.

Exit: device-local identity is persistent, bounded, fail-closed on corruption/key loss, backup-excluded, documented, and covered by required CI/security verification without introducing M2 server/contact behavior.

## M2 — Invite + Contact Establishment

Status: **Complete** (2026-09-10).

- bounded publication of authenticated public identity material and public prekeys;
- single-use 32-byte invites with fixed 24-hour expiry and SHA-256 hash-at-rest storage;
- canonical QR/deep-link invite representation and strict parsing;
- authenticated creator/redeemer contact-establishment proofs;
- local contact identity pinning with no silent replacement;
- bounded Android transport/state behavior and server abuse/resource limits;
- SQLite/WAL invite lifecycle persistence with explicit expired-record cleanup;
- malformed, duplicate, replay, expiry, identity-substitution and persistence regression coverage.

Exit: public identity/prekey publication and invite/contact establishment are authenticated, bounded, single-use/expiring, locally identity-pinned, persistence-safe, documented, and repository-wide verified without introducing the M3 ratchet/session protocol.

## M3 — E2EE Session

Status: **Complete** (2026-09-13; tracker #31 and final verification #35 closed).

- reviewed asynchronous session establishment rooted in the pinned M1/M2 Kenato identity;
- Apache-2.0 vodozemac Olm/Double Ratchet engine, exact-version pinned through the Android native boundary;
- authenticated P-256 binding of engine-specific Curve25519/Ed25519 account material and one-time keys;
- deterministic invite-redeemer initiator / invite-creator responder bootstrap;
- bounded one-time session-key allocation with no fallback-key downgrade;
- exact persisted retry of the initial pre-key frame until successful submission is durably committed;
- replay/reordering/duplicate behavior and the engine's bounded skipped-key handling;
- crash-safe fail-closed account/session persistence with fresh Keystore-wrapped per-snapshot pickle keys;
- atomic inbound account-OTK consumption/session creation and explicit destructive-claim failure semantics;
- restart, corruption/key-loss, partial-write, cancellation, identity/account/OTK-substitution regression coverage;
- pinned Rust/JNI/NDK three-ABI Android build and dependency/protocol security review.

Exit: a pinned contact can establish and persist a reviewed asynchronous ratcheted session, encrypt/decrypt bounded opaque application payloads with explicit replay/reordering behavior, survive restart without ratchet rollback, fail closed on identity/session-state corruption or replacement, and pass repository-wide exact-head/exact-main verification without introducing M4 routing/mailbox/product messaging behavior.

Completion record: #32–#35 are complete, the final M3 PR was squash-merged to protected `main`, exact-main verification completed, and the expanded 11-context required-check baseline is active. M4 was not started as part of M3 and remains a separate milestone.

## M4 — Minimal Messaging

Status: **Complete** (2026-09-17; tracker #49; final verification #54).

- WSS routing;
- online direct delivery;
- bounded offline mailbox;
- acknowledgements and retry semantics;
- local conversation history;
- server deletion after acknowledged delivery.

Implementation slices: #50 protocol/auth/delivery contract — **complete**; #51 bounded mailbox persistence — **complete**; #52 authenticated WSS/direct routing — **complete**; #53 Android transport/history — **complete**; #54 final end-to-end/security verification — **complete**.

Exit: end-to-end minimal messaging is durable, bounded, identity-bound, restart/reconnect safe, reviewed across Android/server boundaries, and exact-main green with no unresolved Critical/High M4 finding.

Completion record: #50–#54 completed the M4 protocol/authentication, bounded mailbox, authenticated transport, Android durability/history, and final repository-wide security-review slices. Final audit PR #60 and closure PR #62 were squash-merged to protected `main`; exact `main` `7b85dd76d90416d3d2a8cf98a870f338fb1429b6` independently passed CI, Semgrep/Security, Gitleaks, and CodeQL for Go, Java/Kotlin, Rust, and Actions. M4 did not introduce M5/WebRTC work.

## M4.5 — Closed Messaging Release `0.0.x`

Status: **Complete** (2026-10-08; #59 and #77 closed). Signed `v0.0.4` was physically accepted on Android 10 and Android 13: simultaneous WSS authentication, two-way encrypted text delivery, offline mailbox/recovery, no duplicate visible history, in-place updates, reboot and network-change checks. Earlier numeric releases remain immutable.

This is a small messaging-only pre-voice release, not a separate prerelease version class:

- first published source version `0.0.1`, Android `versionCode = 1`, immutable tag `v0.0.1`; follow-up M4.5 acceptance fixes advance numerically (`0.0.2` / `versionCode = 2`, then `0.0.3`, ...);
- signed Android APK/AAB built from the exact reviewed `main` commit;
- GitHub Release containing the verified APK/AAB/checksum;
- direct distribution to a small trusted cohort (initially roughly 2–10 testers; public store publication is not required);
- at least two physical Android devices;
- clean install and identity persistence;
- invite/contact establishment and M3 session bootstrap;
- online E2EE text and offline mailbox/reconnect delivery;
- duplicate/retry/ACK behavior without duplicate visible history;
- process death, relaunch and device reboot recovery;
- establish `0.0.1` as the update baseline; from `0.0.2` onward verify in-place update preserving identity/session/history;
- Wi-Fi/mobile-network loss and recovery;
- no third-party analytics/crash SDK or plaintext diagnostics added merely for testing.

Versioning policy: published pre-1.0 builds use ordinary numeric versions (`0.0.1`, `0.0.2`, ...). Alpha, beta, rc, and other prerelease suffixes are not used.

Exit: `0.0.1` remains the immutable signed baseline; the acceptance-capable numeric follow-up (`0.0.2` or later if blocker fixes are required) is installed on the closed cohort and the full #59 flow is exercised. Blockers are recorded and fixed without unrelated feature expansion. **M5 must not start until #59 is complete.**

## M5 — Voice Core

Status: **Active** (2026-10-09; tracker #84). **Delivery scope frozen 2026-11-10:** one verified, consented, end-to-end encrypted, one-to-one **audio** call between two physical Android phones. Focus on integrating existing components into an auditable call path, not expanding independent research prototypes. This does not relax the exact-native/vendor, cryptographic, storage-continuity, licensing, or physical-release gates (#88, #116, #87).

- Active integration path: #217 and #228, Kenato-controlled upstream M160 ARM64 AAR SHA-256 `f0d73775635533d55644e2ff9d5d21162f2d61f18717756a6ab5436339c0235e`. Owner decision 2026-12-16: build and verify the corrected source on public GitHub Actions without production signing credentials or publishing unadmitted binaries. Retain #172 as historical evidence; complete material native/security/license risks and admission before installation or release.
- Android single-owner, durable encrypted signaling/ACK/effect admission, explicit M2-pinned identity and single-use voice-v2 consent;
- audio-only WebRTC + Opus; one exact-keyed PeerConnection, explicit microphone permission and deterministic teardown;
- **direct P2P ICE only** for M5: no Kenato TURN/coturn/server component and no implicit third-party STUN service. STUN is a separate privacy/architecture decision. Without a relay, CGNAT/restrictive NAT failures are an accepted, user-visible limitation, not a reason for a plaintext downgrade;
- deterministic call state machine and failure handling; no M6 notifications, background-call feature set, or video implementation;
- documented evidence-based review of the exact ARM64 WebRTC binary/source/security/license posture under the single-maintainer review policy in `AGENTS.md`, and real-device JNI/audio checks. Preserve **future video-capable vendor APIs** as a selection constraint; **building a camera/video proof of concept is not an M5 acceptance test**;
- final exact-head/exact-main CI and repository-wide security review, followed by documented P01–P24 acceptance in Kenato under the proportionate physical acceptance policy in `AGENTS.md`. The separate 19-case offline storage-probe device campaign is optional diagnostics; retain automated tests/CI and all substantive invariants. No unapproved voice APK or modification of signed `v0.0.4`.

Exit: #116 actual Android call path, #88 permitted media adapter, and #87 two-phone security/physical acceptance all pass; separately verify #91 deployed OCI backend. Keep M5 OPEN until then, and M6 closed. The former generic roadmap's coturn fallback is explicitly deferred, not silently implemented. See `docs/development/M5_CALL_STATE.md` and `docs/security/M5_PHYSICAL_ACCEPTANCE_PROTOCOL.md`.

## Post-M5 — Parallel Video and Text Development

Status: **Planned** (owner decision 2026-12-13; [#116](https://github.com/StanleyLl0yd/kenato/issues/116#issuecomment-7678293787)). Begin only after M5's voice security, physical acceptance and authorized `0.0.5` release are complete. No video or text feature expansion is part of M5.

- **Video workstream:** develop private, identity-bound, one-to-one end-to-end encrypted video calls, reusing the accepted voice signaling, call lifecycle and reviewed WebRTC foundation where appropriate. Define and review camera consent, permissions, codec support, media confidentiality, resource limits, teardown and physical device acceptance before activation.
- **Text workstream:** evolve the existing M4/M4.5 one-to-one E2EE messaging into a mature, usable chat experience. Preserve established identity/session, durable retry/ACK, offline delivery, replay protection, local history and upgrade compatibility.
- **Shared foundation:** coordinate M6 calling/lifecycle prerequisites and later reliability/security gates, common UI, protocol, storage and dependencies. Use separate scoped issues/PRs; avoid duplicate owners or conflicting protocol changes. Each independently usable increment may be released without waiting for the other workstream, but only after its applicable review, compatibility, security, physical acceptance, protected integration and signing gates.
- Exact feature scope, milestone numbering and release allocation will be established at M5 exit. No implicit approval of TURN/STUN, new infrastructure, group communication, attachments or other scope expansion. No plaintext fallback.

The existing M6–M12 milestones retain their substantive acceptance requirements. Parallel development does not waive shared prerequisites or require both workstreams to finish in the same release.

## M6 — Real Mobile Calling

- foreground/background call lifecycle;
- incoming-call notifications;
- lock-screen behavior;
- speaker/headset/Bluetooth routing;
- audio focus;
- Doze/power-management behavior;
- Wi-Fi/mobile-network transition handling;
- push wake-up abstraction.

## M7 — Reliability

- loss/latency/bandwidth simulation;
- TURN-only paths;
- reconnect behavior;
- server restart/recovery;
- SQLite recovery;
- performance, memory, network, and battery regression checks;
- representative physical-device testing.

## M8 — Security Hardening

- repository-wide security audit;
- protocol/crypto review;
- parser/resource fuzzing and malformed-input coverage;
- dependency/supply-chain review;
- Android backup/logging/permission review;
- server/turn abuse hardening;
- release signing review;
- no open Critical/High findings.

## M9 — Private Device Test

Small real-device cohort. Focus on call quality, OEM behavior, TURN usage, crashes, battery, invite UX, and update/install behavior.

No feature expansion beyond fixes required for test quality.

## M10 — Public Test / Release Preparation

- UI/accessibility polish;
- RU + EN;
- store assets;
- privacy/support documentation;
- final compatibility and release verification.

## M11 — RuStore 1.0

Publish the same reviewed source commit as signed APK/AAB artifacts, with repository-wide release verification.

## M12 — Google Play

Adapt store configuration/policy requirements without forking product source or protocol behavior.

## Post-1.0

Possible work only after evidence of need:

- disappearing messages;
- stronger user-facing identity verification;
- iOS implementation and Android↔iOS interoperability;
- self-hosting improvements;
- multi-device research.

Groups, federation, and richer media beyond the planned one-to-one video and text workstreams are separate architecture milestones and are not implicit extensions of 1.0. Video and further text development are planned in parallel after M5, not restricted to post-1.0; their exact release allocation remains to be established.
