# Kenato — Agent Instructions

This file is the root operating contract for coding agents working in this repository.

Keep it high-signal. Do not duplicate detailed architecture, security, protocol, brand, or contribution documentation here when a stable source already exists.

## Scope

These instructions apply to the entire repository unless a more specific nested `AGENTS.md` exists for a subdirectory.

## Instruction precedence

When instructions conflict, use this order:

1. The project owner's explicit current instruction.
2. This `AGENTS.md`.
3. Accepted Architecture Decision Records in `docs/adr/`.
4. `docs/security/THREAT_MODEL.md` for security assumptions and review triggers.
5. `SECURITY.md` for security-reporting and repository security policy.
6. `docs/architecture/OVERVIEW.md` for architecture direction.
7. `docs/brand/BRAND.md` for UI/brand rules.
8. `CONTRIBUTING.md` for repository workflow.
9. `README.md` for product-level summary.

Do not silently resolve a conflict by inventing a new product, protocol, cryptographic, or architecture direction.

For security-sensitive conflicts, preserve the stricter existing invariant and make the conflict explicit.

## Single-maintainer review policy

Owner decision (2026-12-09): a separate or independent reviewer, third-party approval, or separate review account is no longer a mandatory gate for Kenato. The implementing agent may perform and document its own technical, security, native-binary and license-compliance review. This policy supersedes earlier mandatory reviewer-independence or independent-signoff wording in existing ADRs, milestone contracts, PRs and issues; historical evidence is unchanged.

Review the exact proposed changes, relevant risks and actual evidence; fix blocking findings and record the result on the PR or tracker before protected integration. Reuse valid unchanged evidence. Do not fabricate an independent approval, use a second account to simulate one, or equate green CI with security or license clearance. External advice is optional, not a routine approval requirement.

This changes reviewer eligibility only. All existing substantive security/privacy/cryptographic invariants, exact-native provenance and CVE applicability evidence, redistribution obligations, required CI, branch protections, full repository-wide audit and verification, physical-device acceptance, signing, production authorization and release gates remain in force. Missing evidence, unresolved blocking findings or inaccessible required operations remain blockers; no unreviewed installation or production activation is authorized. Independent measurements, source corroboration and post-merge exact-main checks remain required where specified.

## Proportionate M5 physical acceptance

Owner decision (2026-12-09): the separate offline storage-probe device campaign (L01–L05, M01–M09, R01–R05) is optional diagnostic work, not a release prerequisite. Retain its implementation, automated regression tests and mandatory CI compilation. Do not require the owner to install or run the probe routinely, or expand the harness without a demonstrated defect or material unresolved risk. Prioritize a combined real Kenato installation/upgrade, pairing, messaging, foreground audio, permission/lifecycle, restart, data retention and recovery session on the required physical devices. Preserve every P01–P24 security invariant and applicable product acceptance requirement, including key-first recovery and rollback denial. Use existing automated evidence for controlled internal fault boundaries and practical application/device observations for real platform behavior; do not label synthetic evidence a physical PASS. A concrete unresolved security finding remains a blocker, and focused authorized device fault diagnosis is appropriate when necessary. The separate probe's non-execution alone is not a blocker. Exact-native security/license, protected integration, full repository-wide audit and release gates are unchanged.

## Project

Kenato is a privacy-first mobile communication app for 1-to-1 end-to-end encrypted voice, video and text communication. Voice Core is the current delivery priority; video and further text development are planned after M5.

Brand:

- Name: Kenato
- Visual direction: Zen Minimal
- Primary tagline: `Talk freely.`

Current repository phase:

M0–M4 are complete. M4 — Minimal Messaging completed tracker #49 through #50 protocol/auth, #51 bounded mailbox persistence, #52 authenticated WSS/direct routing, #53 Android messaging/history, and #54 final repository-wide verification. Final audit PR #60 was squash-merged and the resulting exact `main` revision independently passed the required push verification matrix.

#59/M4.5 is complete after the signed `v0.0.4` closed Android 10/13 physical acceptance (2026-10-08). M5/#84 Voice Core is now the active milestone. Keep voice work in focused reviewed slices and do not start M6 or later milestones before M5 exits. The owner approved an M5 delivery scope freeze (2026-11-10): audio-only, direct-P2P ICE and **no new Kenato server, TURN/coturn or implicit external STUN**. Restrictive NAT/CGNAT failure is an explicit M5 limitation. Keep exact-native, storage, crypto and physical acceptance gates; defer video implementation and M6. Do not expand research work unless needed to close a demonstrated release blocker.

Owner decision (2026-12-13; [#116](https://github.com/StanleyLl0yd/kenato/issues/116#issuecomment-7678293787)): after M5 security/physical acceptance and authorized `0.0.5` publication, develop 1-to-1 E2EE video calls and further E2EE text communication in parallel. Do not start either feature expansion during M5. Preserve the existing M4/M4.5 messaging baseline. Reuse shared identity, cryptography, protocol and lifecycle foundations; coordinate shared dependencies and M6–M12 gates; keep scoped issues and PRs separate where practical. Release independently ready increments only after all applicable gates pass. Exact post-M5 feature scope, milestone numbers and release allocation remain to be established in the roadmap.

Kenato's intended product scope is intentionally limited to:

- 1-to-1 end-to-end encrypted voice calls;
- 1-to-1 end-to-end encrypted video calls (planned after M5);
- 1-to-1 end-to-end encrypted text messaging (existing minimal baseline; further development after M5);
- invite-only contact establishment;
- no phone number or email requirement;
- Android first;
- RuStore first, Google Play later.

Do not add phone-number identity, email identity, address-book upload, public user search, groups, file transfer, cloud history, or multi-device synchronization unless an explicit milestone or owner instruction requires it.

## Product delivery and working environment

The next usable release is the primary objective. M5 targets v0.0.5 (or the next unused numeric version): a real verified two-phone foreground audio call and retained encrypted messaging. M160.8195.0.0 is the selected integration candidate; freeze its exact AAR digest and reuse #172/#88 evidence. #217 is the active implementation path; consolidate suitable existing #212/#215/#118/#170/#171/#179 changes instead of multiplying research branches. Resolve demonstrated release blockers and conduct early practical acceptance. Do not independently re-audit WebRTC or investigate unrelated upstream code without a concrete material Kenato risk. Selection is not evidence-based native/security/license clearance. Required consent, authentication, continuity, replay, physical, and repository-wide release gates remain in force.

Work product-first: roughly 60% implementation/integration, 25% security/reliability, 10% testing/release and 5% necessary documentation/research after critical blockers; these are priorities, not limits on security work. Prefer a working end-to-end path to more prototypes. Group coherent changes and reuse valid tests and audits. Explicitly requested full audits and final repository-wide release verification retain their complete scope. Never call a static check or compilation a working call.

Browser ChatGPT sessions may alternate between Windows and macOS. GitHub is canonical; inspect exact branch/PR/check state before resuming, use connected tools for supported operations and GitHub Actions for reproducible verification. Never assume a persistent checkout, local terminal, device, signing secret or infrastructure access. Record durable decisions in existing documents/issues. Supply compact cross-chat handoffs before context loss. Communicate with the owner in Russian; repository technical material in English.

The owner authorizes routine release preparation and publication when the existing release gates are satisfied. Perform eligible merges and releases without repeated confirmation; do not bypass protections, invent approval, or assume store/host access. Ask only for genuinely required physical actions, inaccessible operations or separate authorization; external review is optional.

## Core invariants

These are critical project invariants and must not be weakened without an explicit owner decision and corresponding security/architecture review.

1. The server must never require plaintext user messages, call signaling content, or voice/video media content.
2. Private identity keys never leave the device.
3. Contact identity must never change silently.
4. All untrusted inputs are bounded.
5. There is no public user search or enumeration.
6. Sensitive data and secrets must never be written to logs.
7. Prefer simple, auditable designs over feature-rich abstractions.
8. Do not implement custom cryptographic primitives when mature, reviewed primitives or protocols exist.

## Engineering rules

- Keep `main` buildable and releasable.
- Use short-lived branches and coherent, reviewable pull requests; group related work to avoid needless serial CI.
- Every behavior change requires appropriate tests.
- Protocol changes require compatibility consideration and test vectors where applicable.
- Security-sensitive changes require explicit security impact notes.
- Avoid unnecessary dependencies.
- Do not introduce telemetry or analytics SDKs without an explicit decision.
- Do not commit signing keys, credentials, tokens, secrets, generated release artifacts, or local configuration.
- Prefer the smallest implementation that fully preserves current product and security requirements.
- Do not build speculative infrastructure for hypothetical future scale or features.

## Architecture

Target repository structure:

```text
android/
server/
protocol/
deploy/
docs/
scripts/
```

Current architecture baseline:

- Android client: native Kotlin + Jetpack Compose;
- server: Go;
- media: WebRTC + Opus;
- signaling transport: HTTPS/WSS;
- NAT traversal in M5: direct ICE only, no implicit STUN or TURN; a future relay requires a separate owner-approved milestone/architecture change;
- initial server datastore: SQLite;
- protocol serialization: Protocol Buffers.

The protocol is platform-independent even though Android is the first client.

### Android boundaries

UI must be separate from call, media, session, identity, and cryptographic state.

Do not let Composables directly own or manipulate WebRTC `PeerConnection` objects.

Keep clear boundaries around:

- Identity;
- Crypto/session state;
- Signaling;
- WebRTC transport;
- Audio session;
- Persistence;
- UI/application state.

Android framework concerns should not leak into protocol or cryptographic logic when avoidable.

### Server boundaries

The initial backend is intentionally small:

- one Go service binary;
- SQLite/WAL;
- no new media relay component in M5; coturn is a deferred architecture option, not a deployed M5 service.

Do not introduce Redis, Kafka, RabbitMQ, Kubernetes, a service mesh, or a microservice split unless measured requirements justify the added complexity.

The server may process only the metadata and opaque encrypted payloads required for routing, delivery, invites, public identity material/prekeys, and bounded operational state.

Do not expand durable metadata collection without explicit privacy review.

## Protocol and cryptography

Protocol and cryptographic behavior are security boundaries, not ordinary implementation details.

### Protocol versioning

The wire protocol must remain versioned independently of implementation language.

Protocol changes must consider:

- backward/forward compatibility where applicable;
- unknown message/version handling;
- migration/rollout behavior;
- replay/reordering behavior;
- malformed input handling;
- deterministic test vectors where applicable.

Unknown or unsupported protocol states must fail safely.

Do not silently reinterpret old wire data as a new meaning.

### Cryptographic rules

Do not:

- invent custom cryptographic primitives;
- implement ad-hoc encryption formats when a mature reviewed protocol/primitives exist;
- silently downgrade algorithms or verification requirements;
- bypass authentication/integrity checks to preserve compatibility;
- trust replaced contact identity keys silently;
- serialize private identity keys to the server;
- log cryptographic secrets or plaintext user content.

Any change touching cryptographic protocol, identity lifecycle, invite handshake, authentication, wire protocol, secret persistence, call key establishment, WebRTC security assumptions, push payload contents, logging/telemetry, or backup behavior requires review against `docs/security/THREAT_MODEL.md`.

### Metadata minimization

Keep server-visible metadata to the minimum required for routing and protocol evolution.

When the server does not need semantic content, keep it inside authenticated ciphertext.

Push payloads must not contain message plaintext, contact names, or sensitive call details unless an explicit reviewed design requires otherwise.

## Identity and contact discovery

Identity is generated on-device.

Private identity keys remain on-device.

Contacts are established through explicit invites.

There is no public user search in 1.0.

Contact identity bindings are pinned locally and unexpected identity changes must be visible to the user.

Do not silently auto-accept a changed identity key merely to avoid UX friction.

Invite behavior must preserve the accepted invite-only discovery architecture unless explicitly changed through a new decision.

## Bounded untrusted input

"All untrusted inputs are bounded" applies to more than HTTP body size.

Do not allow attacker-controlled unbounded:

- allocations;
- queues;
- loops;
- recursion;
- retained messages;
- WebSocket connections;
- retries;
- timers;
- parser depth/counts;
- protocol envelopes;
- prekeys;
- invite attempts;
- authentication attempts;
- TURN allocations;
- expensive cryptographic or database work.

Apply limits before expensive processing where practical.

Use:

- explicit maximum sizes;
- bounded queues;
- explicit timeouts;
- bounded retries;
- rate limiting;
- connection limits;
- mailbox quotas;
- expiration;
- cancellation propagation.

Specific numeric limits may live in config or architecture docs, but the bounded-resource invariant is mandatory.

## Messaging

The server is a bounded store-and-forward relay for opaque encrypted payloads.

Prefer direct forwarding without durable mailbox storage when the recipient is online.

Offline storage must remain bounded and expire.

Message delivery, retry, acknowledgement, replay, duplication, and reordering behavior must be explicit and testable.

Do not make reliability improvements by weakening end-to-end encryption or identity verification.

## Voice calling

M5 is strictly audio-only. Video development is authorized only after M5 exits, within the reviewed post-M5 parallel roadmap scope. Require explicit camera consent, reviewed permissions and codec/media security, identity-bound admission, deterministic teardown and physical-device acceptance before releasing video. Preserve end-to-end media confidentiality with no plaintext fallback.

Use WebRTC for media transport.

M5 uses direct P2P only and must fail cleanly when NAT traversal is impossible. Do not silently contact a STUN provider or deploy/enable coturn; both require a separate owner-approved privacy and infrastructure decision.

TURN is an untrusted packet relay and must not require plaintext voice or video.

Do not introduce a media server that terminates end-to-end media confidentiality unless explicitly approved as a product/security change.

## Android security

Private identity and other long-lived sensitive keys should use Android Keystore-backed protection where appropriate.

Do not place sensitive plaintext or secrets in:

- logs;
- analytics;
- crash-report metadata;
- `SavedStateHandle`;
- UI snapshots/test fixtures;
- debug dumps;
- unprotected backups;
- notifications/push payloads.

Backup behavior for sensitive state must be explicit, reviewed, and tested.

Native/JNI copies of secret keys and plaintext must have bounded lifetimes and must be zeroized where the implementation can reliably control the backing native buffer. Do not weaken the M3 JNI zeroizing RAII boundary merely to reduce copying or code size.

Background calling, audio routing, Bluetooth handling, notifications, lock-screen behavior, and Android lifecycle are correctness and security concerns, not merely UI details.

Avoid blocking work on the main thread.

Preserve cancellation and lifecycle correctness.

## Server security

The server must remain safe under malformed, abusive, duplicated, delayed, reordered, and replayed traffic.

Prefer:

- explicit HTTP/WebSocket limits;
- request deadlines/timeouts;
- bounded goroutine/concurrency patterns;
- cancellation propagation;
- structured error handling;
- rate limits before expensive work;
- short-lived TURN credentials;
- bounded mailbox retention;
- minimal durable metadata.

Do not place plaintext user content or private identity keys in server storage, diagnostics, or logs.

Administrative and operational logging must avoid sensitive payloads and secrets.

## Dependencies and supply chain

Before adding a dependency, evaluate:

- necessity;
- maintenance activity;
- license;
- security history;
- binary/native size impact;
- telemetry behavior;
- supply-chain risk;
- whether a simpler standard-library/platform solution exists.

Avoid overlapping libraries that solve the same problem.

Do not replace a mature reviewed cryptographic/networking implementation with custom code merely to reduce dependency count.

Native/cgo/JNI dependencies require additional scrutiny because they affect portability, build security, binary size, and platform compatibility.

Dependency resolution rules:

- use exact dependency/tool versions rather than dynamic selectors such as `latest` or `+`;
- commit ecosystem lock/checksum/integrity files when the ecosystem produces them;
- commit `go.sum` as soon as Go module dependencies require it;
- keep Gradle Wrapper distribution verification enabled and preserve the pinned wrapper JAR checksum gate;
- use package-manager integrity mechanisms rather than blindly executing downloaded tools;
- any direct executable/archive download in CI must use HTTPS plus a pinned version and checksum/signature verification;
- preserve an explicit Dependency Review license policy; do not treat `license-check: true` without an allow/deny policy as license enforcement;
- until an owner-reviewed licensing decision changes ADR 0006, do not silently introduce strong-copyleft AGPL/GPL dependencies that constrain the project's reserved pre-1.0 licensing choices.

For GitHub Actions and CI:

- every non-local GitHub Action must use a full immutable 40-character commit SHA; retain a human-readable version comment;
- critical workflow container images must be pinned by SHA-256 digest;
- checkouts must use `persist-credentials: false`;
- top-level workflow permissions must be empty/read-only and job permissions must follow least privilege;
- `security-events: write`, `id-token: write`, `attestations: write`, and `contents: write` belong only to jobs that actually require them;
- ordinary pull-request workflows must use `pull_request`, not `pull_request_target`;
- do not inherit reusable-workflow secrets or expose production signing/deployment secrets to untrusted PR code;
- repository CI supply-chain policy checks are mandatory and must stay green;
- repository-wide `make test`, protolint, Go/Rust vulnerability scanning, Dependency Review license/vulnerability policy, and CodeQL coverage for Go, Java/Kotlin, Rust, and Actions are part of the current verification baseline;
- merge gates must include the relevant build/tests, SAST, secret scan, dependency review/vulnerability scan, and CodeQL checks that are supported by the current stack.

Release integrity rules:

- release tags are immutable and must resolve to reviewed `main` commits;
- production signing keys/certificates never enter source control;
- release workflows verify source revision, application identity, version, signing identity, checksums, and successful main security gates before producing a production artifact;
- binary release artifacts must receive provenance/attestation when the hosting platform supports it;
- temporary decoded signing material must be removed even on workflow failure.

## Code quality

Prefer simple, explicit, auditable code.

Rules:

- keep responsibilities clear;
- minimize mutable state;
- minimize hidden control flow;
- avoid duplicate sources of truth;
- avoid wrapper chains with no useful semantics;
- avoid abstractions created only for hypothetical future use;
- prefer standard library/platform behavior when it is simpler and sufficient;
- do not optimize for minimum line count;
- do not make a broad rewrite just because another architecture is more fashionable.

Comments must be:

- minimal;
- useful;
- current;
- written in English.

Prefer comments that explain why an invariant exists rather than narrating obvious code.

Do not keep commented-out legacy code.

Remove stale TODO/FIXME comments when their meaning is no longer actionable.

## UI / brand

Brand: Kenato  
Visual direction: Zen Minimal  
Tagline: Talk freely.

Prefer calm, simple, spacious UI.

Avoid:

- security theatrics;
- fear-driven copy;
- visual clutter;
- neon/cyberpunk styling;
- decorative Japanese clichés;
- exposing cryptographic/network implementation details in normal UI.

Follow `docs/brand/BRAND.md` for detailed visual rules.

Do not sacrifice accessibility, legibility, or minimum touch targets for decorative consistency.

## Testing

Every behavior change requires appropriate tests where practical.

Highest-priority security/protocol test areas include:

- protocol compatibility;
- deterministic test vectors where applicable;
- malformed input;
- oversized input;
- replay;
- duplicate delivery;
- reordering;
- identity substitution/change;
- authentication failure;
- invite lifecycle;
- mailbox bounds;
- retry behavior;
- WebSocket disconnect/reconnect;
- TURN credential lifetime/abuse limits;
- backup behavior;
- logging redaction;
- call-state transitions;
- Android lifecycle/background behavior.

For bugs, prefer a regression test that fails before the fix and passes after it.

Do not add tests that merely mirror implementation details without protecting meaningful behavior.

For risky security-sensitive refactors without coverage, add a minimal regression test first when practical.

## Verification

Run the narrowest relevant checks first, then expand when needed.

Depending on repository state and changed area, verification can include:

- formatting;
- lint;
- Kotlin/JVM unit tests;
- Android tests;
- Android build;
- Go tests;
- race detector where relevant;
- protocol tests/test vectors;
- malformed-input/fuzz tests where available;
- dependency/security checks;
- static analysis;
- server build;
- deployment/config validation.

Before a release or full audit, perform repository-wide verification. The current repository-wide contract is `make test` plus the required CI/security/CodeQL gates documented in `docs/development/TOOLCHAIN.md` and `docs/security/GITHUB_SETTINGS.md`.

Never claim a test, build, security scan, race check, or other verification step passed unless it was actually run and completed successfully.

If a required check cannot run in the current environment, state that explicitly.

## Repository workflow

Default workflow:

1. Start from an issue or clearly scoped task.
2. Create a short-lived branch from `main`.
3. Keep changes focused.
4. Avoid unrelated churn.
5. Add or update tests for behavior changes.
6. Document protocol, architecture, security, or compatibility changes.
7. Open a pull request.
8. Explain security/privacy and compatibility impact.
9. Run relevant checks before merge.
10. Prefer squash merge unless preserving a meaningful commit series is useful.

Protocol, cryptography, identity, authentication, persistence, and call-state changes deserve extra review attention.

## Documentation and ADRs

Do not duplicate detailed security/architecture documentation in this file.

Add or update an ADR when changing a durable architectural decision such as:

- client platform strategy;
- server architecture;
- contact discovery;
- protocol ownership/versioning;
- persistent identity model;
- message-storage model;
- media-relay trust assumptions;
- major persistence boundaries.

Update the threat model when implementation changes alter:

- protected assets;
- trust boundaries;
- attacker capabilities;
- security assumptions;
- review triggers;
- explicit non-goals.

Security guarantees must not exist only in code comments.

## Repository-wide audit and refactoring tasks

A request for a full audit, cleanup, optimization, simplification, or deep refactor is an implementation task, not a request for recommendations only.

The objective is to reduce the repository to the minimum necessary complexity while preserving all current functionality, protocol behavior, security/privacy guarantees, compatibility requirements, and supported platform behavior.

### Audit before editing

Before broad refactoring, inspect the whole relevant repository surface:

- production source;
- tests;
- protocol definitions and test vectors;
- resources/assets;
- build scripts;
- CI/CD;
- dependencies;
- deployment/configuration;
- documentation;
- platform integration;
- generated-code integration points.

Identify first:

- actual architecture;
- authoritative state;
- user-visible functionality;
- cryptographic/protocol boundaries;
- persistence formats;
- public/internal contracts;
- framework- or convention-driven entry points.

Do not classify code as unused only because textual search shows no direct call.

Check possible indirect use through:

- callbacks;
- lifecycle hooks;
- reflection;
- serialization;
- Protocol Buffers/generated code;
- dependency injection;
- manifests;
- resources;
- routing/registration;
- build scripts;
- CI/release tooling;
- tests;
- Android platform integration;
- Go init/registration behavior;
- WebRTC callbacks/state machines.

If reasonable uncertainty remains, preserve the code.

### Removal and simplification priorities

Actively remove or simplify when safety is demonstrated:

- dead/unreachable code;
- unused files/resources;
- obsolete legacy paths;
- duplicated implementations;
- redundant checks;
- redundant conversions/copies;
- unnecessary wrappers/helpers;
- unnecessary abstraction layers;
- obsolete feature flags;
- unused dependencies;
- stale commented-out code;
- stale migration leftovers;
- speculative architecture with no current value.

Prefer:

- deletion over deprecation when compatibility is not required;
- consolidation over parallel implementations;
- fewer states and branches;
- fewer sources of truth;
- simpler control flow;
- bounded rather than open-ended behavior;
- standard library/platform behavior over unnecessary custom code.

Do not perform code golf or broad rewrites without measurable value.

### Security preservation during refactoring

A reduction in code size or architectural complexity must never weaken:

- cryptographic verification;
- authentication/integrity checks;
- replay protection;
- identity verification;
- input validation;
- resource bounds;
- rate limiting;
- secret handling;
- logging privacy;
- backup protections;
- protocol compatibility.

Do not remove an apparently redundant security check until the invariant that makes it redundant is explicit, enforced, and covered by tests.

### Refactor verification

Work in small coherent groups.

After meaningful groups, run the relevant checks.

Perform a mandatory second pass after the first refactor pass to catch newly exposed:

- dead code;
- duplication;
- redundant abstractions;
- stale imports/dependencies;
- unnecessary state;
- obsolete compatibility paths.

Never report a build/test/security check as green unless it actually ran.

## App icon source artwork

When the project owner provides a new app icon as a PNG and identifies it as the app icon, treat that exact PNG as the canonical full-color source artwork.

Keep that source as the original raster PNG.

Do not trace, vectorize, redraw, restyle, recreate, recompress, optimize in place, or replace the canonical PNG unless the project owner explicitly requests it.

Do not convert the canonical source into a new vector master such as:

- SVG;
- vector PDF;
- Android VectorDrawable;
- any other vector representation.

Platform-required derivatives may be generated separately from the canonical PNG.

For Android, required derivative assets may include:

- adaptive foreground/background assets;
- monochrome themed icon;
- simplified notification icon;
- raster density variants.

These derivatives do not replace the canonical PNG.

The canonical full-color artwork must remain unchanged unless explicitly requested.

Do not alter its:

- composition;
- colors;
- proportions;
- details;
- crop;
- padding;
- styling.

Android-specific monochrome or notification derivatives may necessarily simplify or recolor the symbol to satisfy platform requirements, but they must preserve the recognizable Kenato symbol and must remain clearly derived assets rather than replacements for the canonical artwork.

If an older icon is currently canonical, keep it until the project owner explicitly supplies a replacement PNG as the new app icon.

## Definition of done

A change is not complete merely because code was written.

Before considering work complete:

- required behavior is implemented;
- relevant tests are added or updated;
- protocol compatibility is considered where applicable;
- security/privacy impact is reviewed;
- threat-model impact is reviewed for security-sensitive changes;
- malformed/oversized/replayed input behavior is covered where relevant;
- documentation/ADR is updated when an invariant or durable decision changes;
- dependency/supply-chain impact is explicit;
- no secrets or sensitive plaintext were introduced into logs or artifacts;
- relevant checks were actually run where possible;
- the final diff is reviewed for unnecessary complexity and unrelated churn.

For repository-wide audit/refactor work, also complete the required second pass and summarize what was removed, simplified, preserved, and verified.

### CI/CD Continuity Policy

- Pending, queued, or running GitHub Actions workflows are temporary execution states, not terminal development blockers.
- Never terminate an otherwise productive development session solely because CI is running.
- Continue independent high-value implementation, testing, review, or remediation while awaiting CI results.
- Enable protected auto-merge for eligible, reviewed, and authorized pull requests.
- Use event-driven workflows for deterministic downstream integration and release steps where appropriate.
- When no independent work remains, use bounded, resource-efficient waiting where supported by the execution environment.
- Resume from existing workflow results without restarting completed work.
- Do not repeatedly poll unchanged workflow states or unnecessarily restart workflows.
- Preserve all required checks, independent approvals, repository protections, security boundaries, full repository-wide audits, and release acceptance criteria.
- If execution limits prevent further waiting, persist exact workflow IDs, commit SHAs, PR numbers, pending checks, and the next executable action in the canonical checkpoint.
- Distinguish temporary CI dependencies from genuine external blockers requiring owner intervention.
