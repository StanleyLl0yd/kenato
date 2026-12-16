# ADR 0012: M5 encrypted voice signaling over existing M3/M4

- Status: Proposed for #86; **not** an approved wire contract or a working call
- Date: 2026-10-09
- Scope: client-only audio-call signaling design; no backend or transport endpoint changes

**Current scope note (2026-12-07):** The sections below record successive isolated research/implementation stages, not the current runtime wiring. Draft #217 integrates the foreground path; see `docs/development/M5_M160_VOICE_INTEGRATION.md`. The owner-approved M5 scope freeze permits direct host ICE only, with no external STUN, TURN, new server, video or background calling. This note does not approve the wire contract, native/legal review, physical acceptance, or production activation.

## Context

M4's `MessagingPlaintext` is a **text-only** record inside authenticated M3 ciphertext. The Android inbound path strictly decodes it, imports it into durable chat history, and only then ACKs. A call offer cannot be impersonated as user-visible chat text or passed directly to the existing conversation pipeline. The Go relay must see only the existing bounded M4 routing envelope and ciphertext.

The first M5 slice (#85) supplies a pure single-call state reducer and no transport. The existing M4 mailbox has a maximum 72-hour TTL; it does not imply a ringing or call-event replay policy. The in-memory 64-call retired cache is not durable replay defense.

## Provisional codec proof in the draft PR

A standalone, unconnected `VoiceSignalingPlaintext` schema and Android strict codec use encrypted **application protocol version 2**, while the external M4 Envelope stays at version 1. Version 2 is deliberate domain separation: an M4-only Android receiver rejects it rather than interpreting the call id as chat text. Fields 1-6 keep M4 identity, message and time bindings; field 7 is the call id, field 8 the signal kind, and field 9 the kind-specific body. The codec accepts only fields 1-9 exactly once and in canonical field order, including an empty field 9 for bodyless signals. Tests are local codec tests, not transport security evidence.

This provisional schema is not sent over the network and does not implement application capability discovery, state journal, glare switching, SDP semantic validation, DTLS verification, or WebRTC. Do not connect it to the M4 inbound handler until the entire atomic handoff/classification/replay/ACK design is reviewed.

## Proposed decisions to resolve before implementation

1. **No new server component.** Reuse the established M3 identity-bound Olm encryption and authenticated M4 WSS envelope, ACK, retry and bounded mailbox routing. Do not add HTTP APIs, Go message-type metadata, TURN/coturn, plaintext SDP, or an unauthenticated voice channel. Keep M4 wire protocol v1 and existing text behavior intact.
2. **Distinct encrypted application type.** Define a versioned `VoiceSignalingPlaintext` (never reinterpret `MessagingPlaintext.text`) with an explicit signal kind: OFFER, ANSWER, REJECT, BUSY, HANGUP, ICE_CANDIDATE, END_OF_CANDIDATES. The encrypted record includes sender/recipient identity ids (32 bytes), envelope message id (16 bytes), independent call id (16 nonzero bytes), sent timestamp, absolute expiry and a kind-specific bounded body. Both identity ids, message id and expiry must match the authenticated outer envelope exactly after M3 decryption. Signal contents and type are invisible to the relay.
3. **Compatibility is explicit, never guessed.** Older Android builds cannot decode this application type. Do not generate an M5 offer to a peer until a separately authenticated encrypted capability exchange proves it supports the exact call-signal protocol. Define this exchange and its fail-closed downgrade behavior before enabling a Call UI. Unknown versions and unsupported kinds must not fall back to chat display.
4. **Canonical parsing and limits.** Reject missing/duplicate/unknown fields, nonminimal encodings, contradictory kinds and noncanonical round trips. Keep encrypted M4 ciphertext under its existing 64 KiB maximum. Proposed stricter inner bounds: SDP up to 16 KiB; a single ICE candidate up to 4 KiB; at most 64 remote candidates per call; no arbitrary unbounded lists. Enforce UTF-8 and SDP/ICE structural limits before handing values to WebRTC. Authentication alone does not make SDP or ICE safe.
5. **Short-lived signaling.** Proposed maximum authenticated event lifetime: 90 seconds from send to expiry; receiver also rejects expired events, impossible timestamps and excessive future skew before any UI or media effect. The outer envelope expiry must exactly match the inner expiry. A stale offline mailbox delivery must never ring a phone. Do not silently extend expiry on retry.
6. **Durable replay and ACK ordering.** Inbound (owner identity, sender identity, envelope message id, call id, kind, expiry) deduplication must survive process restart, be bounded/expired, and be committed consistently with M3 ratchet advancement before sending an ACK. Conflicting replay under an existing message id fails closed. Event validation and persistence must occur before reducer side effects. Retrying the exact encrypted envelope must never restart media or duplicate an offer. Recovery must not render call events as chat-history entries. Implementation must explicitly handle failure between ratchet commit, app classification, replay journal commit and ACK; no standalone volatile replay cache suffices.
7. **Call/key identity.** The signaling dispatcher verifies the already pinned contact and M3 session, not a claimed peer id in an untrusted frame. The receiver constructs `VoiceCallKey` from validated identities/call id only after authentication, time and replay checks. Media may start only after local acceptance and verified authenticated answer semantics.
8. **SDP/fingerprint binding.** Offer/answer SDP and the DTLS fingerprint must be authenticated inside the same E2EE record. WebRTC must validate the negotiated peer fingerprint against the authenticated offer/answer; no unauthenticated or silently substituted fingerprint, unprotected candidate or opportunistic fallback.
9. **Glare policy to implement and test.** When both identities call each other simultaneously, compare canonical raw pinned identity ids deterministically to elect one winning outgoing call; retire the losing local offer before processing its incoming counterpart. Neither side may start two media sessions. The #85 reducer does not currently implement this swap; it must be extended and tested separately before enabling signaling.
10. **Connectivity limitation.** Without a new relay or external STUN, direct host ICE P2P may fail behind symmetric NAT/CGNAT. Do not claim universal reachability or mark M5 complete without documented physical test results and an explicit product decision about the no-TURN limitation.

## Isolated durable replay journal in M5/#86

The standalone Android replay journal now has a bounded (512 records; 64 KiB) checksum-protected no-backup AtomicFile store for **metadata only**: owner and peer identities, authenticated message/call identifiers, signal kind, expiry and SHA-256 of the exact encrypted M4 envelope. It does not retain SDP, ICE, plaintext, ciphertext or chat history. A reused peer/message id with changed ciphertext is a conflict. A fresh offer id reusing an existing live peer/call id is durably suppressed, even after process restart. Expired records are pruned; a full live journal rejects new admissions rather than evicting active replay evidence.

The journal requires the already **M3-committed** `SessionMessageHandoff` and validates exact encrypted inner/outer identity, ids, version and expiry before persisting metadata. It must run **after atomic ratchet+handoff commit** and **before ACK or reducer effects**. It does not yet own the M3 handoff completion or restart reconciliation: existing `MessagingRecoveryCoordinator` still assumes all handoffs are chat messages. Connecting this component without typed recovery and ACK changes is prohibited. Local SHA-256 detects accidental corruption, **not** hostile tampering by an attacker controlling app storage.

## Safe implementation order

- First review this contract, compatibility and capability negotiation, with canonical golden vectors shared where possible.
- Add a bounded strict codec and malformed/version/identity/time/replay regression tests **without** changing M4 text transport behavior.
- Design the atomic encrypted-message classification, durable replay journal, handoff and ACK boundary together; only then dispatch to the call-state reducer.
- Implement and review WebRTC audio/ICE separately under #88, then two-phone NAT/security acceptance under #87.
- Keep this ADR Proposed until the implementation and security review establish exact bytes, immutable version semantics and recovery behavior.

## Non-goals

No backend endpoints, server type dispatch, coturn, audio recording, video, group calls, push/background calling, M6, app version bump or user-visible claim that voice calling currently works.


## Crash recovery of voice M3 handoffs (isolated building block)

An inbound voice signal may be retired only after the atomic M3 decrypt/ratchet/handoff
commit. The isolated `VoiceInboundHandoffRecovery` performs canonical inner/outer
validation, durably imports **live** events into the bounded voice replay metadata
journal, then makes them eligible for an idempotent M4 ACK. A duplicate event has
no second replay import. A fully validated event that has expired while the app was
down can instead have its already-committed M3 handoff retired **without any ACK
or reducer/media effects**. The journal never makes expired entries ACK-eligible.
Failed or corrupt imports must retain the M3 handoff and must never authorize ACK.

This component is not yet connected to the M4 WSS handler or M3 handoff lifecycle.
The caller must durably complete the handoff in a correct crash-safe order, then
coordinate authenticated ACK dispatch. The current `MessagingRecoveryCoordinator`
still treats all handoffs as chat; **do not wire voice to live receiving** until
typed history/replay separation, outbound staging/recovery and explicit capability
negotiation are in place.


## Type-aware restart recovery (not connected to production)

`MessagingRecoveryCoordinator` now accepts an **optional** M5 recovery adapter. With
that adapter, only canonical M4 version-1 handoffs enter conversation history;
M5 version-2 handoffs enter the separate validated voice journal and retain live
ACK eligibility there. A fully validated expired M5 handoff can be retired
without ACK. Text and voice idempotency-key collisions fail closed in either
arrival order. Unsupported outbound voice handoffs, unknown versions and missing
voice adapters also fail closed, without converting SDP or ICE into chat.

The default production constructor intentionally omits M5, so existing M4
behavior and startup are preserved. This does **not** enable calling or change
the WSS inbound decrypt handler, outbound sender, WebRTC, or capabilities.
Live delivery requires a separate reviewed M3 decrypt/typed stage integration
and encrypted capability negotiation (see #97).


## Required semantic durability before live voice ACK

A journal containing only hashed replay metadata **cannot** reconstruct the
authenticated SDP/ICE payload if the process dies after its M3 handoff is
removed. Consequently, the optional typed voice recovery adapter now requires
a separate `MessagingDurableVoiceEventSink` to persist the **exact** authenticated
live voice handoff before marking replay metadata ACK-eligible and completing
the M3 handoff. The sink must be idempotent by owner/peer/message id and
throw on any persistence failure or payload conflict. Failure retains the M3
handoff and never creates new ACK eligibility. Fully validated expired events
bypass the sink and generate no ACK.

No production semantic sink exists yet. In-memory callbacks and volatile
reducer state are **not** suitable implementations. An encrypted, bounded,
restart-recoverable client store and exact M3/M4 dispatch/capability integration
remain blocked under #97; do not opt into voice recovery in the live app before
those are reviewed.


## Isolated encrypted semantic event store

The next client-only, **not-wired** primitive adds `DurableVoiceSemanticEventRepository`
implementing the durable semantic sink required by the type-aware recovery
contract. Exact canonical authenticated M5 plaintext and its envelope SHA-256
digest are stored atomically in an **Android no-backup file encrypted with
non-exportable app-specific Android Keystore AES-256-GCM**, independently from
M3's native pickle wrapping key. Each persist uses fresh provider-generated
GCM IV, a constant protocol domain + the 32-byte owner id as AAD, and a strict
versioned binary envelope. Authentication failure, missing Keystore key,
partial writes, wrong owner, conflicting sender/message id and invalid
M4/M5 bindings all fail closed without replacing an existing live event.

The journal is bounded to 128 live records and 2 MiB, reclaims expired records
only when admitting new events, and restores only unexpired canonical
plaintext for a future foreground call consumer. The test suite uses an
independent JVM AES-GCM cipher to verify restart, ciphertext tampering,
AAD substitution, replay, write faults, expiry, capacity, and canonicality.
No SDP/ICE is written unencrypted to disk or sent to the Go relay.

This sink is not yet linked to app startup, call state, inbound M3 decrypt or
WebRTC. Clearing identity-scoped data, exact consumer-once semantics,
capability exchange, bounded ICE ingestion and the two-device acceptance
still require review under #97/#87. **Do not enable live voice ACK or call
signaling based on this storage primitive alone.**


## Signed out-of-band capability proof (isolated opt-in)

The standalone `VoiceCapabilityProofWire` defines a **challenge-bound** identity
attestation for encrypted application version 2. The remote M2 P-256 identity
key signs a canonical, domain-separated statement containing the signing
identity, exact intended contact identity, 16-byte CSPRNG challenge, supported
application version and five-minute maximum lifetime. Verification uses the
*already pinned* M2 public key, never a key carried in the message, and
rejects substituted contacts, stale/future timestamps, unknown protocol
versions and noncanonical proof encodings. The relay is not involved and
legacy clients receive no v2 payload as a compatibility probe.

This standalone codec neither generates nor persists challenges, and it
provides no transport, QR/UI or device-capability state. A future
challenge/response flow must generate unpredictable, never-reused challenges
for a *specific* pinned peer, consume each challenge exactly once, require
explicit user consent and durably remember only positive peer support.
A signed proof must never be interpreted as general permission to place calls.
Until that full flow is implemented, M5 outbound v2 signaling remains
**disabled**. No M2 server schema change is required for this optional
out-of-band handshake.

## Durable suppression of reused call identifiers

M5's v2 replay-journal format now stores an authenticated OFFER's *admission
decision* (`suppressedOffer`) alongside its metadata. A second live OFFER
reusing the same pinned peer/call id remains suppressed even if the original
event expires first, the journal prunes that original, or the process restarts.
The journal exposes **separate** recovery lists for ACK permissions and
semantic effect-dispatch permissions. ACK may still be sent for a durably
suppressed event, but **that event never receives call-effect permission**.

On a local upgrade from legacy replay-state format v1, existing live OFFERs
are conservatively marked suppressed because their original admission
decisions were not stored. This intentionally may drop an in-progress
unreleased M5 test call; it never resurrects a replay or prevents durable
ACK. New writes use format v2; strict checksum, owner and record validation
remain mandatory. Production reducer/UI dispatch is still **not connected**.


## Matching recoverable events to replay admission

The independent encrypted semantic payload store intentionally preserves all
authenticated events, including later OFFERs suppressed for reusing a live
call identifier. **Semantic storage alone must never authorize a call effect.**
The isolated `RestorableVoiceSignalMatcher` intersects live replay
**dispatch** permits and decryptable semantic payloads, using a shared clock
snapshot. Any permitted entry without exactly one matching authenticated
owner/peer/message/call/kind fails closed. Stored suppressed events without
a permit are never returned, including after restart or the original OFFER
expiry. Receipt and ACK eligibility are deliberately independent.

This is a **read-only candidate selector**, not an exactly-once dispatch
claim, consumer transaction, reducer, authorization to ring, or WebRTC hookup.
Real foreground side effects must additionally be durably claimed once and
revalidated for expiry and pinned peer before execution; they remain
disabled under #97.

The match also compares SHA-256 of the **exact authenticated M4 ciphertext
envelope** from both independently stored records, not merely IDs and call
kind. A mismatched digest refuses all matching candidates, preventing
accidentally crossed ratchet/replay journal versions from authorizing effects.

The recovery write ordering remains: atomic M3 ratchet/handoff, authenticated
semantic ciphertext stored with Keystore AES-GCM, replay admission recorded,
then M3 handoff removal and transport ACK. A crash before replay admission
leaves semantic content without a permit and yields **zero** dispatch candidates.
A crash after replay admission but before M3 cleanup can be reconciled
idempotently, subject to a future atomic, one-time foreground claim.


## Opt-in type-aware inbound M3/M4 delivery (not activated)

The isolated `VoiceInboundPersistenceFacade` can now be explicitly injected
into `DurableMessagingInboundDeliveryHandler`; the production/default
constructor **still uses M4 text-only behavior**. When the voice adapter is
provided, the handler performs strict canonical classification **only after**
authenticated M3 decrypt, never from relay-visible fields. Version-1 plaintext
still enters durable chat history. Version-2 plaintext is first retained in
AES-GCM encrypted semantic storage, then in the bounded replay receipt
journal; the M3 handoff is completed and an M4 ACK is emitted only after
both writes succeed. Any failure retains the atomic M3 ratchet handoff.

Already durably received voice ciphertext can be redelivered without a second
ratchet decrypt only if the exact envelope SHA-256 matches a replay receipt
**and** its matching authenticated, restorable semantic payload still exists.
Changed ciphertext, message-id cross-type collision, incomplete semantic
storage, missing replay admission or storage corruption fail closed and
require restart reconciliation. Suppressed OFFERs remain ACK-eligible but
receive no reducer/media effects.

**No runtime WSS wiring is changed here.** The handler's default text-only
mode remains in effect. An explicit audited app initialization path,
capability proof consumption, call-effect claims, outbound voice staging and
two-device acceptance are required before voice calling is enabled. No
server endpoint or protocol type metadata was added.

The exact-duplicate shortcut is valid **only for the same authenticated outer
envelope bytes**. It must not decrypt again after advancing the M3 ratchet.
Conversely, if AES-GCM semantic state exists but the replay receipt is missing,
this handler refuses to re-decrypt and leaves the M3 handoff for deterministic
restart recovery. A valid cached ACK must never mean the associated OFFER is
eligible for ringtone or media; replay suppression and one-time semantic
dispatch are independently required.


## Verified voice ACK recovery after a crash

A replay receipt is **not sufficient** to resume ACK transmission. The M4
recovery coordinator now requires an explicitly supplied M5
`VoiceInboundPersistenceFacade` whenever live voice replay receipts exist;
otherwise it fails closed. The facade reads the Keystore AES-GCM semantic
record and authenticates its exact replay identity, message, call, kind,
expiry and SHA-256 digest of the originally encrypted M4 envelope under one
clock snapshot. A partial write (replay committed but semantic missing),
corrupt ciphertext, wrong owner, or mismatched metadata aborts the entire
recovery plan without returning ACKs. Authenticated suppressed OFFERs remain
ACK-eligible but have no semantic call-effect permission.

The default M4 recovery remains text-only, and production still does not
supply the optional voice adapter. This change does not enable WSS voice,
outgoing voice, WebRTC, ringing or release packaging.


## Durable, explicit signed peer voice capability consent (isolated)

`DurableVoiceCapabilityConsentRepository` is a **client-only, opt-in** store
for a future verified-contact, out-of-band capability exchange. Its data
must be written to a **separate** Android no-backup AtomicFile, encrypted
with AES-GCM, an independent owner-bound AAD domain, and an Android Keystore
non-exportable key. This codec does not configure that file or connect a
production call flow.

To request an attestation, the owner chooses an already pinned M2 peer
identity and generates a CSPRNG 128-bit single-use challenge valid for at
most five minutes. Only a canonical, pinned-peer P-256 signature binding
both identities, the outstanding challenge and the signed window, plus an
explicit user approval, can atomically replace that pending challenge
with durable positive v2 support. Confirmation **erases** the challenge;
a replay, wrong owner/peer/key, expired/rotated challenge or torn write
never grants capability. The 128-contact encrypted state is bounded,
identity-recovery clearable, revocable per peer and fail-closed on
authentication or storage faults. Unknown M4 peers are never probed by
sending them a v2 call payload.

Only a future audited UI/QR transport may surface these challenges and
attestations, source pinned keys from M2 contacts, and gate outbound
voice staging with the persisted positive result. **A capability does not
grant consent to any individual call**, does not bypass M3 E2EE, and never
starts ringing or media by itself.

The standalone Android adapter is available with dedicated
`kenato_m5_voice_capabilities_v1.enc` under `noBackupFilesDir` and
`com.sl.kenato.m5.voice-capability.v1` Keystore alias. It is not installed
in the application's live dependency graph. Initialization must use this
adapter rather than the semantic-event storage instance.

On destructive identity recovery, the Android adapter also deletes its
dedicated Keystore alias **before** removing the atomic file. Old encrypted
capability grants then cannot be restored by replaying a stale file under
the previous key. A failed key deletion aborts the reset without reporting
success; the app must never continue treating those grants as authorized.


## One-time durable voice effect claims (isolated)

Replay journal format v3 records a separate persisted `dispatchClaimed` bit per
message, while leaving durable transport ACK rights unchanged. A verified
candidate can be atomically claimed before an observable reducer, ringtone or
media effect. Repeated attempts, expired records and previously suppressed
OFFERs return no effect. Failed writes never return an event. The same
single-process write lock serializes journal imports and claims across journal
instances; a multi-process Android deployment requires its own interprocess
serialization before opt-in.

Migrating v1 or v2 replay files conservatively marks *all* legacy events
claimed, since earlier formats could not prove whether a side effect happened.
This can discard unfinished test calls but cannot resurrect an old call; ACK
correlation remains intact. `RestorableVoiceSignalMatcher.claimRestorableCandidate`
first independently verifies AES-GCM semantic storage against exact replay
envelope digests and only returns decrypted payload after the claim is durable.
This is an at-most-once admission primitive, not a guarantee that a side
 effect happens after a crash, nor a call authorization by itself. No app UI,
WSS or media reducer is connected yet.
