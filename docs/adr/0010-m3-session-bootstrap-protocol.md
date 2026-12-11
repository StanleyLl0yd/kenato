# ADR 0010 — M3 session-bootstrap protocol and server state

Status: Accepted and implemented; M3 final repository-wide verification complete  
Date: 2026-09-10  
Implementation review updated: 2026-09-14

## Context

At initial M3 acceptance, ADR 0009 selected vodozemac 0.10.0 Olm (subsequently upgraded to 0.11.2 under the security amendment to ADR 0009) as the reviewed M3 asynchronous session engine while retaining the existing Kenato ECDSA P-256 identity as the sole contact trust anchor. M2 already provides invite-only creator/redeemer establishment, authenticated public P-256 identity bundles, a 24-hour single-use invite token, and local peer identity pinning.

M3 needs a narrow server-assisted bootstrap so the invite redeemer can establish an Olm session asynchronously without public user lookup, without handing private key material to the server, and without introducing M4 WebSocket routing or offline messaging.

## Decision

M3 adds `kenato.v1/session.proto` and a server-side session-bootstrap boundary with the following rules.

### Public account publication

Each device publishes a bounded `SessionBootstrapBundle` containing:

- its existing Kenato identity id;
- a positive account generation;
- a positive publication revision within that generation;
- the Olm Ed25519 identity public key;
- the Olm Curve25519 identity public key;
- between 1 and 50 public Olm Curve25519 one-time keys;
- a P-256 binding signature from the existing Kenato identity over all of the above.

The server accepts the bundle only if the corresponding M2 identity publication exists and the binding signature verifies against that exact P-256 identity key. A device changing its Olm account must increment `account_generation` by exactly one and a replacement generation starts at publication revision 1. Within one generation, revisions are strictly monotonic except an exact same-revision replay, which is idempotent. The two Olm account identity public keys cannot change within one generation. Old/skipped generations, conflicting same-generation payloads, or a non-1 first revision for a replacement generation are rejected.

The first locally created account may use any positive representable generation because M3 has no shipped predecessor state; the Android implementation starts new installations at generation 1.

The server never receives an Olm private key.

### Deterministic role

The M2 invite redeemer is the M3 initiator. The invite creator is the M3 responder. This role is fixed for the first session created from that invite and is not negotiated.

### One-time-key reservation

After M2 redemption, the redeemer may present the still-live invite token and a P-256 reservation proof. The server verifies that the invite is already redeemed by that exact redeemer and atomically reserves exactly one currently unreserved creator one-time key from the creator's current published account generation.

Reservation is bound to the invite token hash, creator identity id, redeemer identity id, creator account generation, and key id. Exact replay by the same redeemer returns the same signed creator snapshot and reservation while that creator account generation remains current. A creator account-generation replacement invalidates outstanding reservations owned by the old creator generation; a later reserve against the still-live invite must allocate from the new creator generation. A redeemer account-generation replacement does not discard an already allocated creator OTK; if that redeemer had already submitted an initial frame, the old-generation init is invalidated while the creator reservation remains available for a replacement init from the new redeemer generation. A different redeemer or conflicting reservation for the same invite fails closed. If no creator key remains, the operation fails closed; M3 does not use Olm fallback keys.

Within a generation, one-time-key ids are positive, strictly increasing in each signed publication and tracked with a monotonic server high-water mark. A currently available/reserved key may remain present in a later signed publication only with the same id and exact bytes. If a reservation disappears because its invite expires before the creator learns which OTK was consumed, that same id/key may remain in the immediately following signed snapshot so replenishment is not blocked, but the server treats it as historical and never returns it to the available pool. An id that the previous signed publication had already omitted remains explicitly retired and cannot be resurrected. Fresh replenishment uses new ids above the prior high-water mark.

The server also rejects aliasing a currently available/reserved public OTK under a different bookkeeping id. It deliberately does not retain an unbounded historical set of every prior OTK public-key byte string. Correct clients generate genuinely fresh vodozemac OTK material when publishing a fresh bookkeeping id; reusing old private/public OTK material under a new id violates the client contract.

The Android implementation uses one shared protocol/runtime/persisted-state hard maximum of 50 tracked OTKs, with a normal replenishment target of 32.

### Initial Olm frame

The redeemer creates the outbound Olm session locally and submits exactly one opaque Olm pre-key frame. The submit proof covers both identity ids, the invite token, creator account generation, creator reserved-key id, redeemer account generation, message type, and SHA-256 of the opaque frame.

The encrypted plaintext inside that initial Olm frame is a Kenato protocol-control record, not user content. Its canonical bytes bind both Kenato identity ids, SHA-256 of the invite token, the creator account generation and reserved OTK id, and the redeemer account generation. This inner authenticated binding is checked by the creator after Olm decryption and before the inbound session is accepted, so the opaque pre-key frame cannot be transplanted into a different invite/contact/account context independently of the outer submit proof. The deterministic framing is specified in `protocol/README.md` and `docs/security/M3_TEST_VECTORS.md`; the server never parses this plaintext.

The server verifies the redeemer's P-256 proof, verifies that the request matches the existing reservation, snapshots the redeemer's currently authenticated session bundle, and retains the bounded opaque frame only as temporary invite-bootstrap state. It does not inspect or decrypt Olm content. The persistence transaction independently re-checks that the inserted init's `redeemer_account_generation` still equals the redeemer's current published generation. This database guard closes the service-validation/store-commit race with a concurrent redeemer account rollover and causes a stale-generation insert to fail atomically.

An exact replay of the same canonical submit payload is idempotent. A different frame or metadata for the same invite conflicts. Only Olm pre-key message type is accepted for this bootstrap operation.

The Android initiator persists the created session and exact pre-key frame before network submission. If submit fails or the process restarts, the same persisted frame is retried rather than creating another outbound session. Once submit succeeds, cancellation is intentionally suppressed until the local pending-init marker is durably cleared.

### Creator claim

The creator claims the completed M3 bootstrap with a P-256 creator proof. A successful M3 claim returns:

- the authenticated M2 redeemer identity bundle and redemption proof;
- the authenticated redeemer M3 session bundle captured for the submitted initialization;
- the exact creator account generation and reserved one-time-key id/public key;
- the opaque Olm pre-key frame;
- the redeemer's original submit signature.

The server stores the signed creator M3 snapshot from which the OTK was allocated and re-validates it internally at claim time; the snapshot itself is not redundantly returned on the wire because the creator already owns the corresponding local account state. The service re-validates the stored M2/M3 bundles, verifies that the reserved OTK belongs to that signed creator snapshot, reconstructs the submit canonical payload and re-verifies the redeemer signature before returning the result.

The Android responder re-verifies the returned M2 redemption and redeemer M3 binding, verifies the submit proof, requires the returned creator generation and exact OTK id/public bytes to match its local account state, creates the inbound session using the expected redeemer Curve25519 identity key, and verifies the decrypted inner session-init control record before durably accepting the session.

The server deletes the invite relationship and associated temporary reservation/init state in the same SQLite transaction that produces the claim result. As with M2's destructive claim, loss of a successful claim response before the creator durably commits local state requires a fresh invite rather than retaining social/session-bootstrap metadata for replay recovery.

After the destructive claim returns, the Android responder does not honor cancellation until response verification and local commit completes or fails. The two local stores cannot be atomically committed together, so the authenticated M2 contact pin is committed first and the atomic M3 inbound state second. If M2 commit fails, M3 state and the OTK remain untouched. If the M3 commit fails, the valid M2 pin may remain but no session is persisted and the OTK remains unconsumed; because the server claim is already consumed, recovery requires a fresh invite. M3-first ordering is forbidden because it could leave a session without its durable M2 trust anchor.

### Resource bounds

- session-bootstrap wire request/response: 128 KiB maximum;
- opaque Olm frame: 96 KiB maximum;
- application plaintext at the M3 crypto boundary: 64 KiB maximum;
- Olm public keys: exactly 32 bytes;
- public/tracked one-time keys per account: 1..50 for publication and at most 50 persisted;
- Android persisted active sessions: at most 256;
- retained current server session-bootstrap rows: no more than the M2 identity-row cap;
- one reservation/init chain per bounded live invite;
- all M3 HTTP handlers share the existing process-wide pre-crypto concurrency/rate gate and bounded operation deadline with M2;
- SQLite writes remain serialized and subject to the existing busy timeout.

### M3/M4 boundary

`SessionCiphertext` defines an application/native cryptographic envelope only. M3 does not add WSS, routing, offline mailbox, acknowledgements, retries for ordinary application messages, conversation history, or any server endpoint for ordinary encrypted messages. Those remain M4.

## Persistence and failure semantics

M3 upgrades the additive SQLite schema from M2 `user_version = 1` to `user_version = 2`. Existing M2 identities/invites remain in their original tables; M3 adds current public session-account bundles, available OTKs, temporary invite reservations, and temporary init frames/proofs. Unknown newer schema versions fail closed.

Session bootstrap publication replacement, OTK reservation, init submission, and claim/deletion are transactional. Reservation deletes the chosen OTK from the available pool in the same transaction that creates the reservation. Init insertion is protected by `session_inits_redeemer_generation_guard`, which rejects a stale redeemer generation inside the SQLite write transaction even if a rollover raced the earlier service-layer validation. Successful claim deletes the invite; foreign-key cascades delete the reservation/init records in that transaction. Expired invites cannot reserve, submit, or claim; startup/hourly retention cleanup deletes expired invite rows and cascades temporary M3 rows.

The Android session repository separately provides app-private atomic M3 account/session persistence. `AtomicFile.openRead()` is allowed to perform its backup recovery before the recovered base-file size is validated, so a pending valid backup is not incorrectly rejected as missing/corrupt. Outbound encryption and inbound decryption commit the advanced ratchet snapshot before ciphertext/plaintext is returned. Inbound-session creation commits account OTK consumption and the new session in one M3 state write before plaintext escapes. Every native account/session snapshot uses a fresh random pickle key protected by Android Keystore wrapping; persisted-state/Keystore mismatch fails closed and requires explicit recovery rather than silent account regeneration.

The JNI bridge treats temporary native plaintext and pickle-key copies as short-lived secret buffers and zeroizes them on drop, including error paths, after response bytes have crossed the JNI copy boundary. This defense-in-depth memory hygiene does not alter wire or persisted-state semantics.

The server does not attempt to recreate missing or corrupt session-bootstrap material. Clients treat missing, mismatched, changed, or unverifiable M3 identity/account material as a failed bootstrap rather than silently starting a different session identity.

## Compatibility

The M3 schema extends the existing `kenato.v1` package in a separate file and does not reuse or change M2 field numbers. Unsupported `protocol_version` values fail explicitly. Kenato-owned signatures and the initial-session control plaintext use domain-separated canonical byte framing independent of protobuf serialization. Deterministic bootstrap/reservation/submit/claim/control vectors are documented in `docs/security/M3_TEST_VECTORS.md` and exercised by Go tests.

## Security impact

This design exposes to the server only public Olm account material, a bounded one-time-key allocation decision, temporary invite relationship metadata already present in M2, and an opaque authenticated ciphertext frame. It does not expose any Kenato or Olm private key or plaintext.

A malicious server can deny service, withhold public keys/frames, exhaust allocations, or replay stale valid public session material within accepted version/generation rules. It cannot make a correct client silently accept a substituted M3 engine identity, wrong local creator generation/OTK, altered submit context, stale redeemer generation committed after rollover, or transplanted initial frame without causing P-256 binding/proof, transaction guard, local provenance, expected-peer Olm identity, or inner control-record verification to fail, assuming the pinned Kenato identity key and Olm primitives remain uncompromised.

The protocol/server and Android/native portions of the M3 bootstrap were implemented together under ADRs 0009 and 0010 and merged through #34/#40. Final M3 verification #35 completed the literal repository-wide audit/remediation, exact-head gates, squash merge, and exact-main verification before #35/#31 closed. M4 routing/mailbox/product messaging was not started as part of M3.
