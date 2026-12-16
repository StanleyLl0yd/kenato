# M5 voice: physical acceptance evidence protocol

Status: **PLAN ONLY - NOT EXECUTED, NOT APPROVED FOR RELEASE**.
Trackers: #87 (security/physical exit), #116 (Android runtime), #88 (WebRTC AAR), #217 (active M160 integration), #91 (deployed Go runtime). Historical #118/#123 evidence remains applicable only to its reviewed scope.
Baseline published test APK: **0.0.4**. M6 out of scope.

## Execution gate and rules

The published v0.0.4 application has no M5 voice runtime. The isolated #217
`com.sl.kenato.m160voice` candidate implements the foreground runtime, but
implementation and successful CI do not authorize native execution or installation.
Require the applicable evidence-based native/security/license clearance under `AGENTS.md`, exact-build
integrity verification and test authorization before running live audio scenarios.
The candidate has a distinct package and cannot prove an in-place signed
v0.0.4 upgrade. This controlled **local test build** protocol does not authorize
APK publication, new service, STUN/TURN infrastructure or microphone enablement
outside the approved foreground test. A reviewed test harness may fault-inject Android
Keystore/AtomicFile behavior; it must never export private keys, ratchet
plaintext, SDP/ICE, microphone frames, contact identifiers, or ciphertext to
CI artifacts, logcat, crash reporters or issue comments.

**Do not silently reset app storage or regenerate contact identities** to make
a failing case pass. A failed migration or inaccessible key is a security
finding. Destructive recovery needs an explicit user action, its own evidence
and a reviewed rollback decision.

For each run, record the tested exact Git commit, local build identifier and
APK SHA-256, intended signer fingerprint, Android application version,
device model, Android release/API level and security patch, both network
topologies and a UTC run interval. Redact or hash device serial numbers;
never attach full bugreports without a privacy review.

Read-only environment inventory (no permission changes):

```sh
adb shell getprop ro.build.version.release
adb shell getprop ro.build.version.sdk
adb shell getprop ro.build.version.security_patch
adb shell getprop ro.product.model
adb shell dumpsys package com.sl.kenato
```

Collect **only** case ID, pass/fail, approved fixed diagnostic codes,
timestamps, separately counted encrypted WSS sends and redacted local
call-key correlation from a reviewed test-only harness. Avoid `logcat`
exports containing sensitive payloads. The M4.5 user-initiated diagnostics
viewer is not evidence that M5 effects or native audio actually ran.

## Device and topology matrix

- At least two **physical phones per end-to-end call**. Cover Android 10,
  Android 13 and Android 14 or newer across the campaign. Android 14+ must
  verify the relevant foreground-service and microphone permission rules at
  the actual target SDK. Report hardware Keystore properties as *observed*,
  never assume hardware-backed keys based only on API level.
- Test direct connectivity on the same Wi-Fi, different networks and
  mobile/CGNAT as applicable. Without approved TURN, some NAT paths must
  fail with bounded cleanup; no connectivity workaround may forward audio
  through a new server.
- Test in-place upgrades from the installed 0.0.4 baseline with existing
  identity, contact trust, M3 ratchet and pending messages. Preserve the
  original state. Android device-to-device restore and process-restart
  cases are separate; neither is equivalent to fresh installation.

## Acceptance scenarios (record every case independently)

| ID | Test | Required evidence / invariant |
| --- | --- | --- |
| P01 | Pair using explicit user-visible identity and QR challenge/proof on both devices | Two independent approvals, pinned M2 identity, single-use signed voice-v2 capability; no implicit text-peer upgrade |
| P02 | Legacy M4 text-only contact | No unsolicited unsupported v2 probe, text messaging unchanged |
| P03 | Ordinary outgoing and incoming audio | Exact peer/call-key effect execution, user microphone consent and keyed local media lifecycle; no raw IP/SDP/ICE logging |
| P04 | One device denies or revokes RECORD_AUDIO | No microphone capture or orphaned media; clear local failure |
| P05 | Simultaneous offers / active busy | Deterministic glare/busy outcome, no second active media instance |
| P06 | Ring timeout, rejected, missed, local hangup | Correct bounded control signaling only while still approved; no leaked audio |
| P07 | Media failure or connect timeout | Keyed STOP_MEDIA, no stale ACTIVE transition and no resource leak |
| P08 | Revoke M2 pin/voice consent in OUTGOING_RINGING | No SEND_HANGUP after revoke, retire call |
| P09 | Revoke in INCOMING_RINGING | No SEND_REJECT after revoke, retire call |
| P10 | Revoke in CONNECTING or ACTIVE | Only exact-key local STOP_MEDIA; zero new encrypted peer sends |
| P11 | Revoke between reducer proposal and effect runner | Revalidate at execution boundary, fail closed |
| P12 | Stale callback after teardown or a new call | Cannot stop unrelated media or resurrect a retired call |
| P13 | Duplicate, reordered, expired, tampered and replayed voice events | No second ratchet advance/effect, no ACK before durable encrypted semantic import |
| P14 | Restart/process death during accepted/pending ACK and staged outbound v2 | Durable recovery with single-use claims, no plaintext replay or duplicated media |
| P15 | Offline expiry and reconnect | No post-expiry side effect, deterministic cleanup and bounded retries |
| P16 | Direct P2P blocked by CGNAT/no TURN | Document controlled failure, no server fallback or silent privacy expansion |
| P17 | Android activity recreation and overlapping send/bootstrap | Shared M3 owner and ratchet state, no duplicate session creation or lost outbound handoff |
| P18 | Low storage, interrupted AtomicFile write and process kill | Old or committed state is coherent, never partially accepted |
| P19 | Keystore alias loss before decrypt and between decrypt/re-encrypt | No replacement alias, no silent consent/state overwrite and no ACK |
| P20 | Reinstall/upgrade/old APK after legacy KNS3 to KAE2 migration | One-way policy, explicit recovery/downgrade outcome; old APK cannot silently recover plaintext |
| P21 | Restore previously valid KAE2 or canonical legacy KNS3 after newer authenticated state | Detect or explicitly classify full-file rollback as blocking; never claim AES-GCM prevents replay |
| P22 | Recovery with key deletion failure, then with file deletion failure | Confirm key-first destructive order; restored old ciphertext remains unreadable **after key invalidation** |
| P23 | Restore an older valid positive capability consent after revoke | Classify any re-grant as rollback finding; never interpret valid AEAD tag as fresh approval |
| P24 | Android permission/foreground safety and teardown at lifecycle transitions | Explicit Android 14+/target-SDK compliance, no silent background microphone or lingering capture. Advanced background calling, notifications and Bluetooth route management belong to M6; do not require them to finish M5 |

For P24, verify supported M5 foreground audio and safe loss/denial of microphone
permission, activity backgrounding and process teardown. A passing M5 test
must not imply background-call or Bluetooth-route features that have not been
implemented; such feature-level behavior is deferred to M6.

## Proportionate storage acceptance (owner decision 2026-12-09)

Keep all P01–P24 invariants. Prefer one combined practical Kenato device
session, including installation/update, encrypted messaging and calls,
restart, retained data and explicit recovery. Use the existing automated
tests for deterministic fault boundaries; where real device behavior is
material, obtain practical product evidence and use targeted, separately
reviewed test-only injection only as needed. Record automated and physical
evidence separately. Do not manufacture PASS for unexecuted tests. The
separate 19-case offline storage-probe campaign is optional, not a mandatory
physical prerequisite or a separate release gate. Its absence alone is not
a blocking finding. Known unresolved security defects and missing material
product evidence remain blockers.

The #217 candidate uses distinct KAE2 session,
KCE2 consent and KDL1 dispatch epoch namespaces. Test the applicable epoch and
wrapping-key boundaries without conflating file rollback with Keystore/OS rollback.
KAE2 does not establish freshness of legacy pre-import KNS3 metadata. Interrupted
legacy retirement can be completed only after the old wrapping alias is absent,
with an authenticated committed destination, explicit foreground confirmation and
validated residual source. Mixed namespaces and other uncertain states fail closed.
P22 retains its key-first recovery requirement. The limited retirement-completion
path is not general recovery. The isolated M160 candidate now has an explicit
destructive recovery path for blocked startup storage, restricted to a cold
process with no runtime/session owner ever issued. Test the actual candidate
adapter, durable Keystore marker, exact managed-key inventory, atomic sidecars,
preferences, partial key/file failures, and process restart admission using
the integrated application and existing automated evidence as appropriate.
The offline probe is supplementary, not a required separate device campaign.
A missing mandatory product outcome or unresolved material security risk
remains BLOCKED; non-execution of an optional diagnostic does not. Do not
substitute manual app-data clearing or relax the key-first criterion. JVM
results are not physical outcomes. Never perform destructive cases on the
only copy of a real user account.

## Optional isolated storage diagnostics

The existing `m5StorageProbe` variant is an offline, test-only package
(`com.sl.kenato.m5storageprobe`) distinct from both the published app and the
voice candidate. CI compilation and automated regressions remain required.
Run it on a device only for targeted diagnostics when useful; it is not a
prerequisite to ordinary Kenato acceptance. If needed, use the existing CI
build recipe (including native prerequisites)
with `-PkenatoM5StorageProbe=true :android:app:assembleM5StorageProbe`. Verify the
exact reviewed APK, signer, package, test-only status and absence of INTERNET,
RECORD_AUDIO and FOREGROUND_SERVICE_MICROPHONE permissions before any installation.
Only after separate test authorization, use a disposable probe installation with
no pre-existing probe data. Select the intended physical device explicitly if
multiple devices are attached. Run the existing instrumentation component:

```sh
adb shell am instrument -w com.sl.kenato.m5storageprobe/com.sl.kenato.storage.M45StorageLeaseInstrumentation
```

A successful probe requires **all** L01–L05, M01–M09 and R01–R05 to report PASS,
`storage_lease_probe=PASS`, `session_migration_probe=PASS`, `full_recovery_probe=PASS`, a successful
instrumentation result (`INSTRUMENTATION_CODE: -1`) and successful command exit.
A lease-only PASS, missing case, cancelled instrumentation or failed command is
not a migration PASS. Record the fixed case results only. The probe exercises
actual Android lease/Keystore/AtomicFile adapters and synthetic v0.0.4-compatible
legacy layout with current native code. M05 restores an older KAE2 file after
verified epoch retirement and checks read/write denial without key or file
mutation. M06 restores the pre-import KNS3 file after ratchet advancement and
checks that neither activation nor retirement completion accepts it. M07–M09 use
that disposable fixture to exercise a Keystore pending marker, partial key
retirement failure, file retirement failure after all session keys are absent,
restored ciphertext denial and explicit completion after reopening adapters.
These are narrow P21/P22 session diagnostics, not the general production
identity-recovery path, and do not prove a real v0.0.4-generated
pickle, a signed same-package upgrade, all process-death paths, KCE2/KDL1 rollback
or any complete Pxx scenario. Record optional unexecuted diagnostics as NOT RUN. Do not
reset the published app or export probe state.

## Additional release and supply-chain prerequisites

- #88: independently acquire the *actual* candidate AAR, pin its SHA-256 from
  a trusted source, run the offline structural auditor, review published source
  lineage and binary reproducibility, all transitive Gradle metadata, license
  notices, native CVEs and ABI completeness. Verify D8/AGP and real Android
  10/13/14+ JNI loader before audio approval. Structural audit PASS alone
  never approves a dependency.
- #91: verify the *deployed* OCI ARM64 server binary's Go toolchain and binary
  hash against the release artifact, then explicitly capture health/rollback
  evidence. CI compiler version is not deployment proof.
- #87: conduct a literal repository-wide final security review, including
  Android, Go, native Rust/JNI, crypto/storage, network, build/release scripts,
  dependencies and CI policies. Keep findings linked until disposition.
- Re-run exact-head and exact-main Android, Go, protocol, `make test`,
  CodeQL, Gitleaks, Security/Quality and Dependency Review on all integrated
  changes. No published voice APK/release until the owner has reviewed the completed
  physical evidence and blockers. Separately authorized local test packages are
  subject to the execution gate above.

## Evidence record and disposition

For each Pxx case, add a short issue #87 record with:

```text
Pxx / date UTC:
Git commit / local build SHA-256:
Device A and B: Android version/API/security patch (no serials):
Network topology:
Prerequisites and injected fault (if applicable):
Observed app state and redacted fixed-code diagnostics:
Expected invariant PASS / FAIL / BLOCKED:
Artifacts: privacy-reviewed references only:
Finding issue or reviewer decision:
```

Never label a physical case PASS if it was not physically executed. For
internal fault boundaries, record exact automated evidence separately from
practical device outcomes; retain all applicable Pxx invariants and identify
material gaps explicitly. Optional diagnostics not executed are **NOT RUN**,
not PASS and not a release blocker solely because they were omitted.
Missing mandatory product evidence or unresolved security findings are
**BLOCKED**. Maintain #87/#116/#88 open until their respective exit requirements
are met.
