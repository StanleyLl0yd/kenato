# Go 1.27.5 Linux ARM64 backend rebuild and guarded rollout

Status (2026-12-13): exact-main artifact verified for #91; operator rollout
and physical HTTPS/WSS acceptance are pending. This pin update does not
authorize a production change window or imply that the running host is patched.

Go 1.27.5 fixes GO-2026-7052 and GO-2026-7038 reported in Go 1.27.4.
All earlier 1.27.3 and 1.27.4 artifacts are retired, including 15841313732
and 16270663951. Historical measurements remain in repository history and #91.
No new server, TURN, M6 or feature change.

## Verified five-member artifact

- Source: `38867adb4b8aa51403476b19bdb43b6c119dbaa5` (protected signed main).
- [Actions run 49140345128](https://github.com/StanleyLl0yd/kenato/actions/runs/49140345128), artifact 16686454271.
- ZIP: 9553985 bytes; SHA-256 `ae626c8412c2deef555d09da71a7a1bc32d53f0e0cefe6ebaa0723bb45145158`.
- ELF: 16669846 bytes; SHA-256 `4eea8586f275676dc28c2fa143a91b6e96ae76fc00e866635a7efb0d9bfe4c1a`.
- Notice bundle: 131241 bytes; SHA-256 `83be86fa30523991f7e5adc9606a85c9062dffce54045b122181cd0f3a14301d`.
- Root helper LF-only SHA-256: `5d8a63617d01a828581b1c0489f5b6000433493a259b7cdb90a75a55819d5ef7`.

All four exact-main push workflows passed (CI 49131782853, CodeQL
49131782818, Security 49131782833, Gitleaks 49131782828). The downloaded
ZIP independently matched the authenticated artifact digest, all ZIP CRCs
passed, and exactly five regular members were present. Extracted ELF and
notice hashes matched the manifest and provenance. Actual ELF header and
embedded Go build information were inspected: ELF64 AArch64, go1.27.5,
CGO_ENABLED=0, GOOS=linux, GOARCH=arm64, exact clean VCS revision. Embedded
build metadata matched GO_BUILD_INFO.txt. This is byte verification, not
host acceptance or a claim that every nested licensing obligation has
been resolved.

The ZIP contains `kenato-server-linux-arm64`, `SHA256SUMS`,
`GO_BUILD_INFO.txt`, `PROVENANCE.txt`, and `THIRD_PARTY_NOTICES.txt`.
The unsigned, temporary artifact is not a release or supply-chain attestation.
The main-only build recipe verifies source, modules, tests, ELF architecture,
build metadata and hashes before upload. Later rebuilds are opt-in and require
a newly verified artifact and updated pins; never substitute an archive's
self-reported checksum for these reviewed pins.

## Operator preflight and rollout

Download the exact ZIP from the linked successful Actions run. Before unpacking,
verify its SHA-256 against the pin above. Verify the five members, manifest,
notice hash, exact source and actual embedded ELF build information:

```sh
sha256sum --check SHA256SUMS
sha256sum THIRD_PARTY_NOTICES.txt
go version -m ./kenato-server-linux-arm64
readelf -h ./kenato-server-linux-arm64
```

With PowerShell 7 and an existing SSH config alias `kenato`, the current
reviewed wrapper checks the exact ZIP before extraction, the five files,
ELF and notice digests and provenance; without Apply it performs local
verification only:

```powershell
pwsh -File scripts/Deploy-KenatoGoArm64.ps1 -ArtifactZip C:\path\to\kenato-server-linux-arm64.zip
```

Only after the requirements above and the backup/maintenance prerequisites
below are satisfied, the existing host operator may invoke the same wrapper
with `-SshAlias kenato -Apply`, or run the reviewed shell helper on the
existing OCI host with an operator-controlled extracted directory:

```sh
sudo bash scripts/rollout_existing_oci_arm64.sh --apply /path/to/extracted-artifact 38867adb4b8aa51403476b19bdb43b6c119dbaa5
```

The wrapper validates the LF-normalized root helper hash before SSH; it
streams the reviewed script through authenticated SSH to noninteractive sudo.
It never executes a mutable unprivileged uploaded script as root. The root
helper rechecks the exact source, ELF and notice pins and copies the binary
and notice into root-owned private storage, rechecks both staged digests,
preserves the prior executable, and uses an atomic replacement with automatic
local rollback and exact process/loopback-health checks. The notice remains
with the rollout evidence. No first-time installation, TLS, firewall,
database or service-configuration change is authorized. The historical
four-member ZIP is rejected by both helpers.

Before rollout, preserve a consistent private SQLite backup (including WAL
as applicable) and establish database backward compatibility; executable
rollback alone is not database rollback. No host checks have been executed
by this PR. Record only non-sensitive evidence in #91.

## Operator-controlled deployment gate

The live OCI host was previously reported to run an older Go-built binary.
CI success does not patch a running host. No automatic rollout is provided.

A separately authorized operator must:

1. Confirm change window, current service health, source/bin SHA and exact
   OS/ARM64 target. Confirm the existing reverse proxy and SQLite state
   remain unchanged.
2. Securely transfer and independently check the binary checksum on the host.
   Preserve the previously deployed executable for immediate rollback, with
   restrictive ownership and permissions. Keep existing SQLite data untouched.
3. Stop **only** the existing `kenato-server` systemd unit, atomically
   replace `/usr/local/bin/kenato-server` with the verified root-owned
   executable, then start the unit. Do not change network listeners, TLS,
   service privileges or systemd hardening.
4. Check `systemctl status kenato-server`, verify the process binary's
   `go version -m` and SHA, confirm a loopback-only
   `127.0.0.1:8080` listener, and require
   `curl --fail http://127.0.0.1:8080/healthz` to succeed.
   Recheck public HTTPS health and authenticated WSS compatibility according
   to `docs/deployment/OCI_TLS_ACCEPTANCE.md`.
5. If checks fail, stop that unit, restore the exact prior executable, restart
   and recheck health. Record the failed patch rollout as a blocker rather than
   claiming the runtime is patched. Preserve database files for diagnosis.

Do not expose port 8080 publicly or bypass certificate verification during
recovery. Mark #91 completed only after the running executable and health
have been independently verified and the patch is actually deployed.
