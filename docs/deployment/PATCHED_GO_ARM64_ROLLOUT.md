# Go 1.27.4 Linux ARM64 backend rebuild and guarded rollout

Status (2026-12-11): **ROLLOUT BLOCKED — GO 1.27.5 REBUILD REQUIRED** for #91.
Current govulncheck reports GO-2026-7052 and GO-2026-7038 in Go 1.27.4.
Go 1.27.5 was released 2026-12-08 (https://go.dev/doc/devel/release).
The historical artifact below is no longer eligible for deployment. Both operator
helpers reject application before host mutation until new exact-main artifact
hashes and toolchain identity are reviewed and pinned. Do not execute the
historical rollout commands below. Historical measurements are preserved.
Go 1.27.4 fixes GO-2026-6859/CVE-2026-97054. The prior 1.27.3 and
superseded 1.27.4 artifacts, including 15841313732, must never be deployed.
The previously pinned artifact was eligible only under the earlier review;
it is now retired. A fresh exact-main artifact, review and operator authorization
are required. No new server, TURN, M6 or feature
change. Independent measurements of the live endpoint remain mandatory.

## Verified five-member artifact

- Source: `e4ca9fcfc09a4e332f8719cb6a855b75c81de657` (protected main, signed merge #224).
- [Actions run 48278791758](https://github.com/StanleyLl0yd/kenato/actions/runs/48278791758), artifact 16270663951.
- ZIP: 9532060 bytes; SHA-256 `68b83f5045eb064b4ffac2a1af5c2a33fe8c8725e3426fb9b318614f073010e4`.
- ELF: 16656693 bytes; SHA-256 `231672fe6580cdf5290dd0e5c5306837b826e5c2eb2e896b37f77005a4bf64f4`.
- Notice bundle: 131241 bytes; SHA-256 `83be86fa30523991f7e5adc9606a85c9062dffce54045b122181cd0f3a14301d`.
- Root helper LF-only SHA-256: `da87d2ee6cc2cb2122f15d6b12c90e7bc8ea1d29e38cce3095455f4c2b4da949`.

All five main push workflows succeeded. The downloaded ZIP independently
matched the authenticated artifact digest, all ZIP CRCs passed, exactly
five regular members were present, and extracted ELF/notice hashes matched
the build log, manifest and provenance. Actual ELF header and embedded Go
build information were inspected: ELF64 AArch64, go1.27.4, CGO_ENABLED=0,
GOOS=linux, GOARCH=arm64, exact clean VCS revision. Subsequent merge #216
changed only Gitleaks workflow/ignore/verification files, not backend source
or build inputs. This is byte verification, not host acceptance or a claim
that every nested licensing obligation has been resolved.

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
sudo bash scripts/rollout_existing_oci_arm64.sh --apply /path/to/extracted-artifact e4ca9fcfc09a4e332f8719cb6a855b75c81de657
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
