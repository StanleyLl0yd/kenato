# Go 1.27.4 Linux ARM64 backend rebuild and guarded rollout

Status: **HISTORICAL ARTIFACT EVIDENCE — ROLLOUT BLOCKED** for #91. Go 1.27.4 fixes GO-2026-6859/CVE-2026-97054; the former Go 1.27.3 artifact is retired and must never be deployed. The replacement below was independently downloaded and verified. It is not a release, host acceptance or permission to deploy. Require successful exact-source CI/security, review of these pins, an explicitly authorized maintenance window, and independent live HTTPS/WSS and rollback checks. No new server, TURN, M6 or backend feature change.

**Do not deploy artifact 15841313732 or invoke either pinned deployment helper with Apply.** This artifact predates subsequent reviewed server changes. The identifiers, hashes and commands below are retained only as historical verification evidence; they are not current operator instructions. Both current helpers reject deployment of that source revision before any host mutation; the PowerShell wrapper retains offline historical ZIP verification. A new artifact from the exact reviewed main revision, independent ZIP/ELF/provenance and notice checks, and reviewed updates to both helpers, their tests and this document are required before #91 rollout can proceed.

## Produce and verify a reviewed-source binary

The reviewed merge that adds this workflow triggers one build on `main`;
later rebuilds may be run manually from **Verified Go ARM64 backend artifact**.
A push upload is never deployment approval. Require successful exact-main
CI/security checks before trusting its output. The job rejects non-`main`
refs; its checkout is checked against
`GITHUB_SHA`. The pinned Go 1.27.4 toolchain builds with
`GOTOOLCHAIN=local`, `GOOS=linux`, `GOARCH=arm64`, `CGO_ENABLED=0`,
`-trimpath`, and embedded VCS revision. Go unit tests, module verification,
ELF architecture, build metadata, clean tree and SHA-256 verification must
all pass before artifact upload.

The new Actions ZIP contains exactly five files: the Linux ARM64 binary,
`SHA256SUMS`, `GO_BUILD_INFO.txt`, `PROVENANCE.txt`, and
`THIRD_PARTY_NOTICES.txt`. Verify the notice digest recorded in provenance
against the actual notice bytes before updating rollout pins. The historical
four-file ZIP described below is retired. It is an **unsigned, temporary
build artifact**, not a release or supply-chain attestation. No signing key,
OCI access credential, deployment operation or SQLite data enters CI.

Before host use, verify the downloaded artifact is from a successful Actions
run attached to the **expected exact reviewed main SHA**. Check that
`PROVENANCE.txt` and `GO_BUILD_INFO.txt` agree with that SHA and the pinned
Go/ARM64 settings. Within the downloaded artifact directory:

```sh
sha256sum --check SHA256SUMS
go version -m ./kenato-server-linux-arm64
readelf -h ./kenato-server-linux-arm64
```

Record only the source SHA, binary SHA-256, Actions run ID, source/toolchain
verification and operator approval in #91. Do not record the host address,
secrets, raw requests, user identities or databases.

## Independently verified Go 1.27.4 artifact and operator helper

The independently verified Go 1.27.4 artifact was built in GitHub Actions
[run #47336262866](https://github.com/StanleyLl0yd/kenato/actions/runs/47336262866)
from exact main source `e47c4b14ed9a930bf523cd12056df72d1ebbd63d`. Artifact ID: `15841313732`.
The independently recomputed ZIP SHA-256 is `f1ae1ff0ed2782a2665b29d307b6e2b18d1e6a4536158921a48135a6d85c1b6b`, and its
AArch64 ELF SHA-256 is `445a87900b1cf3b9b3beec880aece0bb4824ee08f303ed240e657482526b71a8`.
The downloaded 9,506,953-byte ZIP matches the authenticated artifact digest;
its 16,659,140-byte ELF matches the independently reported Actions log digest.
The archive has exactly four expected files. The actual ELF was inspected
with `readelf -h` and `go version -m`: ELF64 AArch64, Go 1.27.4,
`GOOS=linux`, `GOARCH=arm64`, `CGO_ENABLED=0`, exact clean VCS revision.
The manifest, ZIP member CRCs and source provenance were also checked.
The artifact includes modernc.org/sqlite 1.63.0, modernc.org/libc 1.80.1 and golang.org/x/sys 0.49.0. It supersedes the earlier Go 1.27.4 artifact from 7b08a860; do not deploy the superseded binary. Before rollout, preserve a consistent private SQLite backup (including WAL state as applicable) and verify backward compatibility of the database with the retained binary; executable rollback alone is not database rollback.
This is **artifact acceptance**, not OCI host acceptance or deployment.

**Do not execute the historical rollout commands below.** Neither the retired Go 1.27.3 ZIP nor the superseded Go 1.27.4 artifact pinned here is eligible for deployment.

(operator preparation; not deployed)

A reviewed, **manual-only** helper at
`scripts/rollout_existing_oci_arm64.sh` stages the exact existing Go
1.27.4 ARM64 artifact on the **existing host only**, validates local checksums,
source/provenance fields, binary architecture, existing service ownership,
pre-change service health and loopback-only port, preserves the original binary
under `/var/backups/kenato`, performs an atomic executable replacement and
checks systemd, local HTTP health, listener scope and `/proc/<pid>/exe`
binary digest. Failures after service stoppage trigger automatic local
executable rollback and a health recheck. No SSH, firewall, Nginx, TLS, SQLite,
secrets, server feature, additional host or TURN changes are attempted.

The helper is hard-pinned to the original reviewed
`source_sha=e47c4b14ed9a930bf523cd12056df72d1ebbd63d` and actual ELF
SHA-256 `445a87900b1cf3b9b3beec880aece0bb4824ee08f303ed240e657482526b71a8`.
A different source or executable cannot be supplied just by changing an
untrusted archive's own `SHA256SUMS`. New builds require a separately
reviewed change to these pins.

**This script is not evidence of deployment**: it has not been run on OCI.
Before executing it, the host operator must independently authenticate the
GitHub Actions ZIP digest and inner `SHA256SUMS`, authorize a change window,
review the script and copy the extracted files to an operator-controlled
directory on the real host. Then on the host:

```sh
sudo bash scripts/rollout_existing_oci_arm64.sh --apply /path/to/extracted-artifact e47c4b14ed9a930bf523cd12056df72d1ebbd63d
```

For a Windows operator using PowerShell 7 and an existing SSH config alias
`kenato`, the reviewed helper can verify the **exact original ZIP digest**
and actual ELF hash locally, then optionally stage and invoke the on-host
script without accepting any SSH credential or host address as a command
argument:

```powershell
pwsh -File scripts/Deploy-KenatoGoArm64.ps1 -ArtifactZip C:\\path\\to\\kenato-server-linux-arm64.zip
# After review and maintenance-window approval:
pwsh -File scripts/Deploy-KenatoGoArm64.ps1 -ArtifactZip C:\\path\\to\\kenato-server-linux-arm64.zip -SshAlias kenato -Apply
```

The PowerShell wrapper independently pins the **reviewed LF-normalized
root-executed Bash helper** to SHA-256 `7a462991aca36b983cd4c21400de43dd444e594272b0819e99144557a8d6e1ac`
and checks that digest before opening an SSH connection or changing the host.
A locally modified or substituted helper is rejected, even if the verified
server executable ZIP is unchanged. Windows CRLF is normalized to LF before
this check; CR-only line endings are refused. A new reviewed Bash helper
requires an explicit corresponding pin update and code review.

The first command is local preflight only; the second requires the
operator's existing SSH key and **noninteractive, separately approved**
host-side sudo authorization (`sudo -n`). The reviewable Bash helper is
streamed directly through SSH stdin to privileged Bash; it is NOT uploaded
into an unprivileged host directory and then executed as root. The four
artifact files alone are copied to a temporary user-writable directory,
but the root helper rechecks the fixed source and ELF digest, then stages
the candidate in a root-owned private directory before any systemd change.
A successful return still requires independent public HTTPS, authenticated
WSS and rollback-readiness checks. No deployment has been performed by
adding this helper.

The source SHA is the exact verified backend artifact's source; later changes to server dependencies require a fresh artifact and reviewed pins. The script deliberately refuses to
create an absent service or install onto an unhealthy host. A successful
local result is not enough: independently test public HTTPS and authenticated
WSS, document the backup and rollback readiness, and only then close #91.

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
