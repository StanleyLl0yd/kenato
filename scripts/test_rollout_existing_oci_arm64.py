#!/usr/bin/env python3
"""Offline, host-free fail-safe policy for the operator-only OCI updater."""
from pathlib import Path
import subprocess
import re
import hashlib

path = Path("scripts/rollout_existing_oci_arm64.sh")
text = path.read_text(encoding="utf-8")
subprocess.run(["bash", "-n", str(path)], check=True)
help_result = subprocess.run(["bash", str(path), "--help"], text=True, capture_output=True)
assert help_result.returncode == 0, help_result.stderr
refusal = subprocess.run(["bash", str(path)], text=True, capture_output=True)
assert refusal.returncode == 2, (refusal.stdout, refusal.stderr)
# Retired source revisions must fail before root privilege or host checks.
retired = subprocess.run(
    ["bash", str(path), "--apply", "/nonexistent/obsolete-kenato-artifact", "aa3bcebe646bd84ce3be0dd4357840ca31acd71d"],
    text=True, capture_output=True,
)
assert retired.returncode == 1, (retired.stdout, retired.stderr)
assert "Unreviewed backend source revision" in retired.stderr
superseded = subprocess.run(
    ["bash", str(path), "--apply", "/nonexistent/obsolete-kenato-artifact", "7b08a860e2cdf8b4369fc8206bcb96dd1aa82eeb"],
    text=True, capture_output=True,
)
assert superseded.returncode == 1, (superseded.stdout, superseded.stderr)
assert "Unreviewed backend source revision" in superseded.stderr
retired_current = subprocess.run(
    ["bash", str(path), "--apply", "/nonexistent/obsolete-kenato-artifact", "e47c4b14ed9a930bf523cd12056df72d1ebbd63d"],
    text=True, capture_output=True,
)
assert retired_current.returncode == 1, (retired_current.stdout, retired_current.stderr)
assert "Unreviewed backend source revision" in retired_current.stderr
assert text.index('[[ "$expected_source" == "$pinned_source" ]]') < text.index('if (( EUID != 0 ))')
assert "c3fda56f38ea3b1e7e8243bfc7a0e72ff819af32052e4a377a177e9b86d54107" not in text

# The previously approved Go 1.27.4 source is now retired.
blocked = subprocess.run(
    ["bash", str(path), "--apply", "/nonexistent/obsolete-kenato-artifact", "e4ca9fcfc09a4e332f8719cb6a855b75c81de657"],
    text=True, capture_output=True,
)
assert blocked.returncode == 1, (blocked.stdout, blocked.stderr)
assert "Unreviewed backend source revision" in blocked.stderr

# A stale toolchain pin must still fail before host checks, even with the current source.
stale_pin = text.replace("pinned_go=1.27.5", "pinned_go=1.27.4", 1)
blocked_toolchain = subprocess.run(
    ["bash", "-s", "--", "--apply", "/nonexistent/obsolete-kenato-artifact", "38867adb4b8aa51403476b19bdb43b6c119dbaa5"],
    input=stale_pin, text=True, capture_output=True,
)
assert blocked_toolchain.returncode == 1, (blocked_toolchain.stdout, blocked_toolchain.stderr)
assert "Backend rollout blocked: patched artifact review required" in blocked_toolchain.stderr
assert text.index('[[ "$pinned_go" == "$required_go" ]]') < text.index('if (( EUID != 0 ))')

required = [
    "pinned_go=1.27.5",
    "required_go=1.27.5",
    'if [[ $# -ne 3 || "$1" != "--apply"',
    'if (( EUID != 0 ))',
    'source_sha=$expected_source',
    "vcs.modified=false",
    "go1.27.5",
    "SHA256SUMS",
    "pinned_source=38867adb4b8aa51403476b19bdb43b6c119dbaa5",
    "pinned_binary=4eea8586f275676dc28c2fa143a91b6e96ae76fc00e866635a7efb0d9bfe4c1a",
    "pinned_notices=83be86fa30523991f7e5adc9606a85c9062dffce54045b122181cd0f3a14301d",
    "third_party_notices_sha256=$pinned_notices",
    "THIRD_PARTY_NOTICES.txt",
    "readelf -h",
    "local_health()",
    "127.0.0.1:8080/healthz",
    'systemctl stop "$service"',
    'systemctl start "$service"',
    'trap rollback EXIT',
    'BACKUP_RETAINED',
    '/proc/$pid/exe',
    'target_dir="$(dirname -- "$target")"',
    'mktemp "$target_dir/.kenato-install.XXXXXXXX"',
    'mktemp "$target_dir/.kenato-rollback.XXXXXXXX"',
    'mv -fT -- "$install_tmp" "$target"',
    'mv -fT -- "$rollback_tmp" "$target"',
    'sync -f "$install_tmp"',
    'sync -f "$target_dir"',
    'ss -H -ltnp | awk -v wanted="$service_pid"',
    'index($0, "pid=" wanted ",") == 0',
    'PENDING: independently verify public HTTPS, authenticated WSS',
]
for marker in required:
    assert marker in text, f"Missing operator fail-safe marker: {marker}"
for forbidden in ("ssh ", "scp ", "curl -k", "--insecure", "systemctl enable", "ufw ", "iptables "):
    assert forbidden not in text, f"Rollout must not mutate remote/perimeter scope: {forbidden}"
for unsafe in (
    'mv -f "$work/install.new" "$target"',
    'mv -f "$work/restore.new" "$target"',
):
    assert unsafe not in text, f"Cross-filesystem, non-atomic executable swap: {unsafe}"

# Execute the real awk listener policy against synthetic ss output, without
# contacting a host or starting a socket.
listener = re.search(
    r"""ss -H -ltnp \| awk -v wanted="\$service_pid" '(.*?)' \|\| return 1""",
    text,
    flags=re.DOTALL,
)
assert listener is not None, "Must retain isolated exact-PID socket guard"
awk = listener.group(1)
examples = (
    ('LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:(("kenato-server",pid=1234,fd=8))\n', True),
    ('LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:(("other-service",pid=5678,fd=8))\n', False),
    ('LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("kenato-server",pid=1234,fd=8))\n', False),
    ('LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:(("kenato-server",pid=1234,fd=8))\n'
     'LISTEN 0 4096 [::]:8080 [::]:* users:(("kenato-server",pid=1234,fd=10))\n', False),
    ('LISTEN 0 4096 127.0.0.1:8081 0.0.0.0:* users:(("kenato-server",pid=1234,fd=8))\n', False),
)
for ss_output, should_accept in examples:
    trial = subprocess.run(
        ["awk", "-v", "wanted=1234", awk],
        input=ss_output,
        text=True,
        capture_output=True,
        check=False,
    )
    assert (trial.returncode == 0) == should_accept, (
        "Incorrect exact-PID / loopback listener acceptance", ss_output
    )


operator = Path("scripts/Deploy-KenatoGoArm64.ps1").read_text(encoding="utf-8")
assert "$pinnedGo = '1.27.5'" in operator
assert "$requiredGo = '1.27.5'" in operator
assert operator.index("if ($Apply -and $pinnedGo -cne $requiredGo)") < operator.index("& ssh $SshAlias")
reviewed_digest = "5d8a63617d01a828581b1c0489f5b6000433493a259b7cdb90a75a55819d5ef7"
assert hashlib.sha256(path.read_bytes()).hexdigest() == reviewed_digest
assert "$sourceSha = '38867adb4b8aa51403476b19bdb43b6c119dbaa5'" in operator
assert "$expectedZipSha = 'ae626c8412c2deef555d09da71a7a1bc32d53f0e0cefe6ebaa0723bb45145158'" in operator
assert "$expectedElfSha = '4eea8586f275676dc28c2fa143a91b6e96ae76fc00e866635a7efb0d9bfe4c1a'" in operator
assert "$expectedNoticesSha = '83be86fa30523991f7e5adc9606a85c9062dffce54045b122181cd0f3a14301d'" in operator
assert "$expectedRootHelperSha = '5d8a63617d01a828581b1c0489f5b6000433493a259b7cdb90a75a55819d5ef7'" in operator
assert f"$expectedRootHelperSha = '{reviewed_digest}'" in operator
# Historical sources and archive hashes must not re-enter either helper.
for obsolete in ("e4ca9fcfc09a4e332f8719cb6a855b75c81de657", "231672fe6580cdf5290dd0e5c5306837b826e5c2eb2e896b37f77005a4bf64f4", "68b83f5045eb064b4ffac2a1af5c2a33fe8c8725e3426fb9b318614f073010e4", "e47c4b14ed9a930bf523cd12056df72d1ebbd63d", "445a87900b1cf3b9b3beec880aece0bb4824ee08f303ed240e657482526b71a8", "f1ae1ff0ed2782a2665b29d307b6e2b18d1e6a4536158921a48135a6d85c1b6b"):
    assert obsolete not in text and obsolete not in operator
assert text.index('Artifact notice SHA-256 mismatch') < text.index('systemctl stop "$service"')
assert text.index('Private staged notice checksum mismatch') < text.index('systemctl stop "$service"')
assert operator.index('$actualNoticesSha -cne $expectedNoticesSha') < operator.index('& ssh $SshAlias "umask 077; mkdir -p')
assert 'third_party_notices_sha256=$expectedNoticesSha' in operator
# Reject the obsolete outer ZIP and ELF before the first remote command, even with -Apply.
assert "0feebe4644b8650569db9c3cb0fe24595ae16bd61915a14a39f70d2c51aecf0d" not in operator
assert "c3fda56f38ea3b1e7e8243bfc7a0e72ff819af32052e4a377a177e9b86d54107" not in operator
assert "aa3bcebe646bd84ce3be0dd4357840ca31acd71d" not in operator
for marker in ("$zipSha -cne $expectedZipSha", "$actualElfSha -cne $expectedElfSha", "if (-not $Apply)"):
    assert operator.index(marker) < operator.index('& ssh $SshAlias "umask 077; mkdir -p')
assert operator.index("$zipSha -cne $expectedZipSha") < operator.index("Expand-Archive")
assert operator.index("$scriptHash -cne $expectedRootHelperSha") < operator.index(
    '& ssh $SshAlias "umask 077; mkdir -p'
), "Unreviewed shell helper must be rejected before any SSH host mutation"
assert hashlib.sha256(path.read_bytes() + b"\n# unreviewed change").hexdigest() != reviewed_digest

# The SSH host alias is a user-controlled CLI argument. It must not become
# an OpenSSH option by beginning with '-', including flags such as '-F'.
assert "[ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]*$')]" in operator
assert not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", "-V")
assert not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", "-Fother")
assert re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", "kenato-prod") is not None

for token in (
    "sudo -n bash -s -- --apply",
    "$scriptText | & ssh",
    '$scriptText = (Get-Content -LiteralPath $localHelper -Raw -Encoding utf8) -replace "`r`n", "`n"',
    '$scriptText.Contains("`r")',
    "$expectedZipSha",
    "$expectedElfSha",
):
    assert token in operator, f"Operator wrapper missing security marker: {token}"
for unsafe in (
    "ssh -tt",
    "scp -- $localHelper",
    "sudo bash $remotePath/rollout_existing_oci_arm64.sh",
):
    assert unsafe not in operator, f"Mutable unprivileged root script: {unsafe}"

print("Existing-OCI rollout static policy: PASS (not host acceptance)")

# Guard both the pre-stop executable baseline and the post-rollback process,
# not merely the on-disk file or the HTTP listener.
assert 'sha256sum "/proc/$existing_pid/exe"' in text
assert 'sha256sum "/proc/$rollback_pid/exe"' in text
assert '!= "$previous_sha"' in text
assert text.index('sha256sum "/proc/$existing_pid/exe"') < text.index('systemctl stop "$service"')
assert text.index('sha256sum "/proc/$rollback_pid/exe"') < text.index('ROLLBACK_OK:')
assert 'CRITICAL: rollback process executable digest mismatch' in text

assert "e867874d61ffcd5c8a03b32cd5218259211b6f7a230c27b7de914590c64c082c" not in operator
assert "a50e1eb8456c29a582d440698079cc44f4f16ffb5fe824be7ece598e198a48fb" not in operator
assert "7b08a860e2cdf8b4369fc8206bcb96dd1aa82eeb" not in operator
