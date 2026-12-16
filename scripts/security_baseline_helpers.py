"""Bounded XML and tracked-path checks for the repository security policy."""
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml

MAX_POLICY_XML_BYTES = 64 * 1024
FORBIDDEN_XML_DECLARATIONS = (b"<!DOCTYPE", b"<!ENTITY")
SENSITIVE_NAMES = {".env", ".envrc", "local.properties", "keystore.properties", "secrets.properties"}
SENSITIVE_SUFFIXES = (".jks", ".keystore", ".p12", ".pfx", ".pkcs12", ".pem", ".key")


class NoDTDTreeBuilder(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise ValueError("DTD or entity declarations are forbidden")


def read_policy_xml(path: Path) -> ET.Element:
    with path.open("rb") as stream:
        raw = stream.read(MAX_POLICY_XML_BYTES + 1)
    if len(raw) > MAX_POLICY_XML_BYTES:
        raise ValueError("Policy XML exceeds size limit")
    if any(marker in raw.upper() for marker in FORBIDDEN_XML_DECLARATIONS):
        raise ValueError("DTD or entity declarations are forbidden")
    # The parser callback also covers UTF-16 and other supported encodings.
    return ET.fromstring(raw, parser=ET.XMLParser(target=NoDTDTreeBuilder()))  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml


def tracked_sensitive_paths(root: Path | None = None) -> list[str]:
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    if raw and not raw.endswith(b"\0"):
        raise ValueError("Incomplete NUL-delimited Git index inventory")
    findings = []
    for item in raw.split(b"\0")[:-1]:
        name = os.fsdecode(item)
        basename = Path(name).name
        lower = basename.lower()
        if basename == ".env.example":
            continue
        if lower in SENSITIVE_NAMES or lower.startswith(".env.") or lower.endswith(SENSITIVE_SUFFIXES):
            findings.append(name)
    return findings
