"""Cryptographic usage inventory and PQC migration-readiness signals.

This module performs bounded local source/config text inspection only. It does not
implement cryptography, inspect private key material, parse certificates, or prescribe
drop-in algorithm replacements.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .finding import EvidenceLocation, Finding, stable_fingerprint

ANALYZER = "aegischain-crypto-inventory"
VERSION = "0.1.0"
MAX_FILES = 2_000
MAX_FILE_BYTES = 1_000_000
SOURCE_SUFFIXES = {".py", ".sol", ".js", ".jsx", ".ts", ".tsx", ".go", ".java",
                   ".kt", ".kts", ".rs", ".c", ".h", ".cpp", ".yaml", ".yml",
                   ".toml", ".json", ".xml", ".properties", ".conf"}

# Pattern, normalized algorithm, usage family. Matches are inventory signals,
# not proof that the algorithm is active, insecurely configured, or exploitable.
_PATTERNS = (
    (re.compile(r"\bRSA(?:[-_ ]?(?:2048|3072|4096))?\b", re.I), "RSA", "public_key_encryption_or_signature"),
    (re.compile(r"\bECDSA\b", re.I), "ECDSA", "digital_signature"),
    (re.compile(r"\bEd25519\b", re.I), "Ed25519", "digital_signature"),
    (re.compile(r"\bsecp256k1\b", re.I), "secp256k1", "elliptic_curve"),
    (re.compile(r"\bX25519\b", re.I), "X25519", "key_agreement"),
    (re.compile(r"\bX448\b", re.I), "X448", "key_agreement"),
    (re.compile(r"\bECDH\b", re.I), "ECDH", "key_agreement"),
    (re.compile(r"\bDiffie[- ]Hellman\b|\bDH\b", re.I), "Diffie-Hellman", "key_agreement"),
    (re.compile(r"\bDSA\b", re.I), "DSA", "digital_signature"),
)


def inventory_file(path: Path, *, target_commit: str | None = None) -> tuple[Finding, ...]:
    """Return one unverified inventory signal per algorithm and source location."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("crypto inventory accepts regular, non-symlink files only")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("source file exceeds crypto inventory size limit")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    found: list[Finding] = []
    for line_number, line in enumerate(lines, 1):
        for pattern, algorithm, usage in _PATTERNS:
            if not pattern.search(line):
                continue
            rule_id = "CRYPTO-PQC-001"
            title = f"Inventory signal: {algorithm}"
            location = EvidenceLocation(source_file=path.as_posix(),
                start_line=line_number, end_line=line_number,
                element_type="cryptographic_usage", element_name=algorithm)
            found.append(Finding(
                schema_version="1.0",
                fingerprint=stable_fingerprint(ANALYZER, rule_id, title, (location,)),
                analyzer=ANALYZER,
                analyzer_version=VERSION,
                rule_id=rule_id,
                title=title,
                description=(f"{algorithm} was referenced in local source/config text "
                             f"(usage family: {usage}). This is an inventory lead, not "
                             "a finding that the implementation is vulnerable."),
                severity="informational",
                confidence="low",
                verification="unverified",
                locations=(location,),
                evidence=(f"Algorithm token matched in {path.as_posix()} at line {line_number}; line content omitted.",),
                remediation=("Record protocol role, key sizes, library/provider, peer compatibility, "
                             "data lifetime, and operational constraints before selecting a migration path."),
                target_commit=target_commit,
            ))
    return tuple(found)


def inventory_crypto(paths: Iterable[Path], *, target_commit: str | None = None) -> tuple[Finding, ...]:
    candidates = sorted({Path(item) for item in paths}, key=lambda item: item.as_posix())
    if len(candidates) > MAX_FILES:
        raise ValueError(f"file count exceeds {MAX_FILES} limit")
    findings: list[Finding] = []
    for path in candidates:
        if path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        findings.extend(inventory_file(path, target_commit=target_commit))
    return tuple(sorted(findings, key=lambda item: (item.fingerprint, item.rule_id)))


class CryptoInventoryAdapter(SecurityAdapter):
    name = ANALYZER
    version = VERSION
    domain = "cryptography_pqc"
    supported_target_kinds = frozenset({"repository", "source", "config"})

    def analyze(self, context: AdapterContext) -> AdapterResult:
        files: list[Path] = []
        for root in context.target_paths:
            if root.is_file():
                files.append(root)
            elif root.is_dir():
                for path in root.rglob("*"):
                    if path.is_symlink():
                        continue
                    if path.is_file() and path.suffix.lower() in SOURCE_SUFFIXES:
                        files.append(path)
                        if len(files) > MAX_FILES:
                            return AdapterResult(
                                self.name, self.version, self.domain, AdapterStatus.PARTIAL,
                                limitations=(f"Inventory capped at {MAX_FILES} source/config files.",),
                                execution_metadata={"mode": "local_static_inventory", "network": "disabled",
                                                    "migration_status": "not_assessed"})
        findings = inventory_crypto(files)
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=AdapterStatus.COMPLETED,
            findings=findings,
            limitations=(
                "Text matching cannot establish runtime use, key strength, protocol negotiation, or exploitability.",
                "Certificate/key parsing, binary analysis, dependency resolution, and live protocol inspection are not implemented.",
                "No algorithm replacement is recommended without compatibility and threat analysis.",
            ),
            execution_metadata={
                "mode": "local_static_inventory",
                "network": "disabled",
                "files_considered": str(len(files)),
                "migration_status": "not_assessed",
                "pqc_reference": "NIST FIPS 203/204/205; NIST IR 8547",
            },
        )
