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

_PROTOCOL_PATTERNS = (
    (re.compile(r"\bTLS(?:\s*1\.[0-3])?\b", re.I), "TLS", "transport_security"),
    (re.compile(r"\bSSLv[23]\b", re.I), "SSL", "transport_security"),
    (re.compile(r"\bSSH\b", re.I), "SSH", "secure_remote_access"),
    (re.compile(r"\bJWT\b|\bJWS\b|\bJWE\b", re.I), "JWT/JWS/JWE", "token_protocol"),
    (re.compile(r"\bIPsec\b|\bIKEv2?\b", re.I), "IPsec/IKE", "network_security"),
    (re.compile(r"\bWireGuard\b", re.I), "WireGuard", "network_security"),
    (re.compile(r"\bQUIC\b", re.I), "QUIC", "transport_security"),
)
_LIBRARY_PATTERNS = (
    (re.compile(r"\bOpenSSL\b", re.I), "OpenSSL", "cryptographic_provider"),
    (re.compile(r"\bBoringSSL\b", re.I), "BoringSSL", "cryptographic_provider"),
    (re.compile(r"\bLibreSSL\b", re.I), "LibreSSL", "cryptographic_provider"),
    (re.compile(r"\blibsodium\b", re.I), "libsodium", "cryptographic_library"),
    (re.compile(r"\bPyNaCl\b", re.I), "PyNaCl", "cryptographic_library"),
    (re.compile(r"\bBouncyCastle\b", re.I), "BouncyCastle", "cryptographic_library"),
    (re.compile(r"\bmbedTLS\b|\bwolfSSL\b", re.I), "TLS library", "cryptographic_library"),
    (re.compile(r"\bcryptography\b", re.I), "cryptography", "cryptographic_library"),
)
_SYMMETRIC_PATTERNS = (
    (re.compile(r"\bAES(?:[-_ ]?(?:128|192|256))?\b", re.I), "AES", "symmetric_encryption"),
    (re.compile(r"\bChaCha20(?:-Poly1305)?\b", re.I), "ChaCha20", "symmetric_encryption"),
    (re.compile(r"\bSHA[-_ ]?(?:1|224|256|384|512)\b", re.I), "SHA", "hash_function"),
    (re.compile(r"\bSHA3[-_ ]?(?:256|384|512)\b", re.I), "SHA-3", "hash_function"),
    (re.compile(r"\bHMAC\b|\bPBKDF2\b|\bscrypt\b|\bArgon2\b", re.I), "KDF/MAC", "key_derivation_or_authentication"),
)



def inventory_file(path: Path, *, target_commit: str | None = None) -> tuple[Finding, ...]:
    """Return one unverified inventory signal per algorithm and source location."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("crypto inventory accepts regular, non-symlink files only")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("source file exceeds crypto inventory size limit")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    found: list[Finding] = []
    groups = (
        (_PATTERNS, "CRYPTO-PQC-001", "cryptographic_algorithm", "Algorithm"),
        (_PROTOCOL_PATTERNS, "CRYPTO-PQC-002", "cryptographic_protocol", "Protocol"),
        (_LIBRARY_PATTERNS, "CRYPTO-PQC-003", "cryptographic_library", "Library/provider"),
        (_SYMMETRIC_PATTERNS, "CRYPTO-PQC-004", "symmetric_or_hash_primitive", "Symmetric/hash"),
    )
    for line_number, line in enumerate(lines, 1):
        for patterns, rule_id, element_type, category in groups:
            for pattern, name, usage in patterns:
                if not pattern.search(line):
                    continue
                title = f"{category} inventory signal: {name}"
                location = EvidenceLocation(source_file=path.as_posix(),
                    start_line=line_number, end_line=line_number,
                    element_type=element_type, element_name=name)
                if rule_id == "CRYPTO-PQC-004":
                    note = "This family is not classified here as directly quantum-vulnerable; review key length, hash properties, and protocol context."
                elif rule_id == "CRYPTO-PQC-002":
                    note = "The negotiated cipher suite and key exchange determine cryptographic exposure; a protocol token alone does not establish a weak configuration."
                elif rule_id == "CRYPTO-PQC-003":
                    note = "A library/provider reference does not prove that a particular primitive is enabled or used at runtime."
                else:
                    note = "This public-key algorithm family may require post-quantum migration planning; actual use and compatibility are not established."
                found.append(Finding(
                    schema_version="1.0",
                    fingerprint=stable_fingerprint(ANALYZER, rule_id, title, (location,)),
                    analyzer=ANALYZER,
                    analyzer_version=VERSION,
                    rule_id=rule_id,
                    title=title,
                    description=(f"{name} was referenced in local source/config text "
                                 f"(usage family: {usage}). {note}"),
                    severity="informational",
                    confidence="low",
                    verification="unverified",
                    locations=(location,),
                    evidence=(f"{category} token matched in {path.as_posix()} at line {line_number}; line content omitted.",),
                    remediation=("Record actual protocol role, negotiated algorithms, key sizes, library/provider version, "
                                 "peer compatibility, data lifetime, and operational constraints before selecting a migration path."),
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
