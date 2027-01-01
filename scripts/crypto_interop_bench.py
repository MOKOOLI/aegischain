#!/usr/bin/env python3
"""Opt-in local interoperability/performance smoke harness for established primitives.

Uses deterministic TEST-ONLY keys. Never reuse these keys/nonces or treat benchmark
output as a security certification, production key test, or cross-machine comparison.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time

from cryptography import __version__ as cryptography_version
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


def _raw_public(key: object) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def interoperability_smoke() -> dict[str, bool]:
    """Exercise serialization/verification/agreement/authenticated-encryption paths."""
    payload = b"AegisChain local crypto interoperability fixture v1"
    ed_private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    ed_public_bytes = _raw_public(ed_private.public_key())
    ed_public = Ed25519PublicKey.from_public_bytes(ed_public_bytes)
    signature = ed_private.sign(payload)
    ed_public.verify(signature, payload)
    try:
        ed_public.verify(signature, payload + b"tampered")
    except InvalidSignature:
        ed_tamper_rejected = True
    else:
        ed_tamper_rejected = False

    x_private_a = X25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
    x_private_b = X25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)
    x_public_a = X25519PublicKey.from_public_bytes(_raw_public(x_private_a.public_key()))
    x_public_b = X25519PublicKey.from_public_bytes(_raw_public(x_private_b.public_key()))
    shared_a = x_private_a.exchange(x_public_b)
    shared_b = x_private_b.exchange(x_public_a)

    aes = AESGCM(bytes([0x33]) * 32)
    nonce = bytes([0x44]) * 12
    associated_data = b"aegischain-fixture-v1"
    ciphertext = aes.encrypt(nonce, payload, associated_data)
    plaintext = aes.decrypt(nonce, ciphertext, associated_data)
    try:
        aes.decrypt(nonce, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), associated_data)
    except InvalidTag:
        aes_tamper_rejected = True
    else:
        aes_tamper_rejected = False

    return {
        "ed25519_raw_public_key_roundtrip": ed_public_bytes == _raw_public(ed_private.public_key()),
        "ed25519_signature_verifies": True,
        "ed25519_modified_message_rejected": ed_tamper_rejected,
        "x25519_shared_secret_agreement": shared_a == shared_b,
        "aes256gcm_authenticated_roundtrip": plaintext == payload,
        "aes256gcm_modified_tag_rejected": aes_tamper_rejected,
    }


def _measure(operation, iterations: int, repeats: int = 3) -> dict[str, float | int]:
    samples: list[float] = []
    for _ in range(repeats):
        started = time.perf_counter()
        for _ in range(iterations):
            operation()
        samples.append(time.perf_counter() - started)
    median_seconds = statistics.median(samples)
    return {
        "iterations_per_sample": iterations,
        "samples": repeats,
        "median_seconds": round(median_seconds, 6),
        "microseconds_per_operation": round(median_seconds * 1_000_000 / iterations, 3),
        "operations_per_second": round(iterations / median_seconds, 2) if median_seconds else 0.0,
    }


def run_benchmarks(iterations: int) -> dict[str, object]:
    payload = b"AegisChain local crypto benchmark payload"
    ed_private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    ed_public = ed_private.public_key()
    x_private = X25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
    x_peer = X25519PrivateKey.from_private_bytes(bytes([0x22]) * 32).public_key()
    aes = AESGCM(bytes([0x33]) * 32)
    nonce = bytes([0x44]) * 12
    aad = b"aegischain-benchmark-v1"
    ciphertext = aes.encrypt(nonce, payload, aad)
    signature = ed_private.sign(payload)

    nonce_counter = 0

    def encrypt_with_fresh_nonce() -> bytes:
        nonlocal nonce_counter
        nonce_counter += 1
        if nonce_counter >= (1 << 96):
            raise RuntimeError("benchmark nonce space exhausted")
        fresh_nonce = nonce_counter.to_bytes(12, "big")
        return aes.encrypt(fresh_nonce, payload, aad)

    operations = {
        "ed25519_sign": lambda: ed_private.sign(payload),
        "ed25519_verify": lambda: ed_public.verify(signature, payload),
        "x25519_exchange": lambda: x_private.exchange(x_peer),
        "aes256gcm_encrypt": encrypt_with_fresh_nonce,
        "aes256gcm_decrypt": lambda: aes.decrypt(nonce, ciphertext, aad),
    }
    results = {name: _measure(operation, iterations) for name, operation in operations.items()}
    return {
        "schema": "aegischain-crypto-benchmark-v1",
        "scope": "local_microbenchmark_not_security_validation",
        "cryptography_version": cryptography_version,
        "python_version": sys.version.split()[0],
        "iterations": iterations,
        "results": results,
        "limitations": [
            "Results are host-, runtime-, provider-, and load-dependent; compare only controlled like-for-like environments.",
            "Fixed key material and nonce are test fixtures only; never reuse them in production.",
            "Timing does not measure constant-time behavior, side channels, cryptographic strength, or protocol interoperability with external peers.",
            "No production keys, certificates, network endpoints, wallets, or external services are accessed.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 100_000:
        parser.error("--iterations must be between 1 and 100000")
    checks = interoperability_smoke()
    if not all(checks.values()):
        print(json.dumps({"interoperability": checks, "status": "failed"}, sort_keys=True))
        return 2
    report = run_benchmarks(args.iterations)
    report["interoperability"] = checks
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
