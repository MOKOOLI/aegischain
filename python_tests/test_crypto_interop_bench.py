import json
import subprocess
import sys
from pathlib import Path

import pytest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegischain.crypto_inventory import inventory_file


def test_established_crypto_interoperability_smoke_checks():
    from scripts.crypto_interop_bench import interoperability_smoke

    checks = interoperability_smoke()
    assert checks
    assert all(checks.values())


def test_ed25519_fixture_rejects_modified_payload():
    private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = private.public_key()
    signature = private.sign(b"evidence-manifest")
    with pytest.raises(InvalidSignature):
        public.verify(signature, b"evidence-manifest-modified")


def test_crypto_benchmark_cli_emits_bounded_machine_readable_report():
    script = Path(__file__).resolve().parents[1] / "scripts" / "crypto_interop_bench.py"
    completed = subprocess.run(
        [sys.executable, str(script), "--iterations", "2"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    report = json.loads(completed.stdout)
    assert report["schema"] == "aegischain-crypto-benchmark-v1"
    assert report["scope"] == "local_microbenchmark_not_security_validation"
    assert report["iterations"] == 2
    assert all(report["interoperability"].values())
    assert {
        "ed25519_sign",
        "ed25519_verify",
        "x25519_exchange",
        "aes256gcm_encrypt",
        "aes256gcm_decrypt",
    } == set(report["results"])
    assert all(item["operations_per_second"] >= 0 for item in report["results"].values())
    assert "private_key" not in completed.stdout.lower()
    assert "nonce" not in completed.stdout.lower()


def test_crypto_benchmark_rejects_unbounded_iteration_count():
    script = Path(__file__).resolve().parents[1] / "scripts" / "crypto_interop_bench.py"
    completed = subprocess.run(
        [sys.executable, str(script), "--iterations", "100001"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert completed.returncode == 2
    assert "between 1 and 100000" in completed.stderr


def test_inventory_never_reports_benchmark_fixture_material(tmp_path):
    source = tmp_path / "fixture.py"
    source.write_text(
        "algorithm = Ed25519\n"
        "private_key = bytes([0x11]) * 32\n"
        "nonce = bytes([0x44]) * 12\n",
        encoding="utf-8",
    )
    findings = inventory_file(source)
    serialized = json.dumps([item.to_dict() for item in findings])
    assert "0x11" not in serialized
    assert "0x44" not in serialized
