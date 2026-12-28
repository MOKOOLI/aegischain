import pytest

from aegischain.finding import validate_finding_payload
from aegischain.slither_json import normalize_slither


def sample_document():
    return {
        "results": {
            "detectors": [
                {
                    "check": "reentrancy-eth",
                    "description": "External call before state update.",
                    "impact": "High",
                    "confidence": "Medium",
                    "elements": [
                        {
                            "type": "function",
                            "name": "withdraw()",
                            "source_mapping": {
                                "filename_relative": "src/Vault.sol",
                                "lines": [12, 13, 14],
                            },
                        }
                    ],
                }
            ]
        }
    }


def test_normalizes_detector_and_preserves_unverified_state():
    findings = normalize_slither(sample_document())

    assert len(findings) == 1
    finding = findings[0]
    assert finding.analyzer == "slither"
    assert finding.rule_id == "reentrancy-eth"
    assert finding.severity == "high"
    assert finding.confidence == "medium"
    assert finding.verification == "unverified"
    assert finding.locations[0].source_file == "src/Vault.sol"
    assert finding.locations[0].start_line == 12
    assert finding.locations[0].end_line == 14


def test_fingerprint_is_stable_for_same_finding():
    first = normalize_slither(sample_document())[0]
    second = normalize_slither(sample_document())[0]

    assert first.fingerprint == second.fingerprint


def test_rejects_invalid_detector_collection():
    with pytest.raises(ValueError, match="must be an array"):
        normalize_slither({"results": {"detectors": "not-an-array"}})


def test_confirmed_finding_requires_evidence():
    payload = normalize_slither(sample_document())[0].to_dict()
    payload["verification"] = "confirmed"
    payload["evidence"] = []

    with pytest.raises(ValueError, match="require evidence"):
        validate_finding_payload(payload)


def test_imported_finding_passes_schema_validation():
    payload = normalize_slither(sample_document())[0].to_dict()
    validate_finding_payload(payload)
