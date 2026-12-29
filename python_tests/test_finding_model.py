import pytest

from aegischain.finding import EvidenceLocation, Finding


def valid_finding(**overrides):
    values = {
        "schema_version": "1.0",
        "fingerprint": "fixture-fingerprint",
        "analyzer": "fixture-analyzer",
        "analyzer_version": "1.0",
        "rule_id": "FIXTURE-001",
        "title": "Fixture finding",
        "description": "A test-only finding.",
        "severity": "medium",
        "confidence": "medium",
        "verification": "unverified",
        "locations": (EvidenceLocation(source_file="fixture.py", start_line=1, end_line=1),),
        "evidence": ("Synthetic evidence.",),
    }
    values.update(overrides)
    return Finding(**values)


def test_accepts_valid_normalized_finding():
    assert valid_finding().severity == "medium"


@pytest.mark.parametrize("severity", ["urgent", None, {}, []])
def test_rejects_invalid_severity(severity):
    with pytest.raises(ValueError, match="severity"):
        valid_finding(severity=severity)


@pytest.mark.parametrize("confidence", ["certain", None, {}])
def test_rejects_invalid_confidence(confidence):
    with pytest.raises(ValueError, match="confidence"):
        valid_finding(confidence=confidence)


@pytest.mark.parametrize("verification", ["verified", None, {}])
def test_rejects_invalid_verification(verification):
    with pytest.raises(ValueError, match="verification"):
        valid_finding(verification=verification)


def test_confirmed_finding_requires_evidence():
    with pytest.raises(ValueError, match="require evidence"):
        valid_finding(verification="confirmed", evidence=())


def test_rejects_boolean_line_number():
    with pytest.raises(ValueError, match="positive integer"):
        valid_finding(locations=(EvidenceLocation(source_file="x.py", start_line=True),))


def test_rejects_reversed_line_range():
    with pytest.raises(ValueError, match="cannot precede"):
        valid_finding(locations=(EvidenceLocation(source_file="x.py", start_line=8, end_line=2),))


def test_rejects_non_tuple_locations_and_evidence():
    with pytest.raises(ValueError, match="tuple of EvidenceLocation"):
        valid_finding(locations=[EvidenceLocation(source_file="x.py")])
    with pytest.raises(ValueError, match="tuple of non-empty strings"):
        valid_finding(evidence=["not-an-immutable-tuple"])
