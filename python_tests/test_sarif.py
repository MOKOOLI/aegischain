from aegischain.finding import EvidenceLocation, Finding
from aegischain.sarif import to_sarif


def test_sarif_export_preserves_unverified_status_and_location():
    finding = Finding(
        schema_version="1.0",
        fingerprint="abc123",
        analyzer="slither",
        analyzer_version="0.11.6",
        rule_id="reentrancy-eth",
        title="Reentrancy",
        description="External call before state update.",
        severity="high",
        confidence="medium",
        verification="unverified",
        locations=(EvidenceLocation("src/Vault.sol", 10, 12),),
        evidence=("Imported detector output; not independently reproduced.",),
        target_commit="deadbeef",
    )

    document = to_sarif([finding])
    result = document["runs"][0]["results"][0]

    assert document["version"] == "2.1.0"
    assert result["ruleId"] == "reentrancy-eth"
    assert result["level"] == "error"
    assert result["properties"]["aegischain/verification"] == "unverified"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/Vault.sol"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 10
