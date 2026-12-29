import json
from pathlib import Path


WORKBOOK = Path(__file__).parents[1] / "examples" / "pqc-migration-workbook.json"


def load_workbook():
    return json.loads(WORKBOOK.read_text(encoding="utf-8"))


def test_pqc_workbook_declares_supported_schema_and_independent_status_model():
    data = load_workbook()
    assert data["schema_version"] == "1.0"
    assert data["document_type"] == "cryptographic_migration_workbook"
    assert data["status_values"] == [
        "not_assessed", "planned", "pilot", "deployed", "exception"
    ]
    assert data["assessment_fields"]["migration_status"] == "not_assessed"
    assert data["assessment_fields"]["severity"] == "not_assessed"


def test_pqc_workbook_maps_all_four_nist_references_to_roles():
    data = load_workbook()
    roles = {item["id"]: item["role"] for item in data["standards"]}
    assert roles == {
        "NIST-FIPS-203": "key_encapsulation",
        "NIST-FIPS-204": "digital_signature",
        "NIST-FIPS-205": "digital_signature",
        "NIST-IR-8547": "migration_transition_guidance",
    }


def test_pqc_workflow_has_unique_steps_and_evidence_gated_exit_conditions():
    data = load_workbook()
    workflow = data["workflow"]
    assert len(workflow) >= 7
    assert len({step["id"] for step in workflow}) == len(workflow)
    for step in workflow:
        assert step["name"].strip()
        assert step["required_evidence"]
        assert step["exit_condition"].strip()


def test_pqc_workbook_never_defaults_an_assessment_to_deployed_or_low_risk():
    fields = load_workbook()["assessment_fields"]
    assert fields["migration_status"] == "not_assessed"
    assert fields["severity"] == "not_assessed"
    assert fields["approval_reference"] is None
    assert fields["exception_expiry_utc"] is None


def test_pqc_workbook_includes_secret_handling_and_no_drop_in_replacement_rules():
    rules = " ".join(load_workbook()["safety_rules"]).lower()
    assert "private keys" in rules
    assert "runtime cryptographic use" in rules
    assert "drop-in replacements" in rules
    assert "custom cryptographic primitives" in rules


def test_pqc_workbook_assessment_captures_interoperability_and_data_lifetime():
    fields = load_workbook()["assessment_fields"]
    assert "peer_and_interoperability_constraints" in fields
    assert "data_confidentiality_lifetime" in fields
    assert "library_provider_and_version" in fields
    assert "hardware_hsm_or_platform_constraints" in fields


def test_pqc_playbook_explains_migration_status_is_not_severity():
    doc = (Path(__file__).parents[1] / "docs" / "PQC_MIGRATION_PLAYBOOK.md").read_text(encoding="utf-8")
    assert "separate from vulnerability severity" in doc
    assert "capture-now-decrypt-later" in doc
    assert "not a drop-in replacement" in doc.lower() or "not drop-in replacements" in doc.lower()
