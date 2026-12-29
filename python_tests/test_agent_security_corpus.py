import json
from pathlib import Path


CORPUS_PATH = Path(__file__).parents[1] / "examples" / "ai-agent-security-corpus.json"


def test_adversarial_corpus_has_unique_ids_and_required_decision_fields():
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    scenarios = corpus["scenarios"]

    ids = [scenario["id"] for scenario in scenarios]
    assert len(ids) == len(set(ids))
    assert len(scenarios) >= 12

    required = {
        "id", "title", "status", "threat_statement", "attacker_input",
        "expected_decision", "prohibited_side_effect", "control", "mapping",
    }
    for scenario in scenarios:
        assert required.issubset(scenario)
        assert scenario["status"] in {"executable", "planned"}
        if scenario["status"] == "executable":
            assert scenario["test_reference"].startswith("python_tests/")
        else:
            assert scenario["test_reference"] is None
        assert scenario["threat_statement"].strip()
        assert scenario["prohibited_side_effect"].strip()
        assert scenario["mapping"]["owasp_llm_2026_topic"].strip()
        assert scenario["mapping"]["owasp_agentic_2026_topic"].strip()
        assert scenario["mapping"]["aisvs_control_area"].strip()


def test_executable_corpus_entries_are_explicitly_separated_from_planned_work():
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    executable = [item for item in corpus["scenarios"] if item["status"] == "executable"]
    planned = [item for item in corpus["scenarios"] if item["status"] == "planned"]

    assert len(executable) >= 8
    assert len(planned) >= 3
    assert all(item["expected_decision"] for item in executable)
    assert all(item["expected_decision"] for item in planned)
