from aegischain.ci_security import inspect_secret_exposure, inspect_workflow


def test_workflow_detects_privilege_and_mutable_action_refs(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text(
        "permissions: write-all\npull_request_target:\n"
        "steps:\n  - uses: actions/checkout@v4\n"
        "    with:\n      persist-credentials: true\n",
        encoding="utf-8",
    )
    findings = inspect_workflow(path)
    rules = {item.rule_id for item in findings}
    assert {"CI-WORKFLOW-001", "CI-WORKFLOW-002", "CI-WORKFLOW-003", "CI-SUPPLY-001"} <= rules


def test_workflow_accepts_full_sha_pinned_action(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text("steps:\n  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n",
                    encoding="utf-8")
    assert "CI-SUPPLY-001" not in {item.rule_id for item in inspect_workflow(path)}


def test_privileged_pr_target_checkout_is_critical(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text(
        "on:\n  pull_request_target:\njobs:\n  build:\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n          ref: \u0024{{ github.event.pull_request.head.sha }}\n",
        encoding="utf-8",
    )
    findings = inspect_workflow(path)
    match = [item for item in findings if item.rule_id == "CI-WORKFLOW-004"]
    assert len(match) == 1
    assert match[0].severity == "critical"


def test_secret_scanner_redacts_matched_values(tmp_path):
    token = "ghp_" + "A" * 36
    path = tmp_path / "config.py"
    path.write_text(f"TOKEN = '{token}'\n", encoding="utf-8")
    findings = inspect_secret_exposure(path)
    assert len(findings) == 1
    assert token not in repr([item.to_dict() for item in findings])
    assert findings[0].verification == "unverified"


def test_secret_scanner_ignores_placeholder(tmp_path):
    path = tmp_path / "example.py"
    path.write_text("TOKEN = 'your_token_here'\n", encoding="utf-8")
    assert inspect_secret_exposure(path) == ()


def test_secret_scanner_detects_private_key_marker_without_content(tmp_path):
    path = tmp_path / "private.pem"
    path.write_text("-----BEGIN PRIVATE KEY-----\nSECRET_MATERIAL\n", encoding="utf-8")
    findings = inspect_secret_exposure(path)
    assert len(findings) == 1
    assert "SECRET_MATERIAL" not in repr([item.to_dict() for item in findings])


def test_workflow_rejects_symlink(tmp_path):
    target = tmp_path / "target.yml"
    target.write_text("permissions: write-all\n", encoding="utf-8")
    link = tmp_path / "link.yml"
    link.symlink_to(target)
    try:
        inspect_workflow(link)
    except ValueError as exc:
        assert "symlink" in str(exc)
    else:
        raise AssertionError("symlink must be rejected")
