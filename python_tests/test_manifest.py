import json

import pytest

from aegischain.manifest import load_manifest, validate_manifest


def valid_manifest():
    return {
        "schema_version": "1.0",
        "assessment_id": "test-001",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local test repository",
        },
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {"evm_smart_contract": True, "ai_agent_llm": False},
    }


def test_accepts_explicitly_authorized_local_manifest():
    validate_manifest(valid_manifest())


def test_rejects_missing_explicit_authorization():
    payload = valid_manifest()
    payload["authorization"]["authorized"] = False
    with pytest.raises(ValueError, match="explicit authorization"):
        validate_manifest(payload)


@pytest.mark.parametrize("path", ["https://example.com", "../outside", "/etc/passwd", "\\\\host\\share", "..\\\\outside\\\\secret"])
def test_rejects_remote_or_out_of_scope_targets(path):
    payload = valid_manifest()
    payload["targets"][0]["path"] = path
    with pytest.raises(ValueError):
        validate_manifest(payload)


def test_rejects_unknown_module():
    payload = valid_manifest()
    payload["modules"]["arbitrary_scanner"] = True
    with pytest.raises(ValueError, match="unknown modules"):
        validate_manifest(payload)


def test_loads_manifest_from_disk(tmp_path):
    path = tmp_path / "assessment.json"
    path.write_text(json.dumps(valid_manifest()), encoding="utf-8")
    assert load_manifest(path)["assessment_id"] == "test-001"


def test_rejects_empty_enabled_module_set():
    payload = valid_manifest()
    payload["modules"] = {"evm_smart_contract": False}
    with pytest.raises(ValueError, match="at least one module"):
        validate_manifest(payload)


def test_resolve_target_paths_returns_real_workspace_path(tmp_path):
    from aegischain.manifest import resolve_target_paths

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "src"
    target.mkdir()
    payload = valid_manifest()
    payload["targets"][0]["path"] = "src"

    assert resolve_target_paths(payload, workspace) == (target.resolve(),)


def test_resolve_target_paths_rejects_symlink_escape(tmp_path):
    from aegischain.manifest import resolve_target_paths

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link = workspace / "external"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlinks are unavailable on this platform")

    payload = valid_manifest()
    payload["targets"][0]["path"] = "external"
    with pytest.raises(ValueError, match="outside the workspace"):
        resolve_target_paths(payload, workspace)


def test_resolve_target_paths_rejects_missing_target(tmp_path):
    from aegischain.manifest import resolve_target_paths

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    payload = valid_manifest()
    payload["targets"][0]["path"] = "does-not-exist"
    with pytest.raises(ValueError, match="cannot be resolved"):
        resolve_target_paths(payload, workspace)



def test_rejects_duplicate_manifest_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text(
        '{"schema_version":"1.0","assessment_id":"safe","assessment_id":"other",'
        '"authorization":{"authorized":true,"scope_description":"local"},'
        '"targets":[{"kind":"repository","path":"."}],'
        '"modules":{"evm_smart_contract":true}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="ambiguous"):
        load_manifest(path)


def test_rejects_oversized_manifest_before_json_parsing(tmp_path):
    from aegischain.manifest import MAX_MANIFEST_BYTES

    path = tmp_path / "oversized.json"
    path.write_text(" " * (MAX_MANIFEST_BYTES + 1), encoding="utf-8")
    with pytest.raises(ValueError, match="oversized"):
        load_manifest(path)


def test_rejects_symlink_manifest(tmp_path):
    target = tmp_path / "real.json"
    target.write_text(json.dumps(valid_manifest()), encoding="utf-8")
    link = tmp_path / "linked.json"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("file symlinks are unavailable on this platform")
    with pytest.raises(ValueError, match="ambiguous"):
        load_manifest(link)
