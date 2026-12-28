import json
from hashlib import sha256

import pytest

from aegischain.appsec import inspect_configuration_file, inspect_sbom_json, scan_local_configuration


def test_dockerfile_flags_mutable_image_and_secret_name_without_leaking_value(tmp_path):
    path = tmp_path / "Dockerfile"
    path.write_text("FROM ubuntu:latest\nARG API_TOKEN=do-not-leak\n", encoding="utf-8")
    findings = inspect_configuration_file(path, target_commit="abc123")
    rules = {item.rule_id for item in findings}
    assert {"APPSEC-DOCKER-001", "APPSEC-DOCKER-004", "APPSEC-DOCKER-005"} <= rules
    serialized = repr([item.to_dict() for item in findings])
    assert "do-not-leak" not in serialized
    assert all(item.verification == "unverified" for item in findings)


def test_dockerfile_flags_remote_shell_pipeline(tmp_path):
    path = tmp_path / "Dockerfile"
    path.write_text("RUN curl https://example.invalid/install.sh | bash\nUSER 10001\n", encoding="utf-8")
    assert "APPSEC-DOCKER-003" in {item.rule_id for item in inspect_configuration_file(path)}


def test_kubernetes_static_rules(tmp_path):
    path = tmp_path / "deployment.yaml"
    path.write_text("privileged: true\nhostNetwork: true\nrunAsNonRoot: false\n", encoding="utf-8")
    rules = {item.rule_id for item in inspect_configuration_file(path)}
    assert {"APPSEC-K8S-001", "APPSEC-K8S-002", "APPSEC-K8S-003"} <= rules


def test_scan_is_deterministic_and_ignores_non_config_files(tmp_path):
    docker = tmp_path / "Dockerfile"
    docker.write_text("FROM alpine:latest\n", encoding="utf-8")
    other = tmp_path / "notes.txt"
    other.write_text("FROM ubuntu:latest\n", encoding="utf-8")
    first = scan_local_configuration([other, docker])
    second = scan_local_configuration([docker, other])
    assert first == second
    assert all(item.locations[0].source_file == docker.as_posix() for item in first)


def test_sbom_cyclonedx_returns_hash_and_inventory_only(tmp_path):
    path = tmp_path / "sbom.json"
    raw = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                      "components": [{"name": "pkg-a", "version": "1.2.3"}]}).encode()
    path.write_bytes(raw)
    result = inspect_sbom_json(path)
    assert result["format"] == "CycloneDX"
    assert result["component_count"] == 1
    assert result["raw_sha256"] == sha256(raw).hexdigest()
    assert result["vulnerability_matching"] == "not_performed"


def test_sbom_spdx_inventory(tmp_path):
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{"name": "pkg"}]}), encoding="utf-8")
    result = inspect_sbom_json(path)
    assert result["format"] == "SPDX"
    assert result["component_count"] == 1


@pytest.mark.parametrize("payload", ["[]", "{}", '{"bomFormat":"Other","components":[]}'])
def test_sbom_rejects_unsupported_roots_and_formats(tmp_path, payload):
    path = tmp_path / "sbom.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(ValueError):
        inspect_sbom_json(path)


def test_sbom_rejects_symlink(tmp_path):
    target = tmp_path / "target.json"
    target.write_text('{"bomFormat":"CycloneDX","components":[]}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        inspect_sbom_json(link)
