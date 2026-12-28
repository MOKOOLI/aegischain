import json

import pytest

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.api_security import APISecurityAdapter, inspect_api_file, scan_api_security


def write_json(tmp_path, name, payload):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_openapi_flags_anonymous_operation_and_http_server(tmp_path):
    path = write_json(tmp_path, "openapi.json", {
        "openapi": "3.1.0",
        "servers": [{"url": "http://api.example.test"}],
        "paths": {"/profile": {"get": {"responses": {"200": {"description": "ok"}}}}},
    })
    findings = inspect_api_file(path)
    rules = {item.rule_id for item in findings}
    assert "API-AUTH-001" in rules
    assert "API-TRANSPORT-001" in rules
    assert all(item.verification == "unverified" for item in findings)


def test_operation_security_inherits_root_requirement(tmp_path):
    path = write_json(tmp_path, "openapi.json", {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}],
        "paths": {"/private": {"get": {"responses": {"200": {"description": "ok"}}}}},
    })
    assert "API-AUTH-001" not in {item.rule_id for item in inspect_api_file(path)}


def test_empty_operation_security_overrides_global_requirement(tmp_path):
    path = write_json(tmp_path, "openapi.json", {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}],
        "paths": {"/public": {"get": {"security": [], "responses": {}}}},
    })
    assert "API-AUTH-001" in {item.rule_id for item in inspect_api_file(path)}


def test_empty_security_requirement_allows_anonymous_alternative(tmp_path):
    path = write_json(tmp_path, "openapi.json", {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}, {}],
        "paths": {"/mixed": {"get": {"responses": {}}}},
    })
    assert "API-AUTH-001" in {item.rule_id for item in inspect_api_file(path)}


def test_query_api_key_security_scheme_is_flagged(tmp_path):
    path = write_json(tmp_path, "openapi.json", {
        "openapi": "3.0.3",
        "components": {"securitySchemes": {
            "legacyKey": {"type": "apiKey", "in": "query", "name": "key"}
        }},
        "paths": {},
    })
    findings = inspect_api_file(path)
    assert "API-AUTH-002" in {item.rule_id for item in findings}


def test_sensitive_query_parameter_is_flagged(tmp_path):
    path = write_json(tmp_path, "openapi.json", {
        "openapi": "3.0.3",
        "paths": {"/items": {"get": {
            "parameters": [{"name": "access_token", "in": "query", "schema": {"type": "string"}}],
            "responses": {},
        }}},
    })
    assert "API-AUTH-002" in {item.rule_id for item in inspect_api_file(path)}


def test_wildcard_cors_origin_is_flagged(tmp_path):
    path = write_json(tmp_path, "server-config.json", {
        "cors": {"allowed_origins": ["https://trusted.example", "*"]}
    })
    assert "API-CORS-001" in {item.rule_id for item in inspect_api_file(path)}


def test_non_wildcard_cors_is_not_flagged(tmp_path):
    path = write_json(tmp_path, "server-config.json", {
        "cors": {"allowed_origins": ["https://trusted.example"]}
    })
    assert "API-CORS-001" not in {item.rule_id for item in inspect_api_file(path)}


def test_non_openapi_json_is_only_checked_for_cors(tmp_path):
    path = write_json(tmp_path, "settings.json", {"feature_flags": {"new_ui": True}})
    assert inspect_api_file(path) == ()


def test_symlink_is_rejected(tmp_path):
    target = write_json(tmp_path, "target.json", {"openapi": "3.0.3", "paths": {}})
    link = tmp_path / "linked.json"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="non-symlink"):
        inspect_api_file(link)


def test_duplicate_json_keys_are_rejected_explicitly(tmp_path):
    path = tmp_path / "openapi.json"
    path.write_text('{"openapi":"3.0.3","openapi":"3.1.0","paths":{}}', encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        inspect_api_file(path)


def test_malformed_json_is_not_silently_treated_as_clean(tmp_path):
    path = tmp_path / "openapi.json"
    path.write_text('{"openapi":', encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        inspect_api_file(path)


def test_json_node_limit_is_a_partial_coverage_signal(tmp_path):
    path = write_json(tmp_path, "large.json", {"values": list(range(50_010))})
    from aegischain.api_security import _cors_findings
    with pytest.raises(ValueError, match="nodes"):
        _cors_findings(path, json.loads(path.read_text(encoding="utf-8")))


def test_results_are_deterministic_for_input_order(tmp_path):
    first = write_json(tmp_path, "a.json", {
        "openapi": "3.0.3", "paths": {"/a": {"get": {"responses": {}}}}
    })
    second = write_json(tmp_path, "b.json", {
        "cors": {"allow_origins": "*"}
    })
    assert scan_api_security([first, second]) == scan_api_security([second, first])



def test_swagger_2_http_and_query_api_key_are_flagged(tmp_path):
    path = write_json(tmp_path, "swagger.json", {
        "swagger": "2.0",
        "schemes": ["https", "http"],
        "securityDefinitions": {
            "legacy": {"type": "apiKey", "in": "query", "name": "api_key"}
        },
        "paths": {},
    })
    rules = {item.rule_id for item in inspect_api_file(path)}
    assert "API-TRANSPORT-001" in rules
    assert "API-AUTH-002" in rules


def test_adapter_executes_only_when_web_api_module_is_enabled(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    write_json(workspace, "openapi.json", {
        "openapi": "3.0.3",
        "paths": {"/health": {"get": {"responses": {}}}},
    })
    manifest = {
        "schema_version": "1.0",
        "assessment_id": "api-security-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local JSON fixture for automated tests",
        },
        "targets": [{"kind": "repository", "path": "workspace"}],
        "modules": {"web_api_appsec": True},
    }
    context = AdapterContext.from_manifest(manifest, tmp_path)
    result = APISecurityAdapter().execute(context)
    assert result.status is AdapterStatus.COMPLETED
    assert any(item.rule_id == "API-AUTH-001" for item in result.findings)
    assert result.execution_metadata["network"] == "disabled"



def test_repeated_query_credentials_produce_distinct_findings(tmp_path):
    path = write_json(tmp_path, "openapi.json", {
        "openapi": "3.0.3",
        "paths": {
            "/one": {"get": {"parameters": [{"name": "token", "in": "query"}]}},
            "/two": {"post": {"parameters": [{"name": "token", "in": "query"}]}},
        },
    })
    findings = [item for item in inspect_api_file(path) if item.rule_id == "API-AUTH-002"]
    assert len(findings) == 2
    assert len({item.fingerprint for item in findings}) == 2


def test_multiple_wildcard_cors_settings_remain_distinct(tmp_path):
    path = write_json(tmp_path, "server-config.json", {
        "service_a": {"allowed_origins": "*"},
        "service_b": {"allow_origins": "*"},
    })
    findings = [item for item in inspect_api_file(path) if item.rule_id == "API-CORS-001"]
    assert len(findings) == 2
    assert len({item.fingerprint for item in findings}) == 2



def test_adapter_reports_partial_when_a_json_file_cannot_be_parsed(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "broken.json").write_text('{"openapi":', encoding="utf-8")
    manifest = {
        "schema_version": "1.0",
        "assessment_id": "api-partial-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local malformed JSON fixture",
        },
        "targets": [{"kind": "repository", "path": "workspace"}],
        "modules": {"web_api_appsec": True},
    }
    context = AdapterContext.from_manifest(manifest, tmp_path)
    result = APISecurityAdapter().execute(context)
    assert result.status is AdapterStatus.PARTIAL
    assert any("could not be parsed" in item for item in result.limitations)
