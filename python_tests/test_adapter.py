import pytest

from aegischain.adapter import (
    AdapterContext,
    AdapterResult,
    AdapterStatus,
    SecurityAdapter,
)


def manifest(*, enabled=True, kind="repository", path="."):
    return {
        "schema_version": "1.0",
        "assessment_id": "adapter-test-001",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local fixture used by automated tests",
        },
        "targets": [{"kind": kind, "path": path}],
        "modules": {"evm_smart_contract": enabled, "ai_agent_llm": not enabled},
    }


class ExampleAdapter(SecurityAdapter):
    name = "example-static"
    version = "0.1.0"
    domain = "evm_smart_contract"
    supported_target_kinds = frozenset({"repository", "source"})

    def analyze(self, context):
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=AdapterStatus.COMPLETED,
            limitations=("Fixture adapter only; no scanner was executed.",),
            execution_metadata={"mode": "test"},
        )


def test_context_resolves_targets_and_records_enabled_modules(tmp_path):
    (tmp_path / "contracts").mkdir()
    context = AdapterContext.from_manifest(
        manifest(path="contracts"), tmp_path
    )

    assert context.assessment_id == "adapter-test-001"
    assert context.target_paths == ((tmp_path / "contracts").resolve(),)
    assert context.enabled_modules == frozenset({"evm_smart_contract"})


def test_adapter_executes_only_for_enabled_domain(tmp_path):
    context = AdapterContext.from_manifest(manifest(), tmp_path)

    result = ExampleAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert result.adapter_name == "example-static"
    assert result.limitations


def test_adapter_rejects_disabled_domain(tmp_path):
    context = AdapterContext.from_manifest(manifest(enabled=False), tmp_path)

    with pytest.raises(PermissionError, match="not enabled"):
        ExampleAdapter().execute(context)


def test_adapter_rejects_unsupported_target_kind(tmp_path):
    context = AdapterContext.from_manifest(manifest(kind="artifact"), tmp_path)

    with pytest.raises(ValueError, match="does not support target kinds"):
        ExampleAdapter().execute(context)


def test_adapter_rejects_result_identity_mismatch(tmp_path):
    class MismatchedAdapter(ExampleAdapter):
        def analyze(self, context):
            return AdapterResult(
                adapter_name="different-adapter",
                adapter_version=self.version,
                domain=self.domain,
                status=AdapterStatus.COMPLETED,
            )

    context = AdapterContext.from_manifest(manifest(), tmp_path)
    with pytest.raises(ValueError, match="identity does not match"):
        MismatchedAdapter().execute(context)


def test_result_rejects_unknown_domain():
    with pytest.raises(ValueError, match="unsupported adapter domain"):
        AdapterResult(
            adapter_name="bad",
            adapter_version="0",
            domain="made_up_domain",
            status=AdapterStatus.UNSUPPORTED,
        )


def test_result_requires_explicit_status_enum():
    with pytest.raises(ValueError, match="AdapterStatus"):
        AdapterResult(
            adapter_name="bad",
            adapter_version="0",
            domain="evm_smart_contract",
            status="completed",
        )
