import json
from types import SimpleNamespace

from aegischain import cli


def _argv(monkeypatch, runtime_root, python):
    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "sandbox-doctor",
            "--sandbox-python", str(python),
            "--sandbox-runtime-root", str(runtime_root),
        ],
    )


def test_sandbox_doctor_reports_verified_isolation(tmp_path, monkeypatch, capsys):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    python = runtime / "python"
    python.write_bytes(b"synthetic executable")
    _argv(monkeypatch, runtime, python)
    captured = {}

    def fake_runner(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({
                "interfaces": ["lo"],
                "workspace_read_only": True,
            }),
            stderr="",
            timed_out=False,
            output_limited=False,
        )

    monkeypatch.setattr(cli, "run_sandboxed", fake_runner)
    assert cli.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "sandbox_status": "available",
        "network_isolated": True,
        "workspace_read_only": True,
        "interfaces": ["lo"],
    }
    assert captured["command"][0] == str(python)
    assert captured["kwargs"]["runtime_roots"] == [str(runtime)]


def test_sandbox_doctor_rejects_visible_non_loopback_interfaces(tmp_path, monkeypatch, capsys):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    python = runtime / "python"
    python.write_bytes(b"synthetic executable")
    _argv(monkeypatch, runtime, python)
    monkeypatch.setattr(
        cli,
        "run_sandboxed",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps({
                "interfaces": ["eth0", "lo"],
                "workspace_read_only": True,
            }),
            stderr="",
            timed_out=False,
            output_limited=False,
        ),
    )
    assert cli.main() == 2
    result = json.loads(capsys.readouterr().out)
    assert result["sandbox_status"] == "unsafe"
    assert result["network_isolated"] is False


def test_sandbox_doctor_reports_namespace_unavailable_without_leaking_host_error(
    tmp_path, monkeypatch, capsys
):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    python = runtime / "python"
    python.write_bytes(b"synthetic executable")
    _argv(monkeypatch, runtime, python)
    monkeypatch.setattr(
        cli,
        "run_sandboxed",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Creating new namespace failed: host-specific detail",
            timed_out=False,
            output_limited=False,
        ),
    )
    assert cli.main() == 2
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["sandbox_status"] == "unavailable"
    assert "host-specific detail" not in output
