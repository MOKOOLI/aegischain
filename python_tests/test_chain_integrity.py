import json
import pytest

from aegischain.cli import main as cli_main

from aegischain.chain_integrity import ChainSnapshotError, audit_chain_snapshot


def _hash(char: str) -> str:
    return "0x" + char * 64


def _block(number: int, block_hash: str, parent_hash: str, timestamp: int | None = None):
    return {
        "number": number,
        "hash": _hash(block_hash),
        "parent_hash": _hash(parent_hash),
        "timestamp": number if timestamp is None else timestamp,
    }


def test_contiguous_snapshot_reports_operator_configured_depth_finality():
    headers = [
        _block(100, "a", "0"),
        _block(101, "b", "a"),
        _block(102, "c", "b"),
    ]
    result = audit_chain_snapshot(1, headers, required_confirmations=2, provider_label="fixture-node")

    assert result["snapshot_status"] == "consistent"
    assert result["provider_trust"] == "unverified"
    assert result["tip_number"] == 102
    assert result["finalized_through"] == 100
    assert [item["finality_status"] for item in result["headers"]] == [
        "depth_finalized", "pending", "pending"
    ]
    assert [item["link_status"] for item in result["headers"]] == ["anchor", "linked", "linked"]


def test_broken_parent_link_fails_closed():
    headers = [
        _block(10, "a", "0"),
        _block(11, "b", "f"),
    ]
    result = audit_chain_snapshot(1, headers)
    assert result["snapshot_status"] == "invalid"
    assert result["headers"][1]["link_status"] == "broken_parent"
    assert result["finalized_through"] is None
    assert all(item["finality_status"] == "unknown" for item in result["headers"])


def test_height_gaps_mark_snapshot_partial_and_finality_unknown():
    headers = [
        _block(10, "a", "0"),
        _block(12, "c", "b"),
    ]
    result = audit_chain_snapshot(1, headers)
    assert result["snapshot_status"] == "partial"
    assert result["headers"][1]["link_status"] == "gap_before"
    assert result["finalized_through"] is None
    assert all(item["finality_status"] == "unknown" for item in result["headers"])


def test_overlapping_snapshot_comparison_detects_reorganization_start_and_depth():
    previous = [
        _block(100, "a", "0"),
        _block(101, "b", "a"),
        _block(102, "c", "b"),
    ]
    current = [
        _block(100, "a", "0"),
        _block(101, "d", "a"),
        _block(102, "e", "d"),
    ]
    result = audit_chain_snapshot(
        1,
        current,
        previous_chain_id=1,
        previous_headers=previous,
        required_confirmations=1,
    )
    assert result["snapshot_status"] == "reorg_detected"
    assert result["reorg_detected"] is True
    assert result["reorg_start_height"] == 101
    assert result["reorg_depth"] == 2
    assert result["finalized_through"] is None
    assert all(item["finality_status"] == "unknown" for item in result["headers"])


def test_chain_id_change_invalidates_comparison_without_claiming_reorg():
    previous = [_block(1, "a", "0")]
    current = [_block(1, "b", "0")]
    result = audit_chain_snapshot(
        2, current, previous_chain_id=1, previous_headers=previous
    )
    assert result["snapshot_status"] == "invalid"
    assert result["reorg_detected"] is False
    assert result["finalized_through"] is None


def test_header_schema_order_bounds_and_provider_label_are_strict():
    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1, [_block(2, "a", "0"), _block(1, "b", "a")])
    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1, [_block(1, "a", "0"), _block(1, "b", "a")])
    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1, [_block(1, "a", "0")], provider_label="https://user:pass@example.com")
    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1, [_block(1, "a", "0")], required_confirmations=True)
    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1, [_block(1, "a", "0")], previous_headers=[_block(0, "0", "0")])


def test_empty_snapshot_is_explicit_and_never_claims_finality():
    result = audit_chain_snapshot(1, [])
    assert result["snapshot_status"] == "empty"
    assert result["header_count"] == 0
    assert result["finalized_through"] is None
    assert result["provider_trust"] == "unverified"



def test_cli_audits_local_chain_snapshot_and_returns_status_codes(tmp_path, monkeypatch, capsys):
    snapshot = {
        "chain_id": 1,
        "required_confirmations": 1,
        "provider_label": "local-fixture",
        "headers": [
            _block(10, "a", "0"),
            _block(11, "b", "a"),
        ],
    }
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["aegis", "audit-chain-snapshot", "--input", str(path)])
    assert cli_main() == 0
    assert json.loads(capsys.readouterr().out)["snapshot_status"] == "consistent"

    snapshot["headers"][1]["parent_hash"] = _hash("f")
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["snapshot_status"] == "invalid"


def test_cli_rejects_duplicate_and_unknown_chain_snapshot_fields(tmp_path, monkeypatch, capsys):
    path = tmp_path / "snapshot.json"
    path.write_text('{"chain_id":1,"chain_id":2,"headers":[]}', encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["aegis", "audit-chain-snapshot", "--input", str(path)])
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["snapshot_status"] == "invalid"

    path.write_text(json.dumps({"chain_id": 1, "headers": [], "rpc_url": "https://example.invalid"}), encoding="utf-8")
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["snapshot_status"] == "invalid"



def test_partial_or_broken_current_snapshot_does_not_claim_confirmed_reorg():
    previous = [
        _block(10, "a", "0"),
        _block(11, "b", "a"),
        _block(12, "c", "b"),
    ]
    partial = [
        _block(10, "a", "0"),
        _block(12, "d", "b"),
    ]
    result = audit_chain_snapshot(
        1, partial, previous_chain_id=1, previous_headers=previous
    )
    assert result["snapshot_status"] == "partial"
    assert result["reorg_detected"] is False
    assert result["reorg_start_height"] is None



def test_chain_numeric_fields_respect_protocol_width_bounds():
    oversized_height = _block((1 << 256), "a", "0")
    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1, [oversized_height])

    oversized_timestamp = _block(1, "a", "0", timestamp=(1 << 64))
    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1, [oversized_timestamp])

    with pytest.raises(ChainSnapshotError):
        audit_chain_snapshot(1 << 256, [])



def test_previous_snapshot_must_be_contiguous_and_parent_linked():
    current = [_block(10, "a", "0")]
    broken_previous = [
        _block(8, "b", "0"),
        _block(9, "c", "f"),
    ]
    with pytest.raises(ChainSnapshotError, match="previous snapshot"):
        audit_chain_snapshot(
            1, current, previous_chain_id=1, previous_headers=broken_previous
        )

    gapped_previous = [
        _block(8, "b", "0"),
        _block(10, "c", "b"),
    ]
    with pytest.raises(ChainSnapshotError, match="previous snapshot"):
        audit_chain_snapshot(
            1, current, previous_chain_id=1, previous_headers=gapped_previous
        )
