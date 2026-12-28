import pytest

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
