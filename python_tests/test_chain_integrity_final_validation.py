"""Final-head regression cases for the local chain audit safety semantics."""
import pytest

from aegischain.chain_integrity import ChainSnapshotError, audit_chain_snapshot


def _hash(char: str) -> str:
    return "0x" + char * 64


def _block(number: int, block_hash: str, parent_hash: str) -> dict[str, object]:
    return {
        "number": number,
        "hash": _hash(block_hash),
        "parent_hash": _hash(parent_hash),
        "timestamp": number,
    }


def test_reorg_signal_withholds_confirmation_depth_finality():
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
        1, current, previous_chain_id=1, previous_headers=previous,
        required_confirmations=0,
    )
    assert result["snapshot_status"] == "reorg_detected"
    assert result["reorg_start_height"] == 101
    assert result["finalized_through"] is None
    assert {item["finality_status"] for item in result["headers"]} == {"unknown"}


def test_incomplete_current_snapshot_cannot_assert_reorganization():
    previous = [_block(1, "a", "0"), _block(2, "b", "a"), _block(3, "c", "b")]
    current = [_block(1, "a", "0"), _block(3, "d", "b")]
    result = audit_chain_snapshot(
        1, current, previous_chain_id=1, previous_headers=previous
    )
    assert result["snapshot_status"] == "partial"
    assert result["reorg_detected"] is False
    assert result["finalized_through"] is None


@pytest.mark.parametrize(
    "prior",
    [
        [_block(1, "a", "0"), _block(2, "b", "f")],
        [_block(1, "a", "0"), _block(3, "c", "a")],
    ],
)
def test_comparison_rejects_broken_or_gapped_prior_snapshots(prior):
    with pytest.raises(ChainSnapshotError, match="previous snapshot"):
        audit_chain_snapshot(
            1, [_block(1, "a", "0")], previous_chain_id=1, previous_headers=prior
        )
