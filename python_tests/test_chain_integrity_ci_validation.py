"""Extra push-triggered CI validation for the local chain snapshot boundary."""
import json

import pytest

from aegischain.chain_integrity import ChainSnapshotError, audit_chain_snapshot
from aegischain.cli import main as cli_main


def _hash(char: str) -> str:
    return "0x" + char * 64


def _block(number: int, block_hash: str, parent_hash: str) -> dict[str, object]:
    return {
        "number": number,
        "hash": _hash(block_hash),
        "parent_hash": _hash(parent_hash),
        "timestamp": number,
    }


def test_chain_snapshot_header_count_is_bounded_before_item_processing():
    with pytest.raises(ChainSnapshotError, match="header count"):
        audit_chain_snapshot(1, [{}] * 10_001)


def test_cli_returns_review_exit_code_for_a_validly_linked_reorg(tmp_path, monkeypatch, capsys):
    old = [_block(20, "a", "0"), _block(21, "b", "a")]
    current = [_block(20, "a", "0"), _block(21, "c", "a")]
    payload = {
        "chain_id": 1,
        "previous_chain_id": 1,
        "previous_headers": old,
        "headers": current,
        "required_confirmations": 0,
    }
    path = tmp_path / "reorg-snapshot.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["aegis", "audit-chain-snapshot", "--input", str(path)])
    assert cli_main() == 1
    result = json.loads(capsys.readouterr().out)
    assert result["snapshot_status"] == "reorg_detected"
    assert result["reorg_start_height"] == 21
