"""Local-only chain snapshot integrity and confirmation-depth auditing.

This module never contacts a node or verifies consensus. It validates caller-
supplied header continuity and compares snapshots for possible reorganization.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any

MAX_CHAIN_HEADERS = 10_000
_MAX_CONFIRMATIONS = 1_000_000
_MAX_UINT256 = (1 << 256) - 1
_MAX_TIMESTAMP = (1 << 64) - 1
_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_PROVIDER_LABEL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_HEADER_KEYS = frozenset({"number", "hash", "parent_hash", "timestamp"})


class ChainSnapshotError(ValueError):
    """A local chain snapshot violates the bounded header schema."""


def _normalize_headers(headers: Sequence[Mapping[str, Any]], *, label: str) -> list[dict[str, Any]]:
    if isinstance(headers, (str, bytes)) or not isinstance(headers, Sequence):
        raise ChainSnapshotError(f"{label} headers must be a sequence")
    if len(headers) > MAX_CHAIN_HEADERS:
        raise ChainSnapshotError(f"{label} header count exceeds policy")
    normalized: list[dict[str, Any]] = []
    previous_number = -1
    for index, header in enumerate(headers):
        if not isinstance(header, Mapping) or set(header) != _HEADER_KEYS:
            raise ChainSnapshotError(f"{label} header {index} has an invalid shape")
        number = header.get("number")
        timestamp = header.get("timestamp")
        block_hash = header.get("hash")
        parent_hash = header.get("parent_hash")
        if type(number) is not int or not 0 <= number <= _MAX_UINT256 or number <= previous_number:
            raise ChainSnapshotError(f"{label} header numbers must be non-negative and strictly increasing")
        if type(timestamp) is not int or not 0 <= timestamp <= _MAX_TIMESTAMP:
            raise ChainSnapshotError(f"{label} header timestamp must be a non-negative integer")
        if not isinstance(block_hash, str) or not _HASH_RE.fullmatch(block_hash):
            raise ChainSnapshotError(f"{label} block hash is malformed")
        if not isinstance(parent_hash, str) or not _HASH_RE.fullmatch(parent_hash):
            raise ChainSnapshotError(f"{label} parent hash is malformed")
        normalized.append({
            "number": number,
            "hash": block_hash.lower(),
            "parent_hash": parent_hash.lower(),
            "timestamp": timestamp,
        })
        previous_number = number
    return normalized


def audit_chain_snapshot(
    chain_id: int,
    headers: Sequence[Mapping[str, Any]],
    *,
    required_confirmations: int = 12,
    provider_label: str | None = None,
    previous_chain_id: int | None = None,
    previous_headers: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Audit supplied local headers for continuity, reorg signals, and depth finality.

    Depth finality is an operator-configured confirmation convention only. It
    does not establish validator consensus, canonical-chain status, provider
    authenticity, or economic finality.
    """
    if type(chain_id) is not int or not 1 <= chain_id <= _MAX_UINT256:
        raise ChainSnapshotError("chain_id must be a positive integer")
    if type(required_confirmations) is not int or not 0 <= required_confirmations <= _MAX_CONFIRMATIONS:
        raise ChainSnapshotError("required_confirmations is outside policy")
    if provider_label is not None and (
        not isinstance(provider_label, str) or not _PROVIDER_LABEL_RE.fullmatch(provider_label)
    ):
        raise ChainSnapshotError("provider_label must be a bounded non-secret identifier")

    current = _normalize_headers(headers, label="current")
    prior = _normalize_headers(previous_headers, label="previous")
    if prior and previous_chain_id is None:
        raise ChainSnapshotError("previous_chain_id is required when previous_headers are supplied")
    for previous, current_header in zip(prior, prior[1:]):
        if (
            current_header["number"] != previous["number"] + 1
            or current_header["parent_hash"] != previous["hash"]
        ):
            raise ChainSnapshotError("previous snapshot must be contiguous and parent-linked")
    if previous_chain_id is not None and (
        type(previous_chain_id) is not int or not 1 <= previous_chain_id <= _MAX_UINT256
    ):
        raise ChainSnapshotError("previous_chain_id must be a positive integer")

    if not current:
        return {
            "chain_id": chain_id,
            "provider_label": provider_label,
            "provider_trust": "unverified",
            "snapshot_status": "empty",
            "header_count": 0,
            "tip_number": None,
            "finalized_through": None,
            "required_confirmations": required_confirmations,
            "reorg_detected": False,
            "reorg_start_height": None,
            "reorg_depth": 0,
            "headers": [],
            "limitations": [
                "No header data was supplied.",
                "Provider identity and consensus are not verified by this local audit.",
            ],
        }

    links: list[str] = []
    has_gap = False
    broken_link = False
    for index, header in enumerate(current):
        if index == 0:
            links.append("anchor")
            continue
        previous = current[index - 1]
        if header["number"] != previous["number"] + 1:
            links.append("gap_before")
            has_gap = True
        elif header["parent_hash"] != previous["hash"]:
            links.append("broken_parent")
            broken_link = True
        else:
            links.append("linked")

    prior_by_height = {item["number"]: item for item in prior}
    mismatches = [
        item["number"] for item in current
        if item["number"] in prior_by_height
        and item["hash"] != prior_by_height[item["number"]]["hash"]
    ]
    chain_id_changed = previous_chain_id is not None and previous_chain_id != chain_id
    reorg_detected = bool(mismatches) and not chain_id_changed and not broken_link and not has_gap
    reorg_start = min(mismatches) if reorg_detected else None
    prior_tip = prior[-1]["number"] if prior else None
    reorg_depth = (
        max(0, prior_tip - reorg_start + 1)
        if reorg_detected and prior_tip is not None and reorg_start is not None
        else 0
    )

    contiguous = not has_gap and not broken_link
    tip_number = current[-1]["number"]
    finalized_through = (
        tip_number - required_confirmations if contiguous and not chain_id_changed and not reorg_detected else None
    )
    output_headers: list[dict[str, Any]] = []
    for header, link_status in zip(current, links, strict=True):
        if not contiguous or chain_id_changed or reorg_detected:
            finality_status = "unknown"
        elif header["number"] <= finalized_through:
            finality_status = "depth_finalized"
        else:
            finality_status = "pending"
        output_headers.append({**header, "link_status": link_status, "finality_status": finality_status})

    if chain_id_changed or broken_link:
        snapshot_status = "invalid"
    elif reorg_detected:
        snapshot_status = "reorg_detected"
    elif has_gap:
        snapshot_status = "partial"
    else:
        snapshot_status = "consistent"

    return {
        "chain_id": chain_id,
        "provider_label": provider_label,
        "provider_trust": "unverified",
        "snapshot_status": snapshot_status,
        "header_count": len(current),
        "tip_number": tip_number,
        "finalized_through": finalized_through,
        "required_confirmations": required_confirmations,
        "reorg_detected": reorg_detected,
        "reorg_start_height": reorg_start,
        "reorg_depth": reorg_depth,
        "headers": output_headers,
        "limitations": [
            "Headers are caller-supplied local data; provider identity and authenticity are not verified.",
            "Parent-hash continuity is a structural check, not a consensus or proof-of-work/proof-of-stake verification.",
            "Depth finality is only the configured confirmation convention and is not protocol-level finality.",
            "A reorganization signal is based only on overlapping heights in the supplied prior and current snapshots.",
        ],
    }
