"""Deterministic, read-only EVM event normalization and chain-risk signals.

This module consumes already-retrieved block/event data. It does not create RPC
connections, discover endpoints, sign transactions, or submit transactions.
Provider integrations must be explicit and separately authorized.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
import re
from typing import Iterable, Mapping, Protocol


_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX_DATA_RE = re.compile(r"^0x(?:[0-9a-fA-F]{2})*$")
_ZERO_HASH = "0x" + "0" * 64


def _require_uint(value: int, label: str) -> None:
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")


def _require_hash(value: str, label: str) -> None:
    if not isinstance(value, str) or not _HASH_RE.fullmatch(value):
        raise ValueError(f"{label} must be a 32-byte 0x-prefixed hex value")


def _require_address(value: str, label: str) -> None:
    if not isinstance(value, str) or not _ADDRESS_RE.fullmatch(value):
        raise ValueError(f"{label} must be a 20-byte 0x-prefixed address")


@dataclass(frozen=True, slots=True)
class BlockHeader:
    chain_id: int
    number: int
    block_hash: str
    parent_hash: str
    timestamp: int

    def __post_init__(self) -> None:
        _require_uint(self.chain_id, "chain_id")
        if self.chain_id == 0:
            raise ValueError("chain_id must be greater than zero")
        _require_uint(self.number, "block number")
        _require_hash(self.block_hash, "block_hash")
        _require_hash(self.parent_hash, "parent_hash")
        _require_uint(self.timestamp, "block timestamp")


@dataclass(frozen=True, slots=True)
class ChainWatchConfig:
    """Explicit chain/contract scope; endpoint credentials remain outside the manifest."""

    chain_id: int
    chain_name: str
    contract_addresses: tuple[str, ...]
    rpc_endpoint_env_var: str
    finality_depth: int = 12

    def __post_init__(self) -> None:
        _require_uint(self.chain_id, "chain_id")
        if self.chain_id == 0:
            raise ValueError("chain_id must be greater than zero")
        if not isinstance(self.chain_name, str) or not self.chain_name.strip():
            raise ValueError("chain_name must be a non-empty string")
        if not isinstance(self.contract_addresses, tuple) or not self.contract_addresses:
            raise ValueError("at least one explicitly watched contract is required")
        normalized = [address.lower() for address in self.contract_addresses]
        for address_value in self.contract_addresses:
            _require_address(address_value, "watched contract address")
        if len(set(normalized)) != len(normalized):
            raise ValueError("watched contract addresses must be unique")
        if not isinstance(self.rpc_endpoint_env_var, str) or not re.fullmatch(
            r"[A-Z][A-Z0-9_]{2,63}", self.rpc_endpoint_env_var
        ):
            raise ValueError("RPC endpoint must be referenced by an environment variable name")
        _require_uint(self.finality_depth, "finality_depth")


@dataclass(frozen=True, slots=True)
class BlockBatch:
    header: BlockHeader
    events: tuple["ChainEvent", ...]


class ReadOnlyEventSource(Protocol):
    """Injected read-only provider interface; no transaction methods are exposed."""

    def get_block(self, block_number: int) -> BlockBatch:
        """Return one block header and its decoded logs for the configured chain."""
        ...




@dataclass(frozen=True, slots=True)
class ChainEvent:
    chain_id: int
    block_number: int
    block_hash: str
    transaction_hash: str
    transaction_index: int
    log_index: int
    contract_address: str
    topics: tuple[str, ...]
    data: str
    event_name: str
    decoder_version: str
    attributes: tuple[tuple[str, str | int | bool | None], ...] = ()
    observed_at: int | None = None

    def __post_init__(self) -> None:
        _require_uint(self.chain_id, "chain_id")
        if self.chain_id == 0:
            raise ValueError("chain_id must be greater than zero")
        _require_uint(self.block_number, "event block_number")
        _require_hash(self.block_hash, "event block_hash")
        _require_hash(self.transaction_hash, "transaction_hash")
        _require_uint(self.transaction_index, "transaction_index")
        _require_uint(self.log_index, "log_index")
        _require_address(self.contract_address, "contract_address")
        if not isinstance(self.topics, tuple) or not all(
            isinstance(topic, str) and _HASH_RE.fullmatch(topic) for topic in self.topics
        ):
            raise ValueError("topics must be a tuple of 32-byte hex values")
        if not isinstance(self.data, str) or not _HEX_DATA_RE.fullmatch(self.data):
            raise ValueError("data must be 0x-prefixed even-length hex")
        if not isinstance(self.event_name, str) or not self.event_name.strip():
            raise ValueError("event_name must be a non-empty string")
        if not isinstance(self.decoder_version, str) or not self.decoder_version.strip():
            raise ValueError("decoder_version must be a non-empty string")
        if self.observed_at is not None:
            _require_uint(self.observed_at, "observed_at")
        if not isinstance(self.attributes, tuple):
            raise ValueError("attributes must be an immutable tuple of key/value pairs")
        seen: set[str] = set()
        for pair in self.attributes:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise ValueError("each attribute must be a key/value pair")
            key, value = pair
            if not isinstance(key, str) or not key.strip() or key in seen:
                raise ValueError("attribute keys must be unique non-empty strings")
            if value is not None and type(value) not in {str, int, bool}:
                raise ValueError("attribute values must be string, integer, boolean, or null")
            seen.add(key)

    @property
    def key(self) -> tuple[int, str, str, int]:
        """Stable log identity including chain and block hash for fork safety."""
        return (self.chain_id, self.block_hash.lower(), self.transaction_hash.lower(), self.log_index)

    @property
    def reference(self) -> dict[str, int | str]:
        return {
            "chain_id": self.chain_id,
            "block_number": self.block_number,
            "block_hash": self.block_hash.lower(),
            "transaction_hash": self.transaction_hash.lower(),
            "transaction_index": self.transaction_index,
            "log_index": self.log_index,
            "contract_address": self.contract_address.lower(),
            "decoder_version": self.decoder_version,
            "event_name": self.event_name,
        }

    def attribute_map(self) -> dict[str, str | int | bool | None]:
        return dict(self.attributes)


@dataclass(frozen=True, slots=True)
class RiskSignal:
    signal_id: str
    rule_id: str
    title: str
    severity: str
    explanation: str
    source_event: Mapping[str, int | str]
    stale_observation: bool


@dataclass(frozen=True, slots=True)
class IngestResult:
    accepted_events: int
    duplicate_events: int
    reorged_blocks: tuple[str, ...]
    stale_observation: bool
    signals: tuple[RiskSignal, ...]


@dataclass(slots=True)
class ChainIntelMonitor:
    """In-memory canonical event ledger with explicit reorg and finality semantics."""

    finality_depth: int = 12
    max_observation_age_seconds: int = 300
    _headers: dict[int, BlockHeader] = field(default_factory=dict, init=False, repr=False)
    _events: dict[tuple[int, str, str, int], ChainEvent] = field(
        default_factory=dict, init=False, repr=False
    )
    _events_by_block: dict[str, set[tuple[int, str, str, int]]] = field(
        default_factory=dict, init=False, repr=False
    )

    def __post_init__(self) -> None:
        _require_uint(self.finality_depth, "finality_depth")
        _require_uint(self.max_observation_age_seconds, "max_observation_age_seconds")

    @property
    def head(self) -> BlockHeader | None:
        return self._headers[max(self._headers)] if self._headers else None

    @property
    def canonical_events(self) -> tuple[ChainEvent, ...]:
        return tuple(sorted(
            self._events.values(),
            key=lambda event: (
                event.block_number, event.transaction_index, event.log_index,
                event.transaction_hash.lower(),
            ),
        ))

    @property
    def finalized_events(self) -> tuple[ChainEvent, ...]:
        head = self.head
        if head is None:
            return ()
        return tuple(
            event for event in self.canonical_events
            if head.number - event.block_number >= self.finality_depth
        )

    def ingest_configured_block(
        self,
        config: ChainWatchConfig,
        header: BlockHeader,
        events: Iterable[ChainEvent],
        *,
        now: int,
    ) -> IngestResult:
        """Apply an explicit chain and contract allowlist before event ingestion."""
        if header.chain_id != config.chain_id:
            raise ValueError("block chain_id does not match configured chain")
        watched = {address_value.lower() for address_value in config.contract_addresses}
        batch = tuple(events)
        if any(event.contract_address.lower() not in watched for event in batch):
            raise PermissionError("event contract is outside the configured watchlist")
        if self.finality_depth != config.finality_depth:
            raise ValueError("monitor finality depth differs from chain configuration")
        return self.ingest_block(header, batch, now=now)

    def ingest_block(
        self,
        header: BlockHeader,
        events: Iterable[ChainEvent],
        *,
        now: int,
    ) -> IngestResult:
        """Ingest one block, rolling back orphaned descendants on a known-parent reorg.

        The first block is an explicit trust anchor supplied by the caller. Subsequent
        blocks must extend the current tip or a known canonical ancestor.
        """
        _require_uint(now, "now")
        batch = tuple(events)
        for event in batch:
            if (
                event.chain_id != header.chain_id
                or event.block_number != header.number
                or event.block_hash.lower() != header.block_hash.lower()
            ):
                raise ValueError("event provenance does not match containing block")
        if len({event.key for event in batch}) != len(batch):
            raise ValueError("block batch contains duplicate event identities")

        if header.timestamp > now + 60:
            raise ValueError("block timestamp is too far in the future")
        stale = now > header.timestamp + self.max_observation_age_seconds
        current = self._headers.get(header.number)
        if current is not None and current.block_hash.lower() == header.block_hash.lower():
            # A repeated block header can carry additional logs when a provider
            # delivers data in pages. Preserve idempotency per log, not per batch.
            accepted = 0
            duplicates = 0
            block_key = header.block_hash.lower()
            block_event_keys = self._events_by_block.setdefault(block_key, set())
            new_events: list[ChainEvent] = []
            for event in batch:
                if event.key in self._events:
                    duplicates += 1
                    continue
                self._events[event.key] = event
                block_event_keys.add(event.key)
                accepted += 1
                new_events.append(event)
            signals = tuple(
                signal
                for event in new_events
                for signal in derive_risk_signals(event, stale_observation=stale)
            )
            return IngestResult(accepted, duplicates, (), stale, signals)

        reorged: list[str] = []
        if not self._headers:
            self._headers[header.number] = header
        else:
            tip = self.head
            assert tip is not None
            if header.chain_id != tip.chain_id:
                raise ValueError("a monitor instance cannot mix chain IDs")
            if header.number == tip.number + 1 and header.parent_hash.lower() == tip.block_hash.lower():
                if header.timestamp <= tip.timestamp:
                    raise ValueError("block timestamp must increase beyond its parent")
                self._headers[header.number] = header
            else:
                parent = next(
                    (
                        known for known in self._headers.values()
                        if known.block_hash.lower() == header.parent_hash.lower()
                    ),
                    None,
                )
                if parent is None:
                    raise ValueError("block parent is unknown; refusing unanchored chain data")
                if header.number != parent.number + 1:
                    raise ValueError("block number does not follow its canonical parent")
                if header.timestamp <= parent.timestamp:
                    raise ValueError("block timestamp must increase beyond its parent")
                for height in sorted(
                    (height for height in self._headers if height > parent.number),
                    reverse=True,
                ):
                    orphan = self._headers.pop(height)
                    reorged.append(orphan.block_hash.lower())
                    for key in self._events_by_block.pop(orphan.block_hash.lower(), set()):
                        self._events.pop(key, None)
                self._headers[header.number] = header

        accepted = 0
        duplicates = 0
        block_key = header.block_hash.lower()
        block_event_keys = self._events_by_block.setdefault(block_key, set())
        for event in batch:
            if event.key in self._events:
                duplicates += 1
                continue
            self._events[event.key] = event
            block_event_keys.add(event.key)
            accepted += 1

        signals = tuple(
            signal
            for event in batch
            if event.key in self._events
            for signal in derive_risk_signals(event, stale_observation=stale)
        )
        return IngestResult(accepted, duplicates, tuple(reorged), stale, signals)


_SIGNAL_RULES: dict[str, tuple[str, str, str, str]] = {
    "OwnershipTransferred": (
        "CHAIN-OWNERSHIP-TRANSFER", "high", "Ownership changed",
        "A privileged ownership transition was observed; verify the destination and authorization.",
    ),
    "RoleGranted": (
        "CHAIN-ROLE-GRANTED", "high", "Privileged role granted",
        "A role was granted; verify the role identifier, recipient, and governance approval.",
    ),
    "RoleRevoked": (
        "CHAIN-ROLE-REVOKED", "medium", "Privileged role revoked",
        "A role was revoked; verify this was expected and does not break emergency controls.",
    ),
    "Upgraded": (
        "CHAIN-IMPLEMENTATION-UPGRADED", "high", "Contract implementation upgraded",
        "An implementation change was observed; verify bytecode, storage compatibility, and approval.",
    ),
    "AdminChanged": (
        "CHAIN-PROXY-ADMIN-CHANGED", "high", "Proxy admin changed",
        "A proxy administrator changed; verify the new administrator and governance trail.",
    ),
    "BeaconUpgraded": (
        "CHAIN-BEACON-UPGRADED", "high", "Beacon implementation upgraded",
        "A beacon implementation changed and may affect multiple proxies; verify every dependent system.",
    ),
    "Paused": (
        "CHAIN-CONTRACT-PAUSED", "medium", "Contract paused",
        "A pause transition was observed; verify incident context and authorized operator.",
    ),
    "Unpaused": (
        "CHAIN-CONTRACT-UNPAUSED", "medium", "Contract unpaused",
        "A contract resumed operation; verify the underlying incident was resolved.",
    ),
}


def derive_risk_signals(
    event: ChainEvent, *, stale_observation: bool = False
) -> tuple[RiskSignal, ...]:
    """Map a small, explicit event catalog to explainable, evidence-linked signals."""
    rule = _SIGNAL_RULES.get(event.event_name)
    if rule is None:
        return ()
    rule_id, severity, title, explanation = rule
    source = event.reference
    identity = json.dumps(
        {"rule_id": rule_id, "source": source},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    signal_id = sha256(identity).hexdigest()
    return (
        RiskSignal(
            signal_id=signal_id,
            rule_id=rule_id,
            title=title,
            severity=severity,
            explanation=explanation,
            source_event=source,
            stale_observation=stale_observation,
        ),
    )



def ingest_range(
    source: ReadOnlyEventSource,
    config: ChainWatchConfig,
    monitor: ChainIntelMonitor,
    start_block: int,
    end_block: int,
    *,
    now: int,
    max_blocks: int = 100,
) -> tuple[IngestResult, ...]:
    """Read a bounded, caller-selected block interval through an injected source."""
    _require_uint(start_block, "start_block")
    _require_uint(end_block, "end_block")
    _require_uint(max_blocks, "max_blocks")
    _require_uint(now, "now")
    if end_block < start_block:
        raise ValueError("end_block must be greater than or equal to start_block")
    if max_blocks == 0 or end_block - start_block + 1 > max_blocks:
        raise ValueError("requested block interval exceeds configured bound")

    results: list[IngestResult] = []
    for number in range(start_block, end_block + 1):
        batch = source.get_block(number)
        if not isinstance(batch, BlockBatch):
            raise TypeError("event source must return BlockBatch")
        if batch.header.number != number:
            raise ValueError("event source returned an unexpected block number")
        results.append(
            monitor.ingest_configured_block(
                config, batch.header, batch.events, now=now
            )
        )
    return tuple(results)
