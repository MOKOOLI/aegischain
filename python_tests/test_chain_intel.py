import pytest

from aegischain.chain_intel import (
    BlockBatch,
    BlockHeader,
    ChainEvent,
    ChainIntelMonitor,
    ChainWatchConfig,
    derive_risk_signals,
    ingest_range,
)


def hx(byte):
    return "0x" + f"{byte:02x}" * 32


def address(byte="11"):
    return "0x" + byte * 20


def header(number, block_hash, parent_hash, *, timestamp=None, chain_id=1):
    return BlockHeader(
        chain_id=chain_id,
        number=number,
        block_hash=hx(block_hash),
        parent_hash=hx(parent_hash),
        timestamp=1_700_000_000 + number if timestamp is None else timestamp,
    )


def event(block, *, log_index=0, event_name="OwnershipTransferred", tx=0xA1):
    return ChainEvent(
        chain_id=block.chain_id,
        block_number=block.number,
        block_hash=block.block_hash,
        transaction_hash=hx(tx),
        transaction_index=0,
        log_index=log_index,
        contract_address=address(),
        topics=(hx(0xDD),),
        data="0x",
        event_name=event_name,
        decoder_version="fixture-decoder/1.0",
        attributes=(("actor", "0x" + "22" * 20),),
        observed_at=block.timestamp + 1,
    )


def test_ingests_event_and_emits_source_linked_ownership_signal():
    monitor = ChainIntelMonitor(finality_depth=2)
    block = header(100, 0x10, 0x09)
    result = monitor.ingest_block(block, [event(block)], now=block.timestamp + 2)

    assert result.accepted_events == 1
    assert result.duplicate_events == 0
    assert len(result.signals) == 1
    signal = result.signals[0]
    assert signal.rule_id == "CHAIN-OWNERSHIP-TRANSFER"
    assert signal.severity == "high"
    assert signal.source_event["chain_id"] == 1
    assert signal.source_event["block_hash"] == block.block_hash
    assert signal.source_event["decoder_version"] == "fixture-decoder/1.0"


def test_reingesting_same_block_is_idempotent():
    monitor = ChainIntelMonitor()
    block = header(1, 0x10, 0x00)
    monitor.ingest_block(block, [event(block)], now=block.timestamp + 1)

    duplicate = monitor.ingest_block(block, [event(block)], now=block.timestamp + 1)

    assert duplicate.accepted_events == 0
    assert duplicate.duplicate_events == 1
    assert len(monitor.canonical_events) == 1


def test_rejects_duplicate_log_identity_inside_one_batch():
    monitor = ChainIntelMonitor()
    block = header(1, 0x10, 0x00)

    with pytest.raises(ValueError, match="duplicate event identities"):
        monitor.ingest_block(
            block, [event(block), event(block)], now=block.timestamp + 1
        )


def test_finality_advances_only_after_configured_depth():
    monitor = ChainIntelMonitor(finality_depth=2)
    first = header(10, 0x10, 0x09)
    second = header(11, 0x11, 0x10)
    third = header(12, 0x12, 0x11)
    monitor.ingest_block(first, [event(first)], now=first.timestamp + 1)

    assert monitor.finalized_events == ()
    monitor.ingest_block(second, [], now=second.timestamp + 1)
    assert monitor.finalized_events == ()
    monitor.ingest_block(third, [], now=third.timestamp + 1)
    assert len(monitor.finalized_events) == 1


def test_known_parent_reorg_removes_orphaned_events_and_replaces_head():
    monitor = ChainIntelMonitor(finality_depth=0)
    genesis = header(1, 0x10, 0x00)
    old_block = header(2, 0x11, 0x10)
    replacement = header(2, 0x22, 0x10)
    monitor.ingest_block(genesis, [], now=genesis.timestamp + 1)
    monitor.ingest_block(
        old_block, [event(old_block, event_name="Upgraded")],
        now=old_block.timestamp + 1,
    )

    result = monitor.ingest_block(
        replacement, [event(replacement, event_name="Paused")],
        now=replacement.timestamp + 1,
    )

    assert result.reorged_blocks == (old_block.block_hash,)
    assert monitor.head == replacement
    assert len(monitor.canonical_events) == 1
    assert monitor.canonical_events[0].event_name == "Paused"


def test_rejects_unknown_parent_instead_of_guessing_canonicality():
    monitor = ChainIntelMonitor()
    first = header(1, 0x10, 0x00)
    monitor.ingest_block(first, [], now=first.timestamp + 1)
    orphan = header(2, 0x22, 0x21)

    with pytest.raises(ValueError, match="parent is unknown"):
        monitor.ingest_block(orphan, [], now=orphan.timestamp + 1)


def test_marks_old_observation_and_propagates_stale_flag_to_signal():
    monitor = ChainIntelMonitor(max_observation_age_seconds=30)
    old = header(5, 0x10, 0x09, timestamp=1_700_000_000)

    result = monitor.ingest_block(
        old, [event(old)], now=old.timestamp + 31
    )

    assert result.stale_observation is True
    assert result.signals[0].stale_observation is True


def test_rejects_event_whose_provenance_does_not_match_block():
    monitor = ChainIntelMonitor()
    block = header(1, 0x10, 0x00)
    wrong = event(block)
    wrong = ChainEvent(
        chain_id=wrong.chain_id,
        block_number=wrong.block_number,
        block_hash=hx(0x99),
        transaction_hash=wrong.transaction_hash,
        transaction_index=wrong.transaction_index,
        log_index=wrong.log_index,
        contract_address=wrong.contract_address,
        topics=wrong.topics,
        data=wrong.data,
        event_name=wrong.event_name,
        decoder_version=wrong.decoder_version,
    )

    with pytest.raises(ValueError, match="provenance"):
        monitor.ingest_block(block, [wrong], now=block.timestamp + 1)


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"block_hash": "0x1234"}, "block_hash"),
        ({"contract_address": "0x1234"}, "contract_address"),
        ({"topics": ("0x1234",)}, "topics"),
        ({"data": "0x0"}, "even-length hex"),
        ({"log_index": -1}, "non-negative integer"),
    ],
)
def test_rejects_malformed_event_fields(kwargs, message):
    block = header(1, 0x10, 0x00)
    values = {
        "chain_id": 1,
        "block_number": block.number,
        "block_hash": block.block_hash,
        "transaction_hash": hx(0xA1),
        "transaction_index": 0,
        "log_index": 0,
        "contract_address": address(),
        "topics": (hx(0xDD),),
        "data": "0x",
        "event_name": "OwnershipTransferred",
        "decoder_version": "fixture/1",
    }
    values.update(kwargs)
    with pytest.raises(ValueError, match=message):
        ChainEvent(**values)


def test_unknown_event_does_not_create_speculative_risk_signal():
    block = header(1, 0x10, 0x00)
    assert derive_risk_signals(event(block, event_name="Transfer")) == ()


def test_signal_identity_is_deterministic_for_same_event():
    block = header(1, 0x10, 0x00)
    first = derive_risk_signals(event(block))[0]
    second = derive_risk_signals(event(block))[0]
    assert first.signal_id == second.signal_id



def watch_config(*, contracts=None, finality_depth=2):
    return ChainWatchConfig(
        chain_id=1,
        chain_name="local-test-chain",
        contract_addresses=(address(),) if contracts is None else contracts,
        rpc_endpoint_env_var="AEGISCHAIN_TEST_RPC_URL",
        finality_depth=finality_depth,
    )


def test_configured_ingestion_enforces_chain_and_contract_allowlist():
    config = watch_config()
    monitor = ChainIntelMonitor(finality_depth=2)
    block = header(1, 0x10, 0x00)
    result = monitor.ingest_configured_block(
        config, block, [event(block)], now=block.timestamp + 1
    )
    assert result.accepted_events == 1

    wrong_chain = header(2, 0x11, 0x10, chain_id=2)
    with pytest.raises(ValueError, match="configured chain"):
        monitor.ingest_configured_block(
            config, wrong_chain, [], now=wrong_chain.timestamp + 1
        )

    outside = ChainEvent(
        chain_id=block.chain_id,
        block_number=2,
        block_hash=hx(0x11),
        transaction_hash=hx(0xA2),
        transaction_index=0,
        log_index=0,
        contract_address=address("33"),
        topics=(hx(0xDD),),
        data="0x",
        event_name="Upgraded",
        decoder_version="fixture/1",
    )
    with pytest.raises(PermissionError, match="outside the configured watchlist"):
        monitor.ingest_configured_block(
            config, header(2, 0x11, 0x10), [outside], now=1_700_000_003
        )


def test_watch_config_rejects_embedded_endpoint_and_duplicate_contracts():
    with pytest.raises(ValueError, match="environment variable name"):
        ChainWatchConfig(
            chain_id=1,
            chain_name="test",
            contract_addresses=(address(),),
            rpc_endpoint_env_var="https://user:password@example.invalid",
        )
    with pytest.raises(ValueError, match="must be unique"):
        watch_config(contracts=(address(), address("11")))


def test_ingest_range_uses_only_bounded_read_interface():
    first = header(1, 0x10, 0x00)
    second = header(2, 0x11, 0x10)
    class FixtureSource:
        def __init__(self):
            self.calls = []

        def get_block(self, number):
            self.calls.append(number)
            block = {1: first, 2: second}[number]
            return BlockBatch(block, (event(block),) if number == 1 else ())

    source = FixtureSource()
    monitor = ChainIntelMonitor(finality_depth=2)
    results = ingest_range(
        source, watch_config(), monitor, 1, 2,
        now=first.timestamp + 1, max_blocks=2,
    )

    assert source.calls == [1, 2]
    assert len(results) == 2
    assert len(monitor.canonical_events) == 1


def test_ingest_range_rejects_unbounded_request_before_provider_call():
    class NeverCalledSource:
        def get_block(self, number):
            raise AssertionError("provider must not be called for oversized range")

    with pytest.raises(ValueError, match="exceeds configured bound"):
        ingest_range(
            NeverCalledSource(), watch_config(), ChainIntelMonitor(finality_depth=2),
            1, 101, now=1_700_000_000, max_blocks=100,
        )



def test_rejects_block_timestamp_far_in_future():
    monitor = ChainIntelMonitor()
    future = header(1, 0x10, 0x00, timestamp=1_800_000_000)

    with pytest.raises(ValueError, match="too far in the future"):
        monitor.ingest_block(future, [], now=1_700_000_000)


def test_rejects_non_monotonic_child_timestamp():
    monitor = ChainIntelMonitor()
    first = header(1, 0x10, 0x00, timestamp=1_700_000_010)
    child = header(2, 0x11, 0x10, timestamp=1_700_000_009)
    monitor.ingest_block(first, [], now=first.timestamp)

    with pytest.raises(ValueError, match="must increase beyond its parent"):
        monitor.ingest_block(child, [], now=child.timestamp)


def test_risk_signal_reference_includes_decoded_event_name():
    block = header(1, 0x10, 0x00)
    signal = derive_risk_signals(event(block, event_name="Upgraded"))[0]

    assert signal.source_event["event_name"] == "Upgraded"
    assert signal.source_event["block_number"] == block.number



def test_repeated_block_can_accept_new_log_without_replaying_existing_logs():
    monitor = ChainIntelMonitor()
    block = header(1, 0x10, 0x00)
    first = event(block, log_index=0, event_name="OwnershipTransferred")
    later = event(block, log_index=1, event_name="Upgraded")

    initial = monitor.ingest_block(block, [first], now=block.timestamp + 1)
    repeated = monitor.ingest_block(
        block, [first, later], now=block.timestamp + 2
    )

    assert initial.accepted_events == 1
    assert repeated.accepted_events == 1
    assert repeated.duplicate_events == 1
    assert len(repeated.signals) == 1
    assert repeated.signals[0].rule_id == "CHAIN-IMPLEMENTATION-UPGRADED"
    assert len(monitor.canonical_events) == 2
