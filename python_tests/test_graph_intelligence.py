import csv
import json

import pytest

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.graph_intelligence import (
    GraphInputError,
    GraphIntelligenceAdapter,
    _community_structure,
    _graph_features,
    _read_edge_list,
)


def write_edges(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["source", "target"])
        writer.writerows(rows)
    return path


def graph_manifest():
    return {
        "schema_version": "1.0",
        "assessment_id": "graph-intelligence-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local synthetic graph fixtures",
        },
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {"graph_intelligence": True},
    }


def test_graph_features_are_deterministic_and_count_weak_components():
    edges = [
        ("a", "b", 2),
        ("a", "c", 3),
        ("b", "c", 4),
        ("c", "a", 5),
        ("x", "y", 6),
    ]
    first = _graph_features(edges)
    second = _graph_features(edges)
    assert first == second
    features, components = first
    assert components == 2
    assert features["a"][1] == 2
    assert features["c"][0] == 2


def test_edge_parser_counts_duplicate_edges_and_self_loops(tmp_path):
    path = write_edges(tmp_path / "network.edges.csv", [
        ["alice", "bob"],
        ["alice", "bob"],
        ["carol", "carol"],
    ])
    edges, duplicates, self_loops = _read_edge_list(path)
    assert len(edges) == 3
    assert duplicates == 1
    assert self_loops == 1


def test_edge_parser_rejects_missing_required_columns(tmp_path):
    path = tmp_path / "invalid.edges.csv"
    path.write_text("from,to\na,b\n", encoding="utf-8")
    with pytest.raises(GraphInputError, match="source and target"):
        _read_edge_list(path)


def test_adapter_detects_hub_and_pseudonymizes_node_identifiers(tmp_path):
    rows = [[ "hub", f"leaf-{index}" ] for index in range(24)]
    for index in range(24):
        rows.append([f"leaf-{index}", f"peer-{index}"])
    write_edges(tmp_path / "network.edges.csv", rows)
    context = AdapterContext.from_manifest(graph_manifest(), tmp_path)
    result = GraphIntelligenceAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert result.execution_metadata["nodes_analyzed"] == "49"
    assert result.execution_metadata["edges_analyzed"] == "48"
    assert any(item.rule_id == "GRAPH-HIGH-DEGREE-ANOMALY" for item in result.findings)
    serialized = json.dumps([item.to_dict() for item in result.findings])
    assert '"hub"' not in serialized
    assert "sha256:" in serialized
    assert all(item.verification == "unverified" for item in result.findings)


def test_node_findings_have_distinct_stable_fingerprints(tmp_path):
    rows = [[ "hub-a", f"a-{index}" ] for index in range(20)]
    rows += [[ "hub-b", f"b-{index}" ] for index in range(18)]
    rows += [[ f"leaf-{index}", f"peer-{index}" ] for index in range(20)]
    path = write_edges(tmp_path / "two-hubs.edges.csv", rows)
    edges, duplicates, loops = _read_edge_list(path)
    from aegischain.graph_intelligence import analyze_graph

    findings = analyze_graph(path, tmp_path, edges, duplicates, loops)
    hub_findings = [item for item in findings if item.rule_id == "GRAPH-HIGH-DEGREE-ANOMALY"]
    assert len(hub_findings) >= 2
    assert len({item.fingerprint for item in hub_findings}) == len(hub_findings)


def test_adapter_skips_when_no_edge_list_exists(tmp_path):
    (tmp_path / "ordinary.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    context = AdapterContext.from_manifest(graph_manifest(), tmp_path)
    result = GraphIntelligenceAdapter().execute(context)
    assert result.status is AdapterStatus.SKIPPED


def test_adapter_reports_partial_for_malformed_edge_list(tmp_path):
    (tmp_path / "broken.edges.csv").write_text("source,target\n,missing\n", encoding="utf-8")
    context = AdapterContext.from_manifest(graph_manifest(), tmp_path)
    result = GraphIntelligenceAdapter().execute(context)
    assert result.status is AdapterStatus.PARTIAL
    assert any("malformed" in item for item in result.limitations)



def test_temporal_burst_detection_uses_utc_hourly_baseline_and_pseudonyms(tmp_path):
    from aegischain.graph_intelligence import _temporal_burst_findings

    path = tmp_path / "temporal.edges.csv"
    rows = ["source,target,timestamp"]
    for hour in (10, 11, 12):
        rows.append(f"hot,baseline-{hour},2026-12-28T{hour:02d}:10:00+00:00")
    for index in range(8):
        rows.append(f"hot,recent-{index},2026-12-28T13:15:00+00:00")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    findings = _temporal_burst_findings(path, tmp_path)
    bursts = [item for item in findings if item.rule_id == "GRAPH-TEMPORAL-ACTIVITY-BURST"]
    assert len(bursts) == 1
    assert "latest_hour_edge_count=8" in bursts[0].evidence[0]
    assert "node_sha256=" in bursts[0].evidence[0]
    assert "hot" not in json.dumps(bursts[0].to_dict())
    assert bursts[0].verification == "unverified"


def test_temporal_analysis_ignores_files_without_timestamp_column(tmp_path):
    from aegischain.graph_intelligence import _temporal_burst_findings

    path = write_edges(tmp_path / "static.edges.csv", [["a", "b"], ["b", "c"]])
    assert _temporal_burst_findings(path, tmp_path) == ()


def test_temporal_analysis_rejects_timezone_naive_timestamps(tmp_path):
    from aegischain.graph_intelligence import _temporal_burst_findings

    path = tmp_path / "naive.edges.csv"
    path.write_text(
        "source,target,timestamp\na,b,2026-12-28T13:15:00\n",
        encoding="utf-8",
    )
    with pytest.raises(GraphInputError, match="timezone"):
        _temporal_burst_findings(path, tmp_path)


def test_temporal_analysis_rejects_malformed_timestamps(tmp_path):
    from aegischain.graph_intelligence import _temporal_burst_findings

    path = tmp_path / "bad-time.edges.csv"
    path.write_text("source,target,timestamp\na,b,not-a-time\n", encoding="utf-8")
    with pytest.raises(GraphInputError, match="invalid ISO-8601"):
        _temporal_burst_findings(path, tmp_path)



def test_temporal_analysis_enforces_node_cardinality_limit(tmp_path, monkeypatch):
    import aegischain.graph_intelligence as graph_module

    path = tmp_path / "too-many-nodes.edges.csv"
    path.write_text(
        "source,target,timestamp\n"
        "node-a,node-b,2026-12-28T13:15:00+00:00\n"
        "node-c,node-d,2026-12-28T13:15:00+00:00\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(graph_module, "MAX_GRAPH_NODES", 3)
    with pytest.raises(GraphInputError, match="node limit"):
        graph_module._temporal_burst_findings(path, tmp_path)



def test_adapter_integrates_temporal_burst_findings(tmp_path):
    path = tmp_path / "activity.edges.csv"
    rows = ["source,target,timestamp"]
    for hour in (10, 11, 12):
        rows.append(f"hub,baseline-{hour},2026-12-28T{hour:02d}:10:00+00:00")
    for index in range(8):
        rows.append(f"hub,recent-{index},2026-12-28T13:15:00+00:00")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    context = AdapterContext.from_manifest(graph_manifest(), tmp_path)
    result = GraphIntelligenceAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert any(item.rule_id == "GRAPH-TEMPORAL-ACTIVITY-BURST" for item in result.findings)
    assert result.execution_metadata["temporal_analysis"] == "utc_hourly_robust_baseline"


def test_adapter_marks_partial_when_temporal_timestamps_are_invalid(tmp_path):
    path = tmp_path / "bad-temporal.edges.csv"
    path.write_text(
        "source,target,timestamp\nhub,peer,not-a-time\n",
        encoding="utf-8",
    )
    context = AdapterContext.from_manifest(graph_manifest(), tmp_path)
    result = GraphIntelligenceAdapter().execute(context)

    assert result.status is AdapterStatus.PARTIAL
    assert any("malformed" in item for item in result.limitations)


def test_edge_list_reader_rejects_symlinked_parent_when_workspace_is_supplied(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "linked.edges.csv").write_text("source,target\na,b\n", encoding="utf-8")
    (root / "alias").symlink_to(outside, target_is_directory=True)
    with pytest.raises(GraphInputError, match="cannot be read"):
        _read_edge_list(root / "alias" / "linked.edges.csv", workspace_root=root)


def test_edge_list_reader_rejects_symlinked_file_when_workspace_is_supplied(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.edges.csv"
    outside.write_text("source,target\na,b\n", encoding="utf-8")
    link = root / "linked.edges.csv"
    link.symlink_to(outside)
    with pytest.raises(GraphInputError, match="cannot be read"):
        _read_edge_list(link, workspace_root=root)



def test_neighborhood_overlap_detects_two_dense_communities_deterministically():
    edges = []
    for prefix in ("a", "b"):
        nodes = [f"{prefix}{index}" for index in range(3)]
        edges.extend((nodes[i], nodes[j], len(edges) + 2) for i in range(3) for j in range(i + 1, 3))
    edges.append(("a2", "b0", len(edges) + 2))

    first = _community_structure(edges)
    second = _community_structure(edges)
    assert first == second
    communities, modularity, merged_edges = first
    assert communities == 2
    assert modularity >= 0.25
    assert merged_edges == 4


def test_community_finding_is_informational_and_contains_no_raw_node_ids(tmp_path):
    rows = []
    for prefix in ("private-alpha", "private-beta"):
        nodes = [f"{prefix}-{index}" for index in range(3)]
        rows.extend([[nodes[i], nodes[j]] for i in range(3) for j in range(i + 1, 3)])
    rows.append(["private-alpha-2", "private-beta-0"])
    path = write_edges(tmp_path / "communities.edges.csv", rows)
    edges, duplicates, loops = _read_edge_list(path)
    from aegischain.graph_intelligence import analyze_graph

    findings = analyze_graph(path, tmp_path, edges, duplicates, loops)
    community = next(item for item in findings if item.rule_id == "GRAPH-COMMUNITY-STRUCTURE")
    serialized = json.dumps(community.to_dict())
    assert "private-alpha" not in serialized
    assert "private-beta" not in serialized
    assert community.severity == "informational"
    assert community.confidence == "low"
    assert community.verification == "unverified"
    assert "modularity=" in community.evidence[0]


def test_sparse_star_does_not_create_a_high_modularity_community_finding(tmp_path):
    rows = [["center", f"leaf-{index}"] for index in range(12)]
    path = write_edges(tmp_path / "star.edges.csv", rows)
    edges, duplicates, loops = _read_edge_list(path)
    from aegischain.graph_intelligence import analyze_graph

    findings = analyze_graph(path, tmp_path, edges, duplicates, loops)
    assert not any(item.rule_id == "GRAPH-COMMUNITY-STRUCTURE" for item in findings)


def test_articulation_points_detect_cut_vertex_but_not_cycle_nodes():
    from aegischain.graph_intelligence import _articulation_points

    edges = [
        ("a", "b", 2), ("b", "c", 3), ("c", "a", 4),
        ("c", "bridge", 5),
        ("x", "y", 6), ("y", "z", 7), ("z", "x", 8),
    ]
    assert _articulation_points(edges) == ("c",)


def test_articulation_points_handle_star_self_loops_and_disconnected_graphs():
    from aegischain.graph_intelligence import _articulation_points

    edges = [
        ("center", "a", 2), ("center", "b", 3), ("center", "c", 4),
        ("solo", "solo", 5),
        ("u", "v", 6), ("v", "w", 7), ("w", "u", 8),
    ]
    assert _articulation_points(edges) == ("center",)


def test_articulation_points_handle_long_paths_without_recursion():
    from aegischain.graph_intelligence import _articulation_points

    edges = [(f"node-{i}", f"node-{i + 1}", i + 2) for i in range(1500)]
    points = _articulation_points(edges)
    assert len(points) == 1499
    assert points[0] == "node-1"
    assert "node-1499" in points


def test_articulation_findings_are_pseudonymized_and_advisory(tmp_path):
    from aegischain.graph_intelligence import analyze_graph

    rows = [
        ["private-a", "private-b"], ["private-b", "private-c"],
        ["private-c", "private-a"], ["private-c", "private-bridge"],
        ["private-bridge", "private-d"], ["private-d", "private-e"],
        ["private-e", "private-bridge"],
    ]
    path = write_edges(tmp_path / "bridge.edges.csv", rows)
    edges, duplicates, loops = _read_edge_list(path)
    findings = analyze_graph(path, tmp_path, edges, duplicates, loops)
    bridge_findings = [item for item in findings if item.rule_id == "GRAPH-ARTICULATION-POINT"]

    assert len(bridge_findings) == 2
    serialized = json.dumps([item.to_dict() for item in bridge_findings])
    assert "private-" not in serialized
    assert all(item.severity == "informational" for item in bridge_findings)
    assert all(item.confidence == "low" for item in bridge_findings)
    assert all(item.verification == "unverified" for item in bridge_findings)
    assert all("weakly_undirected" in item.evidence[0] for item in bridge_findings)


def test_temporal_neighbor_churn_detects_new_counterparties_and_pseudonymizes(tmp_path):
    from aegischain.graph_intelligence import _temporal_neighbor_churn_findings

    path = tmp_path / "churn.edges.csv"
    rows = ["source,target,timestamp"]
    for hour in (10, 11, 12):
        for index in range(4):
            rows.append(
                f"hub,baseline-{index},2026-12-28T{hour:02d}:10:00+00:00"
            )
    for index in range(8):
        rows.append(f"hub,new-{index},2026-12-28T13:15:00+00:00")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    findings = _temporal_neighbor_churn_findings(path, tmp_path)
    churn = [item for item in findings if item.rule_id == "GRAPH-TEMPORAL-NEIGHBOR-CHURN"]
    assert len(churn) == 1
    assert "baseline_distinct_neighbors=4" in churn[0].evidence[0]
    assert "latest_distinct_neighbors=8" in churn[0].evidence[0]
    assert "novel_neighbor_ratio=1.0000" in churn[0].evidence[0]
    assert "hub" not in json.dumps(churn[0].to_dict())
    assert churn[0].severity == "medium"
    assert churn[0].confidence == "low"
    assert churn[0].verification == "unverified"


def test_temporal_neighbor_churn_ignores_stable_neighborhoods(tmp_path):
    from aegischain.graph_intelligence import _temporal_neighbor_churn_findings

    path = tmp_path / "stable.edges.csv"
    rows = ["source,target,timestamp"]
    for hour in (10, 11, 12, 13):
        for index in range(5):
            rows.append(f"hub,peer-{index},2026-12-28T{hour:02d}:10:00+00:00")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    findings = _temporal_neighbor_churn_findings(path, tmp_path)
    assert not any(item.rule_id == "GRAPH-TEMPORAL-NEIGHBOR-CHURN" for item in findings)


def test_temporal_neighbor_churn_requires_history_and_timezone_aware_timestamps(tmp_path):
    from aegischain.graph_intelligence import _temporal_neighbor_churn_findings

    path = tmp_path / "insufficient-history.edges.csv"
    rows = ["source,target,timestamp"]
    for index in range(8):
        rows.append(f"hub,new-{index},2026-12-28T13:15:00+00:00")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert _temporal_neighbor_churn_findings(path, tmp_path) == ()

    path.write_text(
        "source,target,timestamp\nhub,peer,2026-12-28T13:15:00\n",
        encoding="utf-8",
    )
    with pytest.raises(GraphInputError, match="timezone"):
        _temporal_neighbor_churn_findings(path, tmp_path)


def test_adapter_integrates_temporal_neighbor_churn_findings(tmp_path):
    path = tmp_path / "activity.edges.csv"
    rows = ["source,target,timestamp"]
    for hour in (10, 11, 12):
        for index in range(4):
            rows.append(f"hub,baseline-{index},2026-12-28T{hour:02d}:10:00+00:00")
    for index in range(8):
        rows.append(f"hub,new-{index},2026-12-28T13:15:00+00:00")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    context = AdapterContext.from_manifest(graph_manifest(), tmp_path)
    result = GraphIntelligenceAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert any(item.rule_id == "GRAPH-TEMPORAL-NEIGHBOR-CHURN" for item in result.findings)
