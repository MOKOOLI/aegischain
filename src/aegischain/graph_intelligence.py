"""Local graph analytics for blockchain, dependency, and service edge lists.

The adapter builds a bounded directed graph from explicitly scoped CSV files.
It computes deterministic structural features and optional Isolation Forest
scores. Raw node identifiers are represented by stable SHA-256 pseudonyms in
findings; all automated signals remain unverified.
"""
from __future__ import annotations

import csv
from datetime import datetime
import hashlib
import io
import math
from pathlib import Path
import statistics

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .data_intelligence import MAX_DATASET_BYTES, MAX_FINDINGS_PER_DATASET
from .finding import EvidenceLocation, Finding, stable_fingerprint
from .secure_io import SecureIOError, read_workspace_file

MAX_GRAPH_FILES = 20
MAX_GRAPH_EDGES = 25_000
MAX_GRAPH_NODES = 10_000
MAX_NODE_ID_CHARS = 256
PAGERANK_ITERATIONS = 30
PAGERANK_DAMPING = 0.85
COMMUNITY_OVERLAP_THRESHOLD = 0.5
COMMUNITY_MIN_MODULARITY = 0.25


class GraphInputError(ValueError):
    """An edge-list file is malformed or exceeds declared resource bounds."""


def _node_fingerprint(node: str) -> str:
    return hashlib.sha256(node.encode("utf-8")).hexdigest()[:16]


def _read_edge_list(
    path: Path, *, workspace_root: Path | None = None
) -> tuple[list[tuple[str, str, int]], int, int]:
    if workspace_root is None and (path.is_symlink() or not path.is_file()):
        raise GraphInputError("edge list is not a regular file")
    try:
        if workspace_root is None:
            if path.stat().st_size > MAX_DATASET_BYTES:
                raise GraphInputError("edge list exceeds byte limit")
            raw = path.read_bytes()
            if len(raw) > MAX_DATASET_BYTES:
                raise GraphInputError("edge list exceeds byte limit")
        else:
            raw = read_workspace_file(path, workspace_root, max_bytes=MAX_DATASET_BYTES)
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeError, SecureIOError):
        raise GraphInputError("edge list cannot be read as bounded UTF-8") from None

    edges: list[tuple[str, str, int]] = []
    seen: set[tuple[str, str]] = set()
    duplicates = 0
    self_loops = 0
    nodes: set[str] = set()
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if not reader.fieldnames or not {"source", "target"}.issubset(reader.fieldnames):
            raise GraphInputError("edge list requires source and target columns")
        if len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise GraphInputError("edge list has duplicate column names")
        for index, row in enumerate(reader):
            if index >= MAX_GRAPH_EDGES:
                raise GraphInputError("edge list exceeds edge limit")
            source = (row.get("source") or "").strip()
            target = (row.get("target") or "").strip()
            if not source or not target or len(source) > MAX_NODE_ID_CHARS or len(target) > MAX_NODE_ID_CHARS:
                raise GraphInputError("edge contains an empty or oversized node identifier")
            if any(ord(char) < 32 for char in source + target):
                raise GraphInputError("edge contains control characters")
            nodes.update((source, target))
            if len(nodes) > MAX_GRAPH_NODES:
                raise GraphInputError("graph exceeds node limit")
            if source == target:
                self_loops += 1
            key = (source, target)
            if key in seen:
                duplicates += 1
            else:
                seen.add(key)
            edges.append((source, target, index + 2))
    except csv.Error:
        raise GraphInputError("edge list CSV structure is malformed") from None
    if not edges:
        raise GraphInputError("edge list contains no edges")
    return edges, duplicates, self_loops


def _graph_features(
    edges: list[tuple[str, str, int]],
) -> tuple[dict[str, tuple[int, int, float]], int]:
    nodes = sorted({node for source, target, _ in edges for node in (source, target)})
    outgoing: dict[str, set[str]] = {node: set() for node in nodes}
    incoming: dict[str, set[str]] = {node: set() for node in nodes}
    for source, target, _ in edges:
        outgoing[source].add(target)
        incoming[target].add(source)

    count = len(nodes)
    ranks = {node: 1.0 / count for node in nodes}
    for _ in range(PAGERANK_ITERATIONS):
        dangling = sum(ranks[node] for node in nodes if not outgoing[node])
        updated = {
            node: (1.0 - PAGERANK_DAMPING) / count + PAGERANK_DAMPING * dangling / count
            for node in nodes
        }
        for source in nodes:
            neighbors = outgoing[source]
            if not neighbors:
                continue
            contribution = PAGERANK_DAMPING * ranks[source] / len(neighbors)
            for target in sorted(neighbors):
                updated[target] += contribution
        delta = sum(abs(updated[node] - ranks[node]) for node in nodes)
        ranks = updated
        if delta < 1e-12:
            break

    undirected: dict[str, set[str]] = {node: set() for node in nodes}
    for source, target, _ in edges:
        undirected[source].add(target)
        undirected[target].add(source)

    visited: set[str] = set()
    components = 0
    for start in nodes:
        if start in visited:
            continue
        components += 1
        stack = [start]
        visited.add(start)
        while stack:
            current = stack.pop()
            for neighbor in sorted(undirected[current]):
                if neighbor not in visited:
                    visited.add(neighbor)
                    stack.append(neighbor)

    features = {
        node: (len(incoming[node]), len(outgoing[node]), ranks[node])
        for node in nodes
    }
    return features, components



def _community_structure(
    edges: list[tuple[str, str, int]],
) -> tuple[int, float, int]:
    """Find dense local communities using deterministic neighborhood overlap.

    Edges are treated as undirected for this descriptive feature. Two endpoints
    are joined when their open neighborhoods have Jaccard similarity >= the
    fixed threshold. Modularity is computed for the resulting partition. This
    is intentionally conservative and is not a general-purpose graph clusterer.
    """
    nodes = sorted({node for source, target, _ in edges for node in (source, target)})
    adjacency: dict[str, set[str]] = {node: set() for node in nodes}
    for source, target, _ in edges:
        if source != target:
            adjacency[source].add(target)
            adjacency[target].add(source)

    parent = {node: node for node in nodes}

    def find(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    merged_edges = 0
    undirected_edges = [
        (source, target)
        for source in nodes
        for target in sorted(adjacency[source])
        if source < target
    ]
    for source, target in undirected_edges:
        common = len(adjacency[source] & adjacency[target])
        union_size = len(adjacency[source]) + len(adjacency[target]) - 2 - common
        if union_size <= 0 or common / union_size < COMMUNITY_OVERLAP_THRESHOLD:
            continue
        left, right = find(source), find(target)
        if left != right:
            parent[max(left, right)] = min(left, right)
            merged_edges += 1

    community_by_node = {node: find(node) for node in nodes}
    communities = sorted(set(community_by_node.values()))
    edge_count = len(undirected_edges)
    if edge_count == 0:
        return len(communities), 0.0, merged_edges

    degree_totals = {community: 0 for community in communities}
    internal_edges = {community: 0 for community in communities}
    for node in nodes:
        community = community_by_node[node]
        degree_totals[community] += len(adjacency[node])
        for neighbor in adjacency[node]:
            if node < neighbor and community_by_node[neighbor] == community:
                internal_edges[community] += 1

    modularity = sum(
        internal_edges[community] / edge_count
        - (degree_totals[community] / (2 * edge_count)) ** 2
        for community in communities
    )
    return len(communities), modularity, merged_edges

def _articulation_points(edges: list[tuple[str, str, int]]) -> tuple[str, ...]:
    """Return cut vertices in the weakly-undirected projection using iterative Tarjan DFS.

    Iteration avoids recursion-depth failures on long, bounded input paths.
    Parallel edges are collapsed by adjacency sets; self-loops do not affect cuts.
    """
    nodes = sorted({node for source, target, _ in edges for node in (source, target)})
    adjacency: dict[str, set[str]] = {node: set() for node in nodes}
    for source, target, _ in edges:
        if source != target:
            adjacency[source].add(target)
            adjacency[target].add(source)

    discovery: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    child_count: dict[str, int] = {node: 0 for node in nodes}
    points: set[str] = set()
    clock = 0

    for root in nodes:
        if root in discovery:
            continue
        parent[root] = None
        discovery[root] = low[root] = clock
        clock += 1
        stack = [(root, iter(sorted(adjacency[root])))]

        while stack:
            node, neighbors = stack[-1]
            try:
                neighbor = next(neighbors)
            except StopIteration:
                stack.pop()
                ancestor = parent[node]
                if ancestor is None:
                    if child_count[node] > 1:
                        points.add(node)
                else:
                    low[ancestor] = min(low[ancestor], low[node])
                    if parent[ancestor] is not None and low[node] >= discovery[ancestor]:
                        points.add(ancestor)
                continue

            if neighbor == node:
                continue
            if neighbor not in discovery:
                parent[neighbor] = node
                child_count[node] += 1
                discovery[neighbor] = low[neighbor] = clock
                clock += 1
                stack.append((neighbor, iter(sorted(adjacency[neighbor]))))
            elif neighbor != parent[node]:
                low[node] = min(low[node], discovery[neighbor])

    return tuple(sorted(points))

def _robust_feature_scores(values: list[float]) -> list[float]:
    median = statistics.median(values)
    deviations = [abs(value - median) for value in values]
    mad = statistics.median(deviations)
    if mad > 0:
        return [0.67448975 * (value - median) / mad for value in values]
    ordered = sorted(values)
    if len(ordered) >= 4:
        half = len(ordered) // 2
        q1 = statistics.median(ordered[:half])
        q3 = statistics.median(ordered[(len(ordered) + 1) // 2 :])
        iqr = q3 - q1
        if iqr > 0:
            return [(value - median) / (iqr / 1.349) for value in values]
    return [math.copysign(10.0, value - median) if value != median else 0.0 for value in values]


def _finding(
    *,
    path: str,
    row: int | None,
    node: str | None,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    evidence: str,
    remediation: str,
) -> Finding:
    node_hash = _node_fingerprint(node) if node is not None else None
    locations = (EvidenceLocation(
        source_file=path,
        start_line=row if row is not None else 1,
        end_line=row if row is not None else 1,
        element_type="graph_node" if node is not None else "edge_list",
        element_name=f"sha256:{node_hash}" if node_hash else None,
    ),)
    base_fingerprint = stable_fingerprint("graph_intelligence", rule_id, title, locations)
    fingerprint = (
        hashlib.sha256(f"{base_fingerprint}:{node_hash}".encode("utf-8")).hexdigest()
        if node_hash else base_fingerprint
    )
    return Finding(
        schema_version="1.0",
        fingerprint=fingerprint,
        analyzer="graph_intelligence",
        analyzer_version="0.1.0",
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        verification="unverified",
        locations=locations,
        evidence=(evidence,),
        remediation=remediation,
    )


def analyze_graph(
    path: Path,
    workspace_root: Path,
    edges: list[tuple[str, str, int]],
    duplicate_count: int,
    self_loop_count: int,
    model_tracker: set[str] | None = None,
    graph_metrics: tuple[dict[str, tuple[int, int, float]], int] | None = None,
) -> tuple[Finding, ...]:
    relative = path.resolve().relative_to(workspace_root.resolve()).as_posix()
    features, components = graph_metrics if graph_metrics is not None else _graph_features(edges)
    findings: list[Finding] = []

    if duplicate_count:
        findings.append(_finding(
            path=relative, row=None, node=None, rule_id="GRAPH-DUPLICATE-EDGES",
            title="Duplicate directed edges detected",
            description="Repeated source-target relationships may inflate graph statistics or indicate duplicate event ingestion.",
            severity="low", confidence="high",
            evidence=f"{duplicate_count} duplicate directed edges among {len(edges)} input rows; node identifiers omitted.",
            remediation="Confirm whether repeated edges represent distinct events or duplicated records; deduplicate using event identity when appropriate.",
        ))

    if self_loop_count:
        findings.append(_finding(
            path=relative, row=None, node=None, rule_id="GRAPH-SELF-LOOPS",
            title="Self-referential graph edges detected",
            description="One or more edges point from a node to itself; this may be valid in some domains but can distort graph interpretation.",
            severity="informational", confidence="high",
            evidence=f"{self_loop_count} self-loop edges detected; node identifiers omitted.",
            remediation="Review domain semantics and exclude or retain self-loops according to a documented graph model.",
        ))

    nodes = sorted(features)
    total_degrees = [features[node][0] + features[node][1] for node in nodes]
    if len(nodes) >= 8:
        degree_scores = _robust_feature_scores([math.log1p(value) for value in total_degrees])
        for index, score in enumerate(degree_scores):
            if score >= 3.5:
                node = nodes[index]
                in_degree, out_degree, rank = features[node]
                findings.append(_finding(
                    path=relative, row=None, node=node, rule_id="GRAPH-HIGH-DEGREE-ANOMALY",
                    title="Unusual graph connectivity",
                    description="A node has unusually high or low connectivity relative to this graph; hubs may be benign and require contextual interpretation.",
                    severity="medium", confidence="low",
                    evidence=f"node_sha256={_node_fingerprint(node)}; in_degree={in_degree}; out_degree={out_degree}; pagerank={rank:.6f}; robust_score={score:.3f}.",
                    remediation="Correlate the node with asset ownership, time windows, transaction context, and independent security evidence.",
                ))

    if len(nodes) >= 8:
        matrix = [
            [math.log1p(features[node][0]), math.log1p(features[node][1]), features[node][2]]
            for node in nodes
        ]
        labels: list[int] | None = None
        method = "robust_mad"
        try:
            from sklearn.ensemble import IsolationForest  # type: ignore[import-not-found]

            model = IsolationForest(
                n_estimators=100,
                contamination="auto",
                random_state=42,
                max_samples=min(256, len(matrix)),
                n_jobs=1,
            )
            labels = model.fit_predict(matrix).tolist()
            scores = (-model.score_samples(matrix)).tolist()
            method = "isolation_forest"
        except ImportError:
            labels = None
        except (ValueError, FloatingPointError):
            labels = None

        if labels is None:
            per_feature = [
                _robust_feature_scores([row[column] for row in matrix])
                for column in range(3)
            ]
            scores = [
                max(abs(per_feature[column][index]) for column in range(3))
                for index in range(len(nodes))
            ]
            labels = [-1 if score >= 3.5 else 1 for score in scores]

        if model_tracker is not None:
            model_tracker.add(method)
        for index, label in enumerate(labels):
            if label != -1:
                continue
            node = nodes[index]
            in_degree, out_degree, rank = features[node]
            findings.append(_finding(
                path=relative, row=None, node=node, rule_id="GRAPH-ML-STRUCTURAL-ANOMALY",
                title="Unusual graph structure",
                description="An unsupervised model marked this node's structural feature vector as unusual relative to the supplied graph; this is not evidence of malicious activity.",
                severity="medium", confidence="low",
                evidence=f"model={method}; node_sha256={_node_fingerprint(node)}; in_degree={in_degree}; out_degree={out_degree}; pagerank={rank:.6f}; anomaly_score={scores[index]:.6f}.",
                remediation="Review graph construction, entity resolution, domain context, and independent evidence before assigning risk.",
            ))

    if components > 1:
        findings.append(_finding(
            path=relative, row=None, node=None, rule_id="GRAPH-MULTIPLE-COMPONENTS",
            title="Multiple disconnected graph components",
            description="The edge list contains disconnected components; this may indicate separate legitimate sub-networks or incomplete ingestion.",
            severity="informational", confidence="high",
            evidence=f"{components} weakly connected components across {len(nodes)} nodes and {len(edges)} edges.",
            remediation="Confirm expected network boundaries and ingestion completeness before interpreting component separation as risk.",
        ))

    community_count, modularity, merged_edges = _community_structure(edges)
    if community_count > components and modularity >= COMMUNITY_MIN_MODULARITY:
        findings.append(_finding(
            path=relative,
            row=None,
            node=None,
            rule_id="GRAPH-COMMUNITY-STRUCTURE",
            title="Dense graph communities detected",
            description="Neighborhood-overlap clustering found multiple dense communities inside the supplied graph. This describes local topology only and does not establish malicious intent, ownership, or trust boundaries.",
            severity="informational",
            confidence="low",
            evidence=(
                f"communities={community_count}; weak_components={components}; "
                f"modularity={modularity:.4f}; merged_edges={merged_edges}; "
                f"method=deterministic_neighborhood_overlap; "
                f"jaccard_threshold={COMMUNITY_OVERLAP_THRESHOLD:.2f}."
            ),
            remediation="Validate entity resolution and expected network structure; review community boundaries with domain context before using them in risk decisions.",
        ))

    articulation_points = _articulation_points(edges)
    for node in articulation_points:
        findings.append(_finding(
            path=relative,
            row=None,
            node=node,
            rule_id="GRAPH-ARTICULATION-POINT",
            title="Potential graph bridge node",
            description="Removing this node disconnects part of the supplied weakly connected graph. This is a structural dependency signal, not evidence of malicious activity or a security vulnerability.",
            severity="informational",
            confidence="low",
            evidence=(
                f"node_sha256={_node_fingerprint(node)}; "
                f"articulation_points={len(articulation_points)}; "
                "method=iterative_tarjan; projection=weakly_undirected."
            ),
            remediation="Validate graph directionality, entity resolution, and expected topology; review critical dependencies and redundancy with domain owners before making resilience decisions.",
        ))

    return tuple(findings[:MAX_FINDINGS_PER_DATASET])



def _temporal_burst_findings(
    path: Path,
    workspace_root: Path | None = None,
) -> tuple[Finding, ...]:
    """Detect unusually active nodes in the latest UTC hour vs three prior hours.

    The detector is deliberately simple and interpretable. It requires an
    explicit ISO-8601 timestamp column with timezone information and at least
    three prior hourly buckets. It does not infer malicious intent.
    """
    relative = path.resolve().relative_to(workspace_root.resolve()).as_posix() if workspace_root is not None else path.name
    try:
        if workspace_root is None:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_DATASET_BYTES:
                raise GraphInputError("temporal edge list is not a bounded regular file")
            raw = path.read_bytes()
            if len(raw) > MAX_DATASET_BYTES:
                raise GraphInputError("temporal edge list exceeds byte limit")
        else:
            raw = read_workspace_file(path, workspace_root, max_bytes=MAX_DATASET_BYTES)
        content = raw.decode("utf-8-sig")
    except (OSError, UnicodeError, SecureIOError):
        raise GraphInputError("temporal edge list cannot be read") from None

    try:
        reader = csv.DictReader(io.StringIO(content, newline=""))
        if not reader.fieldnames or "timestamp" not in reader.fieldnames:
            return ()
        if not {"source", "target"}.issubset(reader.fieldnames):
            raise GraphInputError("temporal edge list requires source and target columns")
        counts: dict[str, dict[int, int]] = {}
        nodes_seen: set[str] = set()
        latest_bucket: int | None = None
        for index, row in enumerate(reader):
            if index >= MAX_GRAPH_EDGES:
                raise GraphInputError("temporal edge list exceeds edge limit")
            source = (row.get("source") or "").strip()
            target = (row.get("target") or "").strip()
            stamp = (row.get("timestamp") or "").strip()
            if not source or not target or len(source) > MAX_NODE_ID_CHARS or len(target) > MAX_NODE_ID_CHARS:
                raise GraphInputError("temporal edge contains invalid node identifier")
            try:
                parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            except ValueError:
                raise GraphInputError("temporal edge has invalid ISO-8601 timestamp") from None
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise GraphInputError("temporal edge timestamp must include timezone")
            bucket = int(parsed.timestamp()) // 3600
            latest_bucket = bucket if latest_bucket is None else max(latest_bucket, bucket)
            nodes_seen.update((source, target))
            if len(nodes_seen) > MAX_GRAPH_NODES:
                raise GraphInputError("temporal graph exceeds node limit")
            for node in (source, target):
                counts.setdefault(node, {})
                counts[node][bucket] = counts[node].get(bucket, 0) + 1
        if latest_bucket is None:
            raise GraphInputError("temporal edge list contains no events")
    except csv.Error:
        raise GraphInputError("temporal edge list CSV structure is malformed") from None

    findings: list[Finding] = []
    baseline_buckets = [latest_bucket - offset for offset in (3, 2, 1)]
    for node in sorted(counts):
        history = counts[node]
        baseline = [history.get(bucket, 0) for bucket in baseline_buckets]
        current = history.get(latest_bucket, 0)
        median = statistics.median(baseline)
        mad = statistics.median(abs(value - median) for value in baseline)
        threshold = max(5.0, median + 3.0 * max(mad, 1.0))
        if current < threshold:
            continue
        findings.append(_finding(
            path=relative,
            row=None,
            node=node,
            rule_id="GRAPH-TEMPORAL-ACTIVITY-BURST",
            title="Unusual recent graph activity burst",
            description="A node has substantially more edge activity in the latest UTC hour than in the three preceding hourly buckets. This is a temporal anomaly signal, not proof of abuse.",
            severity="medium",
            confidence="low",
            evidence=(
                f"node_sha256={_node_fingerprint(node)}; latest_hour_edge_count={current}; "
                f"previous_hourly_counts={baseline}; robust_threshold={threshold:.2f}; "
                "window=UTC hourly buckets."
            ),
            remediation="Validate event ingestion, compare with known operating schedules, and correlate with independent transaction, identity, and authorization evidence.",
        ))
        if len(findings) >= MAX_FINDINGS_PER_DATASET:
            break
    return tuple(findings)


def _temporal_neighbor_churn_findings(
    path: Path,
    workspace_root: Path | None = None,
) -> tuple[Finding, ...]:
    """Detect abrupt changes in a node's distinct neighbors across UTC hourly buckets.

    A finding requires a non-empty historical neighborhood, at least five
    distinct neighbors in the latest bucket, and at least 80% novel neighbors.
    This is a descriptive topology-change signal, not a maliciousness verdict.
    """
    relative = path.resolve().relative_to(workspace_root.resolve()).as_posix() if workspace_root is not None else path.name
    try:
        if workspace_root is None:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_DATASET_BYTES:
                raise GraphInputError("temporal edge list is not a bounded regular file")
            raw = path.read_bytes()
            if len(raw) > MAX_DATASET_BYTES:
                raise GraphInputError("temporal edge list exceeds byte limit")
        else:
            raw = read_workspace_file(path, workspace_root, max_bytes=MAX_DATASET_BYTES)
        content = raw.decode("utf-8-sig")
    except (OSError, UnicodeError, SecureIOError):
        raise GraphInputError("temporal edge list cannot be read") from None

    try:
        reader = csv.DictReader(io.StringIO(content, newline=""))
        if not reader.fieldnames or "timestamp" not in reader.fieldnames:
            return ()
        if not {"source", "target"}.issubset(reader.fieldnames):
            raise GraphInputError("temporal edge list requires source and target columns")
        neighbors: dict[str, dict[int, set[str]]] = {}
        latest_bucket: int | None = None
        nodes_seen: set[str] = set()
        for index, row in enumerate(reader):
            if index >= MAX_GRAPH_EDGES:
                raise GraphInputError("temporal edge list exceeds edge limit")
            source = (row.get("source") or "").strip()
            target = (row.get("target") or "").strip()
            stamp = (row.get("timestamp") or "").strip()
            if not source or not target or len(source) > MAX_NODE_ID_CHARS or len(target) > MAX_NODE_ID_CHARS:
                raise GraphInputError("temporal edge contains invalid node identifier")
            if any(ord(char) < 32 for char in source + target):
                raise GraphInputError("temporal edge contains control characters")
            try:
                parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            except ValueError:
                raise GraphInputError("temporal edge has invalid ISO-8601 timestamp") from None
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise GraphInputError("temporal edge timestamp must include timezone")
            bucket = int(parsed.timestamp()) // 3600
            latest_bucket = bucket if latest_bucket is None else max(latest_bucket, bucket)
            nodes_seen.update((source, target))
            if len(nodes_seen) > MAX_GRAPH_NODES:
                raise GraphInputError("temporal graph exceeds node limit")
            neighbors.setdefault(source, {}).setdefault(bucket, set()).add(target)
            neighbors.setdefault(target, {}).setdefault(bucket, set()).add(source)
        if latest_bucket is None:
            raise GraphInputError("temporal edge list contains no events")
    except csv.Error:
        raise GraphInputError("temporal edge list CSV structure is malformed") from None

    findings: list[Finding] = []
    baseline_buckets = (latest_bucket - 3, latest_bucket - 2, latest_bucket - 1)
    for node in sorted(neighbors):
        history = neighbors[node]
        baseline_neighbors: set[str] = set()
        for bucket in baseline_buckets:
            baseline_neighbors.update(history.get(bucket, set()))
        current_neighbors = history.get(latest_bucket, set())
        if len(baseline_neighbors) < 3 or len(current_neighbors) < 5:
            continue
        new_neighbors = current_neighbors - baseline_neighbors
        novelty_ratio = len(new_neighbors) / len(current_neighbors)
        if novelty_ratio < 0.80:
            continue
        findings.append(_finding(
            path=relative,
            row=None,
            node=node,
            rule_id="GRAPH-TEMPORAL-NEIGHBOR-CHURN",
            title="Abrupt change in graph neighborhood",
            description="The node's distinct neighbors in the latest UTC hour differ substantially from its union of neighbors in the three preceding hourly buckets. This is a topology-change signal, not evidence of malicious activity.",
            severity="medium",
            confidence="low",
            evidence=(
                f"node_sha256={_node_fingerprint(node)}; "
                f"baseline_distinct_neighbors={len(baseline_neighbors)}; "
                f"latest_distinct_neighbors={len(current_neighbors)}; "
                f"new_neighbors={len(new_neighbors)}; "
                f"novel_neighbor_ratio={novelty_ratio:.4f}; "
                "window=latest_UTC_hour_vs_previous_3_hours."
            ),
            remediation="Validate event completeness, entity resolution, planned migrations, routing changes, and expected counterparties; correlate with independent authorization and transaction evidence.",
        ))
        if len(findings) >= MAX_FINDINGS_PER_DATASET:
            break
    return tuple(findings)


class GraphIntelligenceAdapter(SecurityAdapter):
    """Read-only directed graph analytics for explicitly scoped local edge lists."""

    name = "graph-intelligence"
    version = "0.1.0"
    domain = "graph_intelligence"
    supported_target_kinds = frozenset({"repository", "source", "config", "artifact"})

    def analyze(self, context: AdapterContext) -> AdapterResult:
        candidates: set[Path] = set()
        for target in context.target_paths:
            if target.is_file() and target.suffix.lower() == ".csv":
                candidates.add(target)
            elif target.is_dir():
                for path in target.rglob("*.edges.csv"):
                    if path.is_symlink():
                        continue
                    try:
                        resolved = path.resolve(strict=True)
                    except (OSError, RuntimeError):
                        continue
                    if resolved.is_relative_to(context.workspace_root):
                        candidates.add(resolved)
                    if len(candidates) >= MAX_GRAPH_FILES + 1:
                        break

        findings: list[Finding] = []
        failures = 0
        nodes_analyzed = 0
        edges_analyzed = 0
        components_analyzed = 0
        models: set[str] = set()
        for path in sorted(candidates)[:MAX_GRAPH_FILES]:
            try:
                edges, duplicates, self_loops = _read_edge_list(path, workspace_root=context.workspace_root)
                features, components = _graph_features(edges)
                nodes_analyzed += len(features)
                edges_analyzed += len(edges)
                components_analyzed += components
                findings.extend(analyze_graph(
                    path, context.workspace_root, edges, duplicates, self_loops, models,
                    graph_metrics=(features, components),
                ))
                findings.extend(_temporal_burst_findings(path, context.workspace_root))
                findings.extend(_temporal_neighbor_churn_findings(path, context.workspace_root))
            except GraphInputError:
                failures += 1

        status = (
            AdapterStatus.SKIPPED if not candidates
            else AdapterStatus.PARTIAL if failures or len(candidates) > MAX_GRAPH_FILES
            else AdapterStatus.COMPLETED
        )
        limitations = [
            "CSV edge lists only; no live RPC, blockchain provider, network capture, database, or graph database connection.",
            "Graph metrics describe the supplied edge list and cannot establish entity identity, transaction intent, or malicious behavior.",
            "Isolation Forest is optional and uses the same pinned scikit-learn extra as the data-intelligence adapter; a robust MAD baseline is used otherwise.",
            "Temporal burst and neighbor-churn analyses are bounded UTC-hourly heuristics, not trained temporal models; community detection, graph neural networks, supervised labels, and automated blocking are not implemented.",
            "Node identifiers are pseudonymized in findings; the original edge list remains local and is not modified.",
            "All findings are unverified and require domain review.",
        ]
        if failures:
            limitations.append(f"{failures} edge-list file(s) were malformed or exceeded parser bounds; coverage is partial.")
        if not candidates:
            limitations.append("No eligible edge-list CSV files were found; directory discovery currently selects files ending in .edges.csv.")
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=status,
            findings=tuple(findings),
            limitations=tuple(limitations),
            execution_metadata={
                "mode": "local_graph_analytics",
                "network": "disabled",
                "datasets_considered": str(min(len(candidates), MAX_GRAPH_FILES)),
                "nodes_analyzed": str(nodes_analyzed),
                "edges_analyzed": str(edges_analyzed),
                "components_analyzed": str(components_analyzed),
                "graph_model": ",".join(sorted(models)) if models else "not_run",
                "temporal_analysis": "utc_hourly_robust_baseline",
            },
        )
