# Graph Intelligence

## Purpose

Graph Intelligence connects blockchain, data-science, software-supply-chain, and infrastructure domains through a common graph representation. A directed edge list can represent wallet interactions, contract calls, package dependencies, service dependencies, or agent/tool relationships.

## Implemented capabilities

- Bounded local CSV edge-list ingestion using `source,target` columns.
- Directed in-degree and out-degree features.
- Deterministic PageRank with fixed iteration and damping settings.
- Weakly connected component analysis.
- Deterministic neighborhood-overlap community detection with a modularity gate; communities are descriptive topology, not trust or risk labels.
- Iterative Tarjan articulation-point analysis on the weakly-undirected projection, with pseudonymized advisory findings.
- Duplicate-edge and self-loop signals.
- Robust degree outlier scoring.
- Optional local scikit-learn Isolation Forest over node structural features.
- UTC hourly temporal activity-burst detection when an ISO-8601 `timestamp` column is present.
- UTC hourly neighborhood-churn detection comparing the latest distinct counterparties with the previous three hourly buckets; requires a minimum historical and current neighborhood.
- SHA-256 pseudonyms for node identifiers in findings.
- Unified assessment and SARIF-compatible finding output.

## Example: static graph

```bash
python -m pip install -e ".[dev,ml]"
aegis validate-manifest --manifest examples/local-graph-assessment.json
aegis run-assessment --manifest examples/local-graph-assessment.json --workspace-root . --output-dir build/graph-report
```

## Example: temporal graph

```bash
aegis validate-manifest --manifest examples/local-temporal-graph-assessment.json
aegis run-assessment --manifest examples/local-temporal-graph-assessment.json --workspace-root . --output-dir build/temporal-graph-report
```

The temporal fixture is synthetic and located at `examples/datasets/synthetic-temporal-network.edges.csv`. Its timestamp column must contain ISO-8601 timestamps with explicit timezone offsets. The detector compares the latest UTC hourly bucket with the three preceding hourly buckets and requires a minimum burst threshold. It is an interpretable baseline, not a trained temporal model.

## Interpretation and limitations

- A graph is only as reliable as its entity resolution and edge-ingestion process.
- High centrality or unusual degree does not establish malicious intent; exchanges, routers, gateways, and shared services can be legitimate hubs.
- PageRank and component counts describe the supplied snapshot, not consensus truth or temporal causality.
- Temporal bursts can reflect scheduled jobs, ingestion artifacts, or legitimate operational changes.
- Neighborhood churn can reflect migrations, routing changes, entity-resolution changes, or incomplete ingestion; the current detector is a bounded heuristic, not a temporal graph model.
- The current implementation does not connect to public blockchain RPC endpoints, graph databases, network captures, or production telemetry.
- No graph neural network, supervised classifier, or automatic blocking is implemented. Bridge-node detection is a structural cut-vertex heuristic on a weakly-undirected projection; it does not prove a single point of operational failure. Community detection is a conservative local neighborhood-overlap heuristic, not a general-purpose clustering algorithm.
- Node identifiers are pseudonymized in findings; the original CSV remains local.
- All findings are unverified and require human/domain review.

## Planned extensions

1. Richer temporal graph windows with multi-window baselines and change-point analysis.
2. Cross-domain joins for chain, dependency, service, and agent graphs.
3. Graph neural network research with explainability and leakage-resistant evaluation.
4. Reorg-aware graph provenance for blockchain event datasets.
