# Graph Intelligence

## Purpose

Graph Intelligence connects the blockchain, data-science, software-supply-chain, and infrastructure domains through a common graph representation. A directed edge list can represent wallet interactions, contract calls, package dependencies, service dependencies, or agent/tool relationships.

## Implemented capabilities

- Bounded local CSV edge-list ingestion using \`source,target\` columns.
- Directed in-degree and out-degree features.
- Deterministic PageRank with fixed iteration and damping settings.
- Weakly connected component analysis.
- Duplicate-edge and self-loop signals.
- Robust degree outlier scoring.
- Optional local scikit-learn Isolation Forest over node structural features.
- SHA-256 pseudonyms for node identifiers in findings.
- Unified assessment and SARIF-compatible finding output.

## Example

\`\`\`bash
python -m pip install -e ".[dev,ml]"
aegis validate-manifest --manifest examples/local-graph-assessment.json
aegis run-assessment --manifest examples/local-graph-assessment.json --workspace-root . --output-dir build/graph-report
\`\`\`

The example edge list is synthetic and located at \`examples/datasets/synthetic-network.edges.csv\`. Directory discovery currently selects files ending in \`.edges.csv\`.

## Interpretation and limitations

- A graph is only as reliable as its entity resolution and edge-ingestion process.
- High centrality or unusual degree does not establish malicious intent; exchanges, routers, gateways, and shared services can be legitimate hubs.
- PageRank and component counts describe the supplied snapshot, not consensus truth or temporal causality.
- The current implementation does not connect to public blockchain RPC endpoints, graph databases, network captures, or production telemetry.
- No graph neural network, community detection, temporal graph learning, supervised classifier, or automatic blocking is implemented.
- Node identifiers are pseudonymized in findings; the original CSV remains local.
- All findings remain unverified and require human/domain review.

## Planned extensions

1. Temporal graph windows and transaction burst features.
2. Community detection and bridge-node analysis.
3. Cross-domain graph joins for contracts, dependencies, cloud services, and AI tools.
4. Graph neural network research with explainability and leakage-resistant evaluation.
5. Reorg-aware graph provenance for blockchain event datasets.
