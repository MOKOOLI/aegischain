"""AegisChain command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys

from .manifest import load_manifest
from .report import write_report
from .execution import run_assessment, write_assessment_result
from .data_intelligence import DataIntelligenceAdapter
from .graph_intelligence import GraphIntelligenceAdapter
from .model_evaluation_adapter import ModelEvaluationAdapter
from .model_robustness_adapter import ModelRobustnessAdapter


def main() -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="AegisChain local security assessment tools")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate-manifest", help="validate authorization and local assessment scope")
    validate.add_argument("--manifest", required=True, help="path to a JSON assessment manifest")
    render = commands.add_parser("render-report", help="render normalized findings into JSON, Markdown, and SARIF")
    render.add_argument("--manifest", required=True, help="validated assessment manifest")
    render.add_argument("--findings", required=True, help="JSON array of normalized findings")
    render.add_argument("--output-dir", required=True, help="local output directory")
    run = commands.add_parser(
        "run-assessment",
        help="execute available local read-only adapters and write a unified report",
    )
    run.add_argument("--manifest", required=True, help="explicitly authorized assessment manifest")
    run.add_argument("--workspace-root", default=".", help="root directory containing declared local targets")
    run.add_argument("--output-dir", required=True, help="local output directory for JSON, Markdown, SARIF, and provenance")\n    run.add_argument("--source-commit", help="optional full Git commit SHA to bind into the evidence manifest")
    args = parser.parse_args()

    if args.command == "validate-manifest":
        try:
            manifest = load_manifest(args.manifest)
        except ValueError as exc:
            print(f"invalid manifest: {exc}", file=sys.stderr)
            return 2
        enabled = sorted(name for name, value in manifest["modules"].items() if value)
        print(json.dumps({
            "assessment_id": manifest["assessment_id"],
            "authorization": "explicit",
            "targets": len(manifest["targets"]),
            "enabled_modules": enabled,
            "execution": "not_started",
            "coverage": "configuration_only",
        }, sort_keys=True, indent=2))
        return 0

    if args.command == "run-assessment":
        try:
            manifest = load_manifest(args.manifest)
            result = run_assessment(
                manifest,
                args.workspace_root,
                [DataIntelligenceAdapter(), GraphIntelligenceAdapter(), ModelEvaluationAdapter(), ModelRobustnessAdapter()],
            )
            paths = write_assessment_result(\n                result, args.output_dir, evidence_root=args.workspace_root, source_commit=args.source_commit\n            )
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"assessment failed: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({
            "assessment_id": result.assessment_id,
            "execution_status": result.execution_status,
            "coverage": dict(sorted(result.coverage.items())),
            "finding_count": len(result.findings),
            "outputs": paths,
        }, sort_keys=True, indent=2))
        return 0

    if args.command == "render-report":
        try:
            paths = write_report(args.manifest, args.findings, args.output_dir)
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"report generation failed: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(paths, sort_keys=True, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
