"""AegisChain command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys

from .manifest import load_manifest
from .report import write_report


def main() -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="AegisChain local security assessment tools")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate-manifest", help="validate authorization and local assessment scope")
    validate.add_argument("--manifest", required=True, help="path to a JSON assessment manifest")
    render = commands.add_parser("render-report", help="render normalized findings into JSON, Markdown, and SARIF")
    render.add_argument("--manifest", required=True, help="validated assessment manifest")
    render.add_argument("--findings", required=True, help="JSON array of normalized findings")
    render.add_argument("--output-dir", required=True, help="local output directory")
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
