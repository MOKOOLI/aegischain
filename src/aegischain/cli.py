"""AegisChain command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys

from .manifest import load_manifest


def main() -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="AegisChain local security assessment tools")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate-manifest", help="validate authorization and local assessment scope")
    validate.add_argument("--manifest", required=True, help="path to a JSON assessment manifest")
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
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
