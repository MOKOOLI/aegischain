"""AegisChain command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import stat

from .manifest import load_manifest
from .report import write_report
from .execution import run_assessment, write_assessment_result
from .data_intelligence import DataIntelligenceAdapter
from .graph_intelligence import GraphIntelligenceAdapter
from .model_evaluation_adapter import ModelEvaluationAdapter
from .model_robustness_adapter import ModelRobustnessAdapter
from .api_security import APISecurityAdapter
from .appsec import LocalAppSecAdapter
from .ci_security import CICDSecurityAdapter
from .crypto_inventory import CryptoInventoryAdapter
from .sandboxed_adapters import (
    data_intelligence_sandbox_adapter,
    graph_intelligence_sandbox_adapter,
    model_evaluation_sandbox_adapter,
    model_robustness_sandbox_adapter,
)
from .evidence_provenance import verify_evidence_manifest
from .secure_io import read_regular_file_nofollow, write_regular_file_exclusive_nofollow
from .chain_integrity import ChainSnapshotError, audit_chain_snapshot
from .sandbox import SandboxError, SandboxPolicy, run_sandboxed


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def main() -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="AegisChain local security assessment tools")
    commands = parser.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser("sandbox-doctor", help="verify local Bubblewrap namespace, network, and read-only workspace isolation")
    doctor.add_argument("--sandbox-python", required=True, help="absolute Python executable visible inside the sandbox")
    doctor.add_argument("--sandbox-runtime-root", action="append", required=True, help="read-only runtime directory; repeat for each required non-overlapping root")
    doctor.add_argument("--sandbox-bwrap", help="optional absolute bubblewrap executable path")
    chain = commands.add_parser("audit-chain-snapshot", help="audit a local block-header snapshot without network access")
    chain.add_argument("--input", required=True, help="path to a local JSON snapshot")
    sign_evidence = commands.add_parser("sign-evidence", help="sign a verified evidence manifest with an Ed25519 private key")
    sign_evidence.add_argument("--manifest", required=True, help="path to evidence-manifest.json")
    sign_evidence.add_argument("--private-key", required=True, help="unencrypted PEM Ed25519 private key; file must not be group/world accessible")
    sign_evidence.add_argument("--signature-output", required=True, help="new detached signature output path; existing files are never overwritten")
    sign_evidence.add_argument("--workspace-root", help="optional root used to rehash evidence artifacts before signing")
    verify_signature = commands.add_parser("verify-evidence-signature", help="verify manifest integrity and its detached Ed25519 signature")
    verify_signature.add_argument("--manifest", required=True, help="path to evidence-manifest.json")
    verify_signature.add_argument("--signature", required=True, help="detached signature JSON")
    verify_signature.add_argument("--public-key", required=True, help="trusted PEM Ed25519 public key")
    verify_signature.add_argument("--workspace-root", help="optional root used to rehash evidence artifacts")
    verify_trusted = commands.add_parser("verify-evidence-trusted", help="verify evidence signature against an independently provisioned trusted-key registry")
    verify_trusted.add_argument("--manifest", required=True, help="path to evidence-manifest.json")
    verify_trusted.add_argument("--signature", required=True, help="detached signature JSON")
    verify_trusted.add_argument("--public-key", required=True, help="PEM Ed25519 public key")
    verify_trusted.add_argument("--trusted-keys", required=True, help="trusted registry provisioned through an independent trusted channel")
    verify_trusted.add_argument("--minimum-registry-version", type=int, required=True, help="minimum registry version retained independently to prevent rollback")
    verify_trusted.add_argument("--expected-registry-digest", help="optional pinned lowercase SHA-256 digest of the normalized trusted registry")
    verify_trusted.add_argument("--workspace-root", help="optional root used to rehash evidence artifacts")
    verify = commands.add_parser("verify-evidence", help="verify the linked integrity chain in an evidence manifest")
    verify.add_argument("--manifest", required=True, help="path to evidence-manifest.json")
    verify.add_argument("--workspace-root", default=".", help="root used to resolve and verify every hashed evidence artifact")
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
    run.add_argument("--output-dir", required=True, help="local output directory for JSON, Markdown, SARIF, and provenance")
    run.add_argument("--source-commit", help="optional full Git commit SHA to bind into the evidence manifest")
    run.add_argument("--sandbox-data-intelligence", action="store_true", help="run data-intelligence in the Linux bubblewrap sandbox; no in-process fallback")
    run.add_argument("--sandbox-graph-intelligence", action="store_true", help="run graph-intelligence in the Linux bubblewrap sandbox; no in-process fallback")
    run.add_argument("--sandbox-model-evaluation", action="store_true", help="run model-evaluation in the Linux bubblewrap sandbox; no in-process fallback")
    run.add_argument("--sandbox-model-robustness", action="store_true", help="run model-robustness in the Linux bubblewrap sandbox; no in-process fallback")
    run.add_argument("--sandbox-all", action="store_true", help="run all four built-in specialist adapters through Bubblewrap; no in-process fallback for these specialists")
    run.add_argument("--sandbox-python", help="absolute Python executable visible inside the sandbox")
    run.add_argument("--sandbox-package-root", help="absolute directory containing the installed aegischain package")
    run.add_argument("--sandbox-runtime-root", action="append", default=[], help="read-only runtime directory; repeat for each required non-overlapping root")
    run.add_argument("--sandbox-bwrap", help="optional absolute bubblewrap executable path")
    args = parser.parse_args()

    if args.command == "sandbox-doctor":
        probe = (
            "import json\n"
            "import pathlib\n"
            "import socket\n"
            "p=pathlib.Path('/workspace/.aegis-sandbox-write-probe')\n"
            "writable=False\n"
            "try:\n"
            "    p.write_text('probe')\n"
            "    writable=True\n"
            "    p.unlink()\n"
            "except OSError:\n"
            "    pass\n"
            "print(json.dumps({'interfaces': sorted({name for _, name in socket.if_nameindex()}), "
            "'workspace_read_only': not writable}, sort_keys=True))\n"
        )
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-sandbox-doctor-") as workspace:
                execution = run_sandboxed(
                    (args.sandbox_python, "-c", probe),
                    workspace_root=workspace,
                    runtime_roots=args.sandbox_runtime_root,
                    policy=SandboxPolicy(timeout_seconds=8, cpu_seconds=4),
                    bwrap_path=args.sandbox_bwrap,
                )
            if execution.returncode != 0 or execution.timed_out or execution.output_limited:
                raise SandboxError("sandbox preflight process did not complete safely")
            observed = json.loads(execution.stdout)
            interfaces = observed.get("interfaces")
            isolated = (
                isinstance(interfaces, list)
                and interfaces == ["lo"]
                and observed.get("workspace_read_only") is True
            )
            if not isolated:
                print(json.dumps({
                    "sandbox_status": "unsafe",
                    "network_isolated": False,
                    "workspace_read_only": observed.get("workspace_read_only") is True,
                }, sort_keys=True))
                return 2
            print(json.dumps({
                "sandbox_status": "available",
                "network_isolated": True,
                "workspace_read_only": True,
                "interfaces": interfaces,
            }, sort_keys=True))
            return 0
        except (OSError, ValueError, SandboxError, json.JSONDecodeError, TypeError):
            print(json.dumps({
                "sandbox_status": "unavailable",
                "network_isolated": False,
                "workspace_read_only": False,
                "error": "sandbox preflight could not establish the requested isolation",
            }, sort_keys=True))
            return 2

    if args.command == "audit-chain-snapshot":
        try:
            raw = read_regular_file_nofollow(args.input, max_bytes=5_000_000)
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object)
            if not isinstance(payload, dict):
                raise ValueError("snapshot must be a JSON object")
            allowed = {"chain_id", "headers", "required_confirmations", "provider_label", "previous_chain_id", "previous_headers"}
            if set(payload).difference(allowed) or not {"chain_id", "headers"}.issubset(payload):
                raise ValueError("snapshot fields do not match the schema")
            result = audit_chain_snapshot(**payload)
            print(json.dumps(result, sort_keys=True, ensure_ascii=False))
            if result["snapshot_status"] == "consistent":
                return 0
            if result["snapshot_status"] in {"partial", "reorg_detected"}:
                return 1
            return 2
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError, RecursionError, ChainSnapshotError):
            print(json.dumps({"snapshot_status": "invalid", "error": "invalid snapshot input"}, sort_keys=True))
            return 2

    if args.command == "sign-evidence":
        try:
            from .evidence_signatures import load_ed25519_private_key, sign_evidence_manifest, serialize_evidence_signature

            key_path = args.private_key
            key_info = __import__("os").stat(key_path, follow_symlinks=False)
            if not stat.S_ISREG(key_info.st_mode) or stat.S_IMODE(key_info.st_mode) & 0o077:
                raise ValueError("private key must be a regular file with owner-only permissions")
            raw_manifest = read_regular_file_nofollow(args.manifest, max_bytes=1_000_000)
            manifest = json.loads(raw_manifest.decode("utf-8"), object_pairs_hook=_unique_json_object)
            if args.workspace_root is not None and not verify_evidence_manifest(manifest, workspace_root=args.workspace_root):
                raise ValueError("manifest or workspace evidence validation failed")
            private_pem = read_regular_file_nofollow(key_path, max_bytes=16_384)
            private_key = load_ed25519_private_key(private_pem)
            envelope = sign_evidence_manifest(manifest, private_key)
            write_regular_file_exclusive_nofollow(
                args.signature_output,
                serialize_evidence_signature(envelope).encode("utf-8"),
                mode=0o600,
            )
        except ImportError:
            print("evidence signing requires the optional 'signatures' dependency", file=sys.stderr)
            return 2
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError, RecursionError):
            print("evidence signing failed: invalid manifest, key, or output path", file=sys.stderr)
            return 2
        print(json.dumps({"signature_created": True, "key_id": envelope["key_id"]}, sort_keys=True))
        return 0

    if args.command == "verify-evidence-signature":
        try:
            from .evidence_signatures import load_ed25519_public_key, verify_evidence_signature

            raw_manifest = read_regular_file_nofollow(args.manifest, max_bytes=1_000_000)
            manifest = json.loads(raw_manifest.decode("utf-8"), object_pairs_hook=_unique_json_object)
            raw_signature = read_regular_file_nofollow(args.signature, max_bytes=16_384)
            envelope = json.loads(raw_signature.decode("utf-8"), object_pairs_hook=_unique_json_object)
            public_pem = read_regular_file_nofollow(args.public_key, max_bytes=16_384)
            public_key = load_ed25519_public_key(public_pem)
            verified = verify_evidence_signature(manifest, envelope, public_key)
            if verified and args.workspace_root is not None:
                verified = verify_evidence_manifest(manifest, workspace_root=args.workspace_root)
        except ImportError:
            print("evidence signature verification requires the optional 'signatures' dependency", file=sys.stderr)
            return 2
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError, RecursionError):
            verified = False
        print(json.dumps({"signature_verified": verified}, sort_keys=True))
        return 0 if verified else 2

    if args.command == "verify-evidence-trusted":
        try:
            from .evidence_signatures import load_ed25519_public_key
            from .evidence_trust import load_trusted_key_registry, verify_evidence_signature_with_registry

            raw_manifest = read_regular_file_nofollow(args.manifest, max_bytes=1_000_000)
            manifest = json.loads(raw_manifest.decode("utf-8"), object_pairs_hook=_unique_json_object)
            raw_signature = read_regular_file_nofollow(args.signature, max_bytes=16_384)
            envelope = json.loads(raw_signature.decode("utf-8"), object_pairs_hook=_unique_json_object)
            public_pem = read_regular_file_nofollow(args.public_key, max_bytes=16_384)
            registry_raw = read_regular_file_nofollow(args.trusted_keys, max_bytes=65_536)
            public_key = load_ed25519_public_key(public_pem)
            registry = load_trusted_key_registry(registry_raw)
            verified = verify_evidence_signature_with_registry(
                manifest, envelope, public_key, registry,
                minimum_registry_version=args.minimum_registry_version,
                expected_registry_digest=args.expected_registry_digest,
            )
            if verified and args.workspace_root is not None:
                verified = verify_evidence_manifest(manifest, workspace_root=args.workspace_root)
        except ImportError:
            print("trusted evidence verification requires the optional 'signatures' dependency", file=sys.stderr)
            return 2
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError, RecursionError):
            verified = False
        print(json.dumps({"trusted_signature_verified": verified}, sort_keys=True))
        return 0 if verified else 2

    if args.command == "verify-evidence":
        try:
            raw = read_regular_file_nofollow(args.manifest, max_bytes=1_000_000)
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object)
            verified = verify_evidence_manifest(payload, workspace_root=args.workspace_root)
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError, RecursionError):
            verified = False
        print(json.dumps({"integrity_verified": verified}, sort_keys=True))
        return 0 if verified else 2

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
            sandbox_names = {
                "data-intelligence": args.sandbox_all or args.sandbox_data_intelligence,
                "graph-intelligence": args.sandbox_all or args.sandbox_graph_intelligence,
                "model-evaluation": args.sandbox_all or args.sandbox_model_evaluation,
                "model-robustness": args.sandbox_all or args.sandbox_model_robustness,
            }
            sandbox_selected = any(sandbox_names.values())
            runtime_options = args.sandbox_python or args.sandbox_package_root or args.sandbox_runtime_root or args.sandbox_bwrap
            if sandbox_selected:
                if not args.sandbox_python or not args.sandbox_package_root or not args.sandbox_runtime_root:
                    raise ValueError("sandbox adapter selection requires --sandbox-python, --sandbox-package-root, and at least one --sandbox-runtime-root")
            elif runtime_options:
                raise ValueError("sandbox runtime options require at least one --sandbox-* adapter selection")

            adapters = []
            factories = {
                "data-intelligence": (DataIntelligenceAdapter, data_intelligence_sandbox_adapter),
                "graph-intelligence": (GraphIntelligenceAdapter, graph_intelligence_sandbox_adapter),
                "model-evaluation": (ModelEvaluationAdapter, model_evaluation_sandbox_adapter),
                "model-robustness": (ModelRobustnessAdapter, model_robustness_sandbox_adapter),
            }
            for name, (trusted_type, sandbox_factory) in factories.items():
                if sandbox_names[name]:
                    adapters.append(sandbox_factory(
                        python_executable=args.sandbox_python,
                        runtime_roots=args.sandbox_runtime_root,
                        package_root=args.sandbox_package_root,
                        bwrap_path=args.sandbox_bwrap,
                    ))
                else:
                    adapters.append(trusted_type())

            # Register every implemented local static specialist. The manifest's
            # enabled_modules remains the sole authority for whether each runs.
            adapters.extend((
                APISecurityAdapter(),
                LocalAppSecAdapter(),
                CICDSecurityAdapter(),
                CryptoInventoryAdapter(),
            ))
            result = run_assessment(manifest, args.workspace_root, adapters)
            paths = write_assessment_result(
                result, args.output_dir, evidence_root=args.workspace_root, source_commit=args.source_commit
            )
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
