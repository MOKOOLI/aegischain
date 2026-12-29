"""Bounded, local-only API security checks for OpenAPI JSON and JSON config.

This module never probes endpoints, resolves remote references, follows network
links, or executes target code. YAML and remote $ref resolution are unsupported.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .finding import EvidenceLocation, Finding, stable_fingerprint

ANALYZER = "aegischain-api-security"
VERSION = "0.1.0"
MAX_FILES = 2_000
MAX_FILE_BYTES = 2_000_000
MAX_JSON_NODES = 50_000
HTTP_METHODS = frozenset({"get", "put", "post", "delete", "options", "head", "patch", "trace"})
SENSITIVE_QUERY_NAMES = frozenset({"api_key", "apikey", "access_token", "auth_token", "token", "secret", "key"})
CORS_ORIGIN_KEYS = frozenset({
    "access-control-allow-origin", "allow_origins", "allowed_origins", "cors_origins",
})


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _finding(
    path: Path, rule: str, title: str, description: str,
    severity: str, remediation: str, element: str,
) -> Finding:
    location = EvidenceLocation(
        source_file=path.as_posix(),
        element_type="api_security_configuration",
        element_name=element,
    )
    return Finding(
        schema_version="1.0",
        fingerprint=stable_fingerprint(ANALYZER, rule, title, (location,)),
        analyzer=ANALYZER,
        analyzer_version=VERSION,
        rule_id=rule,
        title=title,
        description=description,
        severity=severity,  # type: ignore[arg-type]
        confidence="medium",
        verification="unverified",
        locations=(location,),
        evidence=(f"Static configuration signal at {path.as_posix()} ({element}); no request was sent.",),
        remediation=remediation,
    )


def _read_json(path: Path) -> Any | None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("API security inspection accepts regular non-symlink files only")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"JSON file exceeds {MAX_FILE_BYTES} byte limit")
    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_object,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError):
        raise ValueError("JSON file is malformed, contains duplicate keys, or exceeds parser limits") from None


def _is_openapi(document: Any) -> bool:
    return isinstance(document, dict) and (
        isinstance(document.get("openapi"), str)
        or document.get("swagger") == "2.0"
    )


def _has_anonymous_requirement(security: Any) -> bool:
    # An empty Security Requirement Object permits anonymous access, even if
    # another alternative in the array requires authentication.
    return isinstance(security, list) and any(
        isinstance(requirement, dict) and not requirement
        for requirement in security
    )


def _effective_security(root: dict[str, Any], operation: dict[str, Any]) -> Any:
    # OpenAPI defines root-level inheritance and operation-level override;
    # Path Item Objects do not define a security field.
    return operation["security"] if "security" in operation else root.get("security")


def _operation_findings(path: Path, root: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    paths = root.get("paths")
    if not isinstance(paths, dict):
        return findings

    for route, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        path_parameters = path_item.get("parameters", [])
        for method, operation in sorted(path_item.items()):
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            security = _effective_security(root, operation)
            anonymous = security is None or security == [] or _has_anonymous_requirement(security)
            if anonymous:
                findings.append(_finding(
                    path, "API-AUTH-001",
                    f"Operation may allow anonymous access: {method.upper()} {route}",
                    "The effective OpenAPI security declaration is absent, empty, or includes an empty security requirement. This is a configuration signal, not proof that the deployed endpoint is reachable or intentionally public.",
                    "medium",
                    "Declare an explicit security requirement for protected operations. If the operation is intentionally public, document that decision and validate authorization in the implementation.",
                    f"paths.{route}.{method}.security",
                ))

            parameters = []
            if isinstance(path_parameters, list):
                parameters.extend(path_parameters)
            operation_parameters = operation.get("parameters", [])
            if isinstance(operation_parameters, list):
                parameters.extend(operation_parameters)
            for parameter in parameters:
                if not isinstance(parameter, dict) or parameter.get("in") != "query":
                    continue
                name = parameter.get("name")
                if isinstance(name, str) and name.strip().lower().replace("-", "_") in SENSITIVE_QUERY_NAMES:
                    findings.append(_finding(
                        path, "API-AUTH-002",
                        f"Credential-like query parameter: {name} on {method.upper()} {route}",
                        "A query parameter name commonly used for credentials or API keys was declared. Query values can be retained in browser history, logs, analytics, and intermediary systems.",
                        "high",
                        "Use an authorization header or another protocol-appropriate secret transport; redact credentials from logs and rotate any exposed values.",
                        f"paths.{route}.{method}.parameters.{name}",
                    ))
    return findings


def _openapi_findings(path: Path, root: dict[str, Any]) -> list[Finding]:
    findings = _operation_findings(path, root)

    components = root.get("components")
    schemes = components.get("securitySchemes") if isinstance(components, dict) else None
    if not isinstance(schemes, dict) and root.get("swagger") == "2.0":
        schemes = root.get("securityDefinitions")
    if isinstance(schemes, dict):
        for name, scheme in sorted(schemes.items()):
            if isinstance(scheme, dict) and scheme.get("type") == "apiKey" and scheme.get("in") == "query":
                findings.append(_finding(
                    path, "API-AUTH-002",
                    f"API key security scheme is transported in query: {name}",
                    "The OpenAPI security scheme places an API key in the URL query string, where it may be exposed through logs, history, and intermediary metadata.",
                    "high",
                    "Prefer an authorization header and ensure secrets are redacted from logs and telemetry.",
                    f"components.securitySchemes.{name}",
                ))

    server_objects: list[tuple[str, Any]] = []
    root_servers = root.get("servers")
    if isinstance(root_servers, list):
        server_objects.extend((f"servers[{i}]", item) for i, item in enumerate(root_servers))
    paths = root.get("paths")
    if isinstance(paths, dict):
        for route, item in paths.items():
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("servers"), list):
                server_objects.extend((f"paths.{route}.servers[{i}]", server)
                                      for i, server in enumerate(item["servers"]))
            for method, operation in item.items():
                if method.lower() in HTTP_METHODS and isinstance(operation, dict) and isinstance(operation.get("servers"), list):
                    server_objects.extend((f"paths.{route}.{method}.servers[{i}]", server)
                                          for i, server in enumerate(operation["servers"]))
    for element, server in server_objects:
        if not isinstance(server, dict) or not isinstance(server.get("url"), str):
            continue
        parsed = urlparse(server["url"])
        if parsed.scheme.lower() == "http":
            findings.append(_finding(
                path, "API-TRANSPORT-001",
                f"OpenAPI server uses unencrypted HTTP at {element}",
                "A declared server URL uses the HTTP scheme. This may expose traffic to interception or modification unless protected by another trusted transport layer.",
                "high",
                "Use HTTPS for externally reachable APIs and validate TLS configuration at deployment time.",
                element,
            ))

    # Swagger 2.0 expresses transport schemes separately from host/basePath.
    swagger_schemes = root.get("schemes")
    if root.get("swagger") == "2.0" and isinstance(swagger_schemes, list) and "http" in swagger_schemes:
        findings.append(_finding(
            path, "API-TRANSPORT-001",
            "Swagger 2.0 declares unencrypted HTTP via schemes",
            "The Swagger 2.0 specification includes HTTP as an API transport scheme.",
            "high",
            "Remove HTTP from externally reachable API schemes and require HTTPS.",
            "schemes",
        ))
    return findings


def _cors_findings(path: Path, document: Any) -> list[Finding]:
    findings: list[Finding] = []
    stack: list[tuple[Any, str, int]] = [(document, "$", 0)]
    visited = 0
    while stack:
        value, pointer, depth = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            raise ValueError(f"JSON traversal exceeds {MAX_JSON_NODES} nodes")
        if depth > 64:
            raise ValueError("JSON nesting exceeds traversal depth limit")
        if isinstance(value, dict):
            for key, child in value.items():
                normalized = key.strip().lower().replace(" ", "_")
                if normalized in CORS_ORIGIN_KEYS:
                    wildcard = child == "*" or (
                        isinstance(child, list) and any(item == "*" for item in child)
                    )
                    if wildcard:
                        findings.append(_finding(
                            path, "API-CORS-001",
                            f"CORS allows every origin at {pointer}.{key}",
                            "A JSON configuration explicitly allows the wildcard origin. This broadens which browser origins may read responses; actual impact depends on credentials, response sensitivity, and server behavior.",
                            "medium",
                            "Allow only trusted, explicitly enumerated origins. Do not reflect arbitrary Origin headers.",
                            f"{pointer}.{key}",
                        ))
                stack.append((child, f"{pointer}.{key}", depth + 1))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                stack.append((child, f"{pointer}[{index}]", depth + 1))
    return findings


def inspect_api_file(path: Path) -> tuple[Finding, ...]:
    """Inspect one JSON file; non-JSON and non-OpenAPI files are ignored."""
    document = _read_json(path)
    if document is None:
        return ()
    findings: list[Finding] = []
    if _is_openapi(document):
        findings.extend(_openapi_findings(path, document))
    findings.extend(_cors_findings(path, document))
    return tuple(sorted(findings, key=lambda item: (item.fingerprint, item.rule_id)))


def scan_api_security(paths: Iterable[Path]) -> tuple[Finding, ...]:
    candidates = sorted({Path(item) for item in paths}, key=lambda item: item.as_posix())
    if len(candidates) > MAX_FILES:
        raise ValueError(f"file count exceeds {MAX_FILES} limit")
    findings: list[Finding] = []
    for path in candidates:
        if path.suffix.lower() != ".json":
            continue
        findings.extend(inspect_api_file(path))
    return tuple(sorted(findings, key=lambda item: (item.fingerprint, item.rule_id)))


def _collect_json_files(root: Path) -> list[Path]:
    if root.is_symlink():
        raise ValueError("target root must not be a symlink")
    if root.is_file():
        return [root] if root.suffix.lower() == ".json" else []
    files: list[Path] = []
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(name for name in dirs if not (Path(current) / name).is_symlink())
        for name in sorted(names):
            candidate = Path(current) / name
            if candidate.is_symlink():
                continue
            if candidate.is_file() and candidate.suffix.lower() == ".json":
                files.append(candidate)
                if len(files) > MAX_FILES:
                    return files
    return files


class APISecurityAdapter(SecurityAdapter):
    name = ANALYZER
    version = VERSION
    domain = "web_api_appsec"
    supported_target_kinds = frozenset({"repository", "source", "config"})

    def analyze(self, context: AdapterContext) -> AdapterResult:
        files: list[Path] = []
        for root in context.target_paths:
            files.extend(_collect_json_files(root))
            if len(files) > MAX_FILES:
                return AdapterResult(
                    self.name, self.version, self.domain, AdapterStatus.PARTIAL,
                    limitations=(f"API configuration scan capped at {MAX_FILES} JSON files.",),
                    execution_metadata={"mode": "local_static_only", "network": "disabled"},
                )
        findings: list[Finding] = []
        parse_failures = 0
        for path in sorted(set(files), key=lambda item: item.as_posix()):
            try:
                findings.extend(inspect_api_file(path))
            except ValueError:
                # Do not expose parser details or file contents in report output.
                parse_failures += 1
        status = AdapterStatus.PARTIAL if parse_failures else AdapterStatus.COMPLETED
        limitations = [
            "JSON and OpenAPI JSON only; YAML, remote references, and generated specifications are not parsed.",
            "No endpoint discovery, HTTP requests, authentication testing, DAST, or network access.",
            "Missing rate-limit declarations are not reported because absence in a specification is not proof of missing runtime controls.",
            "CORS and anonymous-access findings are static, unverified signals; deployment behavior and intentional public endpoints require human review.",
            "No automatic remediation or configuration changes.",
        ]
        if parse_failures:
            limitations.append(
                f"{parse_failures} JSON file(s) could not be parsed or exceeded parser bounds; coverage is partial."
            )
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=status,
            findings=tuple(findings),
            limitations=tuple(limitations),
            execution_metadata={"mode": "local_static_only", "network": "disabled",
                                "files_considered": str(len(files))},
        )
