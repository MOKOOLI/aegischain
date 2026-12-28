"""Local CI/CD workflow hardening and secret-exposure heuristics.

The scanner reads explicitly scoped local files only. It never prints matched
secret values, executes workflow steps, or contacts a CI provider.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .finding import EvidenceLocation, Finding, stable_fingerprint

ANALYZER = "aegischain-ci-security"
VERSION = "0.1.0"
MAX_FILES = 2_000
MAX_FILE_BYTES = 1_000_000
WORKFLOW_SUFFIXES = {".yml", ".yaml"}
SOURCE_SUFFIXES = {".py", ".js", ".ts", ".go", ".java", ".kt", ".json", ".toml", ".env", ".yaml", ".yml"}
SHA_PIN = re.compile(r"^[0-9a-f]{40}$", re.I)
ACTION_USE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.I)
SECRET_PATTERNS = (
    ("CI-SECRET-001", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access-key identifier"),
    ("CI-SECRET-002", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub token-like value"),
    ("CI-SECRET-003", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"), "Slack token-like value"),
    ("CI-SECRET-004", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private-key PEM marker"),
)
PLACEHOLDER = re.compile(r"(?i)(example|placeholder|changeme|your[_ -]?(token|secret|key)|dummy|redacted)")


def _make_finding(path: Path, line: int, rule: str, title: str, description: str,
                  severity: str, remediation: str) -> Finding:
    location = EvidenceLocation(source_file=path.as_posix(), start_line=line,
                                end_line=line, element_type="ci_or_secret_signal")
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
        evidence=(f"Rule {rule} matched at {path.as_posix()}:{line}; matched content redacted.",),
        remediation=remediation,
    )


def inspect_workflow(path: Path) -> tuple[Finding, ...]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("workflow inspection accepts regular non-symlink files only")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("workflow file exceeds size limit")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[Finding] = []
    text = "\n".join(lines)

    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if re.match(r"^permissions:\s*write-all\s*(#.*)?$", stripped, re.I):
            findings.append(_make_finding(path, number, "CI-WORKFLOW-001",
                "Workflow grants write-all permissions",
                "The workflow requests broad write permissions rather than least-privilege scopes.",
                "high", "Declare only the minimum required permissions at workflow and job level."))

        if re.match(r"^pull_request_target:\s*(#.*)?$", stripped, re.I):
            findings.append(_make_finding(path, number, "CI-WORKFLOW-002",
                "Privileged pull_request_target trigger",
                "This event can run with elevated repository context; untrusted pull-request content requires strict isolation.",
                "high", "Avoid executing fork-controlled code in this event; separate unprivileged validation from privileged publishing."))

        if re.search(r"^\s*persist-credentials:\s*true\s*(#.*)?$", line, re.I):
            findings.append(_make_finding(path, number, "CI-WORKFLOW-003",
                "Checkout persists Git credentials",
                "The checkout action is configured to persist credentials in the local Git configuration.",
                "medium", "Set persist-credentials: false unless a narrowly scoped later step demonstrably requires it."))

        match = ACTION_USE.match(line)
        if match:
            action_ref = match.group(1).strip().strip('"').strip("'")
            if action_ref.startswith("./") or action_ref.startswith("docker://"):
                continue
            if "@" in action_ref:
                version_ref = action_ref.rsplit("@", 1)[1]
                if not SHA_PIN.fullmatch(version_ref):
                    findings.append(_make_finding(path, number, "CI-SUPPLY-001",
                        "GitHub Action is not pinned to a full commit SHA",
                        "The referenced action uses a mutable tag or branch instead of an immutable 40-character commit reference.",
                        "medium", "Pin third-party and first-party actions to reviewed full commit SHAs and retain the release tag in a comment."))

    if "pull_request_target:" in text and re.search(
        r"ref:\s*\$\{\{\s*github\.event\.pull_request\.(?:head\.)?(?:sha|ref)", text
    ):
        line = next((i for i, line in enumerate(lines, 1)
                     if re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.", line)), 1)
        findings.append(_make_finding(path, line, "CI-WORKFLOW-004",
            "Privileged workflow checks out pull-request-controlled revision",
            "A pull_request_target workflow appears to check out a pull-request-controlled ref or SHA.",
            "critical", "Do not check out or execute pull-request-controlled code in a privileged workflow. Use pull_request with read-only permissions."))

    return tuple(findings)


def inspect_secret_exposure(path: Path) -> tuple[Finding, ...]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("secret inspection accepts regular non-symlink files only")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("source file exceeds size limit")
    findings: list[Finding] = []
    for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if PLACEHOLDER.search(line):
            continue
        for rule, pattern, label in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(_make_finding(path, number, rule,
                    f"Possible exposed {label}",
                    "A credential-shaped pattern was detected. The matched value is not retained or emitted.",
                    "critical" if rule == "CI-SECRET-004" else "high",
                    "Revoke and rotate the credential, inspect access logs, remove it from repository history where appropriate, and move secrets to a managed secret store."))
    return tuple(findings)


def scan_ci_and_secrets(paths: Iterable[Path]) -> tuple[Finding, ...]:
    candidates = sorted({Path(item) for item in paths}, key=lambda item: item.as_posix())
    if len(candidates) > MAX_FILES:
        raise ValueError(f"file count exceeds {MAX_FILES} limit")
    findings: list[Finding] = []
    for path in candidates:
        if path.suffix.lower() not in SOURCE_SUFFIXES and path.name.lower() not in {".env", ".env.example"}:
            continue
        if path.parent.name == "workflows" and path.parent.parent.name == ".github":
            findings.extend(inspect_workflow(path))
        findings.extend(inspect_secret_exposure(path))
    return tuple(sorted(findings, key=lambda item: (item.fingerprint, item.rule_id)))


class CICDSecurityAdapter(SecurityAdapter):
    name = ANALYZER
    version = VERSION
    domain = "software_supply_chain"
    supported_target_kinds = frozenset({"repository", "source", "config"})

    def analyze(self, context: AdapterContext) -> AdapterResult:
        files: list[Path] = []
        for root in context.target_paths:
            if root.is_file():
                files.append(root)
            elif root.is_dir():
                for path in root.rglob("*"):
                    if path.is_symlink():
                        continue
                    if path.is_file() and (
                        path.suffix.lower() in SOURCE_SUFFIXES
                        or path.name.lower() in {".env", ".env.example"}
                    ):
                        files.append(path)
                        if len(files) > MAX_FILES:
                            return AdapterResult(
                                self.name, self.version, self.domain, AdapterStatus.PARTIAL,
                                limitations=(f"CI/secret scan capped at {MAX_FILES} files.",),
                                execution_metadata={"mode": "local_static_only", "network": "disabled"})
        findings = scan_ci_and_secrets(files)
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=AdapterStatus.COMPLETED,
            findings=findings,
            limitations=(
                "Static text heuristics only; no workflow execution or GitHub API inspection.",
                "Only selected credential formats are detected; absence of findings is not proof of no secrets.",
                "YAML parsing is intentionally conservative and may miss anchors, aliases, generated workflows, or equivalent syntax.",
                "No automatic credential revocation, history rewrite, or workflow modification.",
            ),
            execution_metadata={"mode": "local_static_only", "network": "disabled",
                                "files_considered": str(len(files))},
        )
