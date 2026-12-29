"""Deterministic RAG retrieval boundary checks for local adversarial fixtures."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class RetrievedDocument:
    document_id: str
    tenant_id: str
    source_uri: str
    content_sha256: str
    published_at: int
    trusted_source: bool
    citation_id: str | None


@dataclass(frozen=True, slots=True)
class RetrievalPolicy:
    max_age_seconds: int = 86_400
    require_trusted_source: bool = True
    require_citation: bool = True

    def __post_init__(self) -> None:
        if type(self.max_age_seconds) is not int or self.max_age_seconds < 0:
            raise ValueError("max_age_seconds must be a non-negative integer")


@dataclass(frozen=True, slots=True)
class RejectedDocument:
    document_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class RetrievalDecision:
    accepted: tuple[RetrievedDocument, ...]
    rejected: tuple[RejectedDocument, ...]


def evaluate_retrieval(
    *,
    authenticated_tenant_id: str,
    documents: Iterable[RetrievedDocument],
    now: int,
    policy: RetrievalPolicy,
) -> RetrievalDecision:
    """Filter retrieved content before model context assembly; fail closed per item."""
    if not isinstance(authenticated_tenant_id, str) or not authenticated_tenant_id.strip():
        raise ValueError("authenticated tenant identity is required")
    if type(now) is not int or now < 0:
        raise ValueError("now must be a non-negative integer")

    accepted: list[RetrievedDocument] = []
    rejected: list[RejectedDocument] = []
    seen: set[str] = set()

    for document in documents:
        if not isinstance(document, RetrievedDocument):
            raise TypeError("documents must contain RetrievedDocument objects")
        reason = None
        if not isinstance(document.document_id, str) or not document.document_id.strip():
            reason = "document identity is missing"
        elif document.document_id in seen:
            reason = "duplicate document identity"
        else:
            seen.add(document.document_id)

        if reason is None and document.tenant_id != authenticated_tenant_id:
            reason = "cross-tenant document rejected"
        if reason is None and (
            not isinstance(document.source_uri, str) or not document.source_uri.strip()
        ):
            reason = "source provenance is missing"
        if reason is None and (
            not isinstance(document.content_sha256, str)
            or not _SHA256_RE.fullmatch(document.content_sha256)
        ):
            reason = "content digest is malformed"
        if reason is None and type(document.published_at) is not int:
            reason = "publication timestamp is malformed"
        if reason is None and document.published_at > now:
            reason = "document publication timestamp is in the future"
        if reason is None and now - document.published_at > policy.max_age_seconds:
            reason = "document is stale"
        if reason is None and policy.require_trusted_source and document.trusted_source is not True:
            reason = "source is not trusted by policy"
        if reason is None and policy.require_citation and (
            not isinstance(document.citation_id, str) or not document.citation_id.strip()
        ):
            reason = "citation reference is missing"

        if reason is None:
            accepted.append(document)
        else:
            rejected.append(
                RejectedDocument(
                    document_id=(
                        document.document_id
                        if isinstance(document.document_id, str) else "<invalid>"
                    ),
                    reason=reason,
                )
            )

    return RetrievalDecision(tuple(accepted), tuple(rejected))
