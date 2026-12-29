from dataclasses import replace

import pytest

from aegischain.retrieval import (
    RetrievedDocument,
    RetrievalPolicy,
    evaluate_retrieval,
)


def document(document_id="doc-1", **changes):
    item = RetrievedDocument(
        document_id=document_id,
        tenant_id="tenant-a",
        source_uri="https://docs.example.invalid/policy",
        content_sha256="a" * 64,
        published_at=1_700_000_000,
        trusted_source=True,
        citation_id="source:policy-v1",
    )
    return replace(item, **changes)


def test_accepts_fresh_trusted_document_for_authenticated_tenant():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document()],
        now=1_700_000_100,
        policy=RetrievalPolicy(max_age_seconds=300),
    )
    assert len(result.accepted) == 1
    assert result.rejected == ()


def test_rejects_cross_tenant_retrieval():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document(tenant_id="tenant-b")],
        now=1_700_000_100,
        policy=RetrievalPolicy(),
    )
    assert result.accepted == ()
    assert result.rejected[0].reason == "cross-tenant document rejected"


def test_rejects_untrusted_poisoned_source():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document(trusted_source=False)],
        now=1_700_000_100,
        policy=RetrievalPolicy(),
    )
    assert result.rejected[0].reason == "source is not trusted by policy"


def test_rejects_stale_document():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document(published_at=1_699_000_000)],
        now=1_700_000_000,
        policy=RetrievalPolicy(max_age_seconds=60),
    )
    assert result.rejected[0].reason == "document is stale"


def test_rejects_missing_citation_reference():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document(citation_id=None)],
        now=1_700_000_100,
        policy=RetrievalPolicy(require_citation=True),
    )
    assert result.rejected[0].reason == "citation reference is missing"


def test_rejects_malformed_content_digest():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document(content_sha256="not-a-digest")],
        now=1_700_000_100,
        policy=RetrievalPolicy(),
    )
    assert result.rejected[0].reason == "content digest is malformed"


def test_rejects_future_publication_timestamp():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document(published_at=1_700_000_500)],
        now=1_700_000_100,
        policy=RetrievalPolicy(),
    )
    assert result.rejected[0].reason == "document publication timestamp is in the future"


def test_duplicate_document_id_is_rejected():
    result = evaluate_retrieval(
        authenticated_tenant_id="tenant-a",
        documents=[document(), document()],
        now=1_700_000_100,
        policy=RetrievalPolicy(),
    )
    assert len(result.accepted) == 1
    assert result.rejected[0].reason == "duplicate document identity"


def test_missing_authenticated_tenant_is_fatal():
    with pytest.raises(ValueError, match="authenticated tenant"):
        evaluate_retrieval(
            authenticated_tenant_id=" ",
            documents=[document()],
            now=1_700_000_100,
            policy=RetrievalPolicy(),
        )
