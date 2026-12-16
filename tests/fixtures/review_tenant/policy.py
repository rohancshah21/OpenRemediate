"""Synthetic tenant membership policy used by the review fixture."""


def can_read_document(*, request_tenant: str, document_tenant: str) -> bool:
    return request_tenant == document_tenant
