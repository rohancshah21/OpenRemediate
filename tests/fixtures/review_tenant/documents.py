"""Synthetic document service. The caller supplies the authenticated tenant."""

from policy import can_read_document


def read_document(request_tenant: str, document: dict[str, str]) -> str:
    if not can_read_document(request_tenant=request_tenant, document_tenant=document["tenant"]):
        raise PermissionError("This document belongs to another tenant")
    return document["body"]
