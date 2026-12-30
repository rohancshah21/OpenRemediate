"""Shared file limits and JSON schema helpers for CLI records."""


def read_bounded(path, limit, error):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(error)
    return raw


def object_schema(fields, *, nullable=False):
    kind = ["object", "null"] if nullable else "object"
    return {"type": kind, "properties": fields, "required": list(fields), "additionalProperties": False}
