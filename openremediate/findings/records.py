"""Bound file reads before decoding reports or saved repair records."""


def read_bounded(path, limit, error):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(error)
    return raw
