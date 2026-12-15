import hashlib
import json
import re
from pathlib import Path

from .sarif import COMMIT


def mypy_diagnostics(raw):
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


class MypyReport:
    """Select one error from mypy's newline-delimited JSON output."""

    @classmethod
    def read(cls, path, *, max_bytes):
        with path.open("rb") as report:
            raw = report.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("mypy report exceeds the 8 MiB limit.")
        return cls(raw)

    def __init__(self, raw):
        self.diagnostics = mypy_diagnostics(raw)
        self.digest = hashlib.sha256(raw).hexdigest()

    def select(self, result_id, revision, root):
        if not revision or not COMMIT.fullmatch(revision):
            raise ValueError("--mypy-report requires --revision with a full Git commit SHA.")
        if not result_id or not re.fullmatch(r"0|[1-9][0-9]{0,7}", result_id):
            raise ValueError("--mypy-report requires --result-id with a zero-based diagnostic index.")
        index = int(result_id)
        if index >= len(self.diagnostics):
            raise ValueError(f"mypy diagnostic {index} was not found.")
        item = self.diagnostics[index]
        if item["severity"] != "error":
            raise ValueError("Selected mypy diagnostic must be an error.")
        path = Path(item["file"])
        if path.is_absolute():
            try:
                path = path.relative_to(root)
            except ValueError as error:
                raise ValueError("mypy file path is outside the checkout.") from error
        return {
            "analyzer": "mypy",
            "analyzer_version": None,
            "result_id": result_id,
            "rule_id": item["code"],
            "path": path.as_posix(),
            "start_line": item["line"],
            "end_line": item["line"],
            "description": item["message"],
            "report_sha256": self.digest,
            "commit_sha": revision,
        }
