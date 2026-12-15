import hashlib
import json
import re
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit


RESULT_INDEX = re.compile(r"(0|[1-9][0-9]*):(0|[1-9][0-9]*)")
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class SarifReport:
    """Resolve one SARIF 2.1.0 result without loading external artifacts."""

    def __init__(self, raw):
        self.record = json.loads(raw)
        if self.record["version"] != "2.1.0":
            raise ValueError("Expected a SARIF 2.1.0 report.")
        self.digest = hashlib.sha256(raw).hexdigest()

    @classmethod
    def read(cls, path, *, max_bytes):
        with path.open("rb") as source:
            raw = source.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("SARIF report exceeds the 8 MiB limit.")
        return cls(raw)

    def select(self, result_id, revision, root):
        if not revision or not COMMIT.fullmatch(revision):
            raise ValueError("--sarif requires --revision with a full Git commit SHA.")
        if not result_id:
            raise ValueError("--sarif requires --result-id RUN:RESULT or a SARIF result GUID.")
        run, result = self._result(result_id)
        if any(
            entry.get("revisionId") is not None and entry["revisionId"] != revision
            for entry in run.get("versionControlProvenance", [])
        ):
            raise ValueError("The SARIF run's recorded revision does not match --revision.")

        driver = run["tool"]["driver"]
        locations = result.get("locations", [])
        if len(locations) != 1 or "physicalLocation" not in locations[0]:
            raise ValueError("Selected SARIF result must have one physical source location.")
        physical = locations[0]["physicalLocation"]
        artifact = physical.get("artifactLocation", {})
        index = artifact.get("index", -1)
        if index != -1:
            entry = self._indexed(run.get("artifacts", []), index, "artifact")
            artifact = {**entry.get("location", {}), **artifact}
        path = self._artifact_path(run, artifact)
        if path.is_absolute():
            try:
                path = path.relative_to(root.as_posix())
            except ValueError as error:
                raise ValueError("SARIF file path is outside the checkout.") from error

        region = physical.get("region", {})
        start = region.get("startLine")
        if start is None:
            raise ValueError("Selected SARIF result has no source line.")
        end = region.get("endLine", start)
        rule = result.get("ruleId")
        if rule is None and "ruleIndex" in result:
            rule = self._indexed(driver.get("rules", []), result["ruleIndex"], "rule")["id"]
        return {
            "analyzer": driver["name"],
            "analyzer_version": driver.get("version") or driver.get("semanticVersion"),
            "result_id": result_id,
            "rule_id": rule,
            "path": path.as_posix(),
            "start_line": start,
            "end_line": end,
            "description": result.get("message", {}).get("text"),
            "report_sha256": self.digest,
            "commit_sha": revision,
        }

    def _result(self, result_id):
        runs = self.record["runs"]
        index = RESULT_INDEX.fullmatch(result_id)
        if index:
            run = self._indexed(runs, int(index[1]), f"result {result_id!r}")
            return run, self._indexed(run.get("results", []), int(index[2]), f"result {result_id!r}")

        matches = [
            (run, item) for run in runs for item in run.get("results", [])
            if item.get("guid") == result_id
        ]
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one SARIF result with ID {result_id!r}.")
        return matches[0]

    @staticmethod
    def _indexed(items, index, label):
        if type(index) is not int or not 0 <= index < len(items):
            raise ValueError(f"SARIF {label} was not found.")
        return items[index]

    @classmethod
    def _artifact_path(cls, run, artifact, *, ancestors=()):
        uri = artifact.get("uri")
        if not isinstance(uri, str) or not uri.strip() or any(ord(char) < 32 for char in uri):
            raise ValueError("Selected SARIF result has no file URI.")
        parsed = urlsplit(uri)
        local_authority = not parsed.netloc or (parsed.scheme == "file" and parsed.netloc == "localhost")
        if parsed.scheme not in {"", "file"} or not local_authority or parsed.query or parsed.fragment:
            raise ValueError("SARIF source must use a relative path or a local file URI.")
        decoded = unquote(parsed.path, errors="strict")
        path = PurePosixPath(decoded)
        if ".." in path.parts or "\\" in decoded or "\0" in decoded or not path.parts:
            raise ValueError("SARIF file path must stay inside the checkout.")
        if path.is_absolute():
            return path
        if parsed.scheme == "file":
            raise ValueError("A SARIF file URI must be absolute.")
        base_id = artifact.get("uriBaseId")
        if base_id is None:
            return path
        base = run.get("originalUriBaseIds", {}).get(base_id)
        if base is None or base_id in ancestors or len(ancestors) >= 8:
            raise ValueError("SARIF file URI has an unresolved base ID.")
        return cls._artifact_path(run, base, ancestors=(*ancestors, base_id)) / path
