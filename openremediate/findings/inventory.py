"""Account for pinned Python source independently of review and execution budgets."""

import ast
import re
import warnings
from collections import Counter
from pathlib import PurePosixPath
from types import CodeType

from openremediate.scope import is_python_source

from .context import blob_lines
from .related import _is_test_path

MAX_PARSE_BYTES = 8 * 1024 * 1024
PYTHON = re.compile(r"^#!.*(?:/|\s)(?:python|pypy)(?:\d+(?:\.\d+)*)?(?:\s|$)")


def ranges(numbers):
    result = []
    for line in sorted(set(numbers)):
        if result and result[-1][1] == line - 1:
            result[-1][1] = line
        else:
            result.append([line, line])
    return result


def mapped_lines(code):
    """Positive source locations with bytecode, including nested code objects."""
    lines = {line for start, end, line in code.co_lines() if line and start < end}
    for item in code.co_consts:
        if isinstance(item, CodeType):
            lines.update(mapped_lines(item))
    return lines


def role(path, production):
    if path.endswith(".pyi"):
        return "stub"
    if _is_test_path(path):
        return "test"
    parts = PurePosixPath(path).parts
    if {"examples", "examples_src", "docs", "docs_src", "tutorials"}.intersection(parts[:-1]):
        return "example"
    if {"scripts", "tools", "bin"}.intersection(parts[:-1]) or parts[-1] in {"setup.py", "noxfile.py"}:
        return "tool"
    return "package" if path in production else "other"


class SourceInventory:
    def __init__(self, production):
        self.production = production
        self.files = {}

    def read(self, repository, entry):
        path, mode, oid, size = entry
        script = not is_python_source(path)
        if script and (mode != "100755" or PurePosixPath(path).suffix):
            return None
        row = {"role": role(path, self.production), "blob": oid}
        self.files[path] = row
        if mode not in {"100644", "100755"}:
            row["status"] = "non_regular"
            return None
        if size > MAX_PARSE_BYTES:
            row["status"] = "size_limit" if not script else "unclassified_executable"
            return None
        lines = blob_lines(repository, oid)
        if script and not (lines and PYTHON.match(lines[0])):
            del self.files[path]
            return None
        if not lines:
            row["status"] = "binary" if lines is None else "empty"
            return None
        if any("\ufffd" in line for line in lines):
            # A literal replacement character is valid source. Only reject decoding loss.
            try:
                repository.run("cat-file", "blob", oid, errors="strict")
            except UnicodeDecodeError:
                row["status"] = "uncertain_encoding"
                return None
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse("\n".join(lines), path)
                code = compile(tree, path, "exec", dont_inherit=True, optimize=0)
        except (SyntaxError, ValueError, RecursionError, OverflowError) as error:
            row.update(status="parse_error", reason=type(error).__name__)
            return None
        locations = mapped_lines(code) if row["role"] != "stub" else set()
        row.update(status="parsed", mapped_lines=len(locations), ranges=ranges(locations))
        return lines, tree

    def report(self):
        rows = self.files.values()
        return {"files": self.files, "statuses": dict(Counter(r["status"] for r in rows)),
                "roles": dict(Counter(r["role"] for r in rows)),
                "mapped_lines": sum(r.get("mapped_lines", 0) for r in rows)}
