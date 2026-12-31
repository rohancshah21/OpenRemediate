"""Infer installed Python sources for functional review from a pinned Git tree."""

import re
import tomllib
from collections import defaultdict
from pathlib import PurePosixPath

from openremediate.scope import PYTHON_SUFFIXES

MAX_MANIFESTS = 32
MAX_MANIFEST_BYTES = 128 * 1024
SUPPORT = re.compile(r"(?:^|[_-])(?:docs?|tests?|testing|examples?|tutorials?|benchmarks?|demos?)(?:$|[_-])")
BUILD_DIRS = {"build", "dist", "venv", "__pycache__", "site-packages"}


def _table(value):
    return value if isinstance(value, dict) else {}


def _strings(value):
    return [item for item in value if isinstance(item, str) and item] if isinstance(value, list) else []


def _package_roots(config):
    """Prefer explicit build targets over the distribution's often different name."""
    tool = _table(config.get("tool"))
    setuptools = _table(tool.get("setuptools"))
    packages = setuptools.get("packages")
    mapping = _table(setuptools.get("package-dir"))
    roots = set()
    base = mapping.get("", "")
    if isinstance(base, str):
        for name in _strings(packages) + _strings(setuptools.get("py-modules")):
            roots.add(PurePosixPath(base, *name.split(".")))
    roots.update(PurePosixPath(path) for name, path in mapping.items() if name and isinstance(path, str))
    for backend in ("hatch.build.targets.wheel.packages", "pdm.build.includes", "setuptools.packages.find.where"):
        value = tool
        for key in backend.split("."):
            value = _table(value).get(key)
        roots.update(PurePosixPath(path) for path in _strings(value))
    poetry = _table(tool.get("poetry"))
    if isinstance(poetry.get("packages"), list):
        for item in poetry["packages"]:
            name, source = _table(item).get("include"), _table(item).get("from", "")
            if isinstance(name, str) and name and isinstance(source, str):
                roots.add(PurePosixPath(source, name))
    flit = _table(_table(tool.get("flit")).get("module"))
    name = flit.get("name") or _table(config.get("project")).get("name") or poetry.get("name")
    if not roots and isinstance(name, str) and name:
        package = name.lower().replace("-", "_")
        roots.update((PurePosixPath(package), PurePosixPath("src", package)))
    return roots


def _project_sources(paths, config):
    roots = _package_roots(config)
    selected = {path for path in paths if path.with_suffix("") in roots or path in roots
                or any(parent in roots for parent in path.parents)}
    if selected:
        return selected
    # Retain namespace packages and single-file libraries even without build metadata.
    src = {path for path in paths if path.parts[0] == "src"}
    if src:
        return src
    packages = {p.parent for p in paths if p.stem == "__init__"}
    return {p for p in paths if any(parent in packages for parent in p.parents)} or paths


def production_paths(repository, entries):
    """Return regular Python sources, resolving each nested project independently."""
    sources = []
    manifests = {}
    for name, mode, blob, size in entries:
        if mode not in {"100644", "100755"} or not name.endswith((*PYTHON_SUFFIXES, "pyproject.toml")):
            continue
        path = PurePosixPath(name)
        if any(part.startswith(".") or part in BUILD_DIRS or SUPPORT.search(part.lower())
               for part in path.parts[:-1]):
            continue
        if path.name == "pyproject.toml":
            manifests[path.parent] = blob, size
        elif (path.suffix in PYTHON_SUFFIXES and path.stem not in {"setup", "conftest", "test"}
              and not path.stem.startswith("test_") and not path.stem.endswith("_test")):
            sources.append(path)

    groups = defaultdict(set)
    for path in sources:
        project = next((p for p in path.parents if p in manifests), PurePosixPath("."))
        groups[project].add(path.relative_to(project))

    selected = set()
    for index, project in enumerate(sorted(groups, key=lambda p: (len(p.parts), p))):
        blob, size = manifests.get(project, (None, 0))
        config = {}
        if blob and index < MAX_MANIFESTS and size <= MAX_MANIFEST_BYTES:
            metadata = repository.output("cat-file", "blob", blob)
            try:
                config = tomllib.loads(metadata)
            except (ValueError, RecursionError):
                pass
        selected.update(str(project / path) for path in _project_sources(groups[project], config))
    return frozenset(selected)
