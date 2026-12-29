"""Find related Python source in a Git tree without importing it."""

import ast
import json
from dataclasses import dataclass
from functools import cached_property
from pathlib import PurePosixPath

from openremediate.scope import is_python_source


MAX_LINE_CHARS = 300
MAX_RELATED_LINES = 60
MAX_RELATED_EXCERPTS = 6
MAX_RELATED_BYTES = 20 * 1024
MAX_LINES_PER_BLOCK = 20
MAX_LINES_PER_RELATED_FILE = 12
MAX_CANDIDATE_FILES = 64
MAX_CANDIDATE_BYTES = 64 * 1024
DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
RELATIONSHIPS = {"enclosing", "caller", "helper", "test", "citation"}


def related_size(blocks):
    return len(json.dumps(blocks, indent=2, ensure_ascii=False).encode("utf-8"))


def excerpt_lines(lines, first, last):
    return [
        {"line": number, "text": line[:MAX_LINE_CHARS], "truncated": len(line) > MAX_LINE_CHARS}
        for number, line in enumerate(lines[first - 1:last], start=first)
    ]


def _parse(lines):
    try:
        return ast.parse("\n".join(lines))
    except (SyntaxError, RecursionError, ValueError):
        return None


def module_names(path):
    parts = PurePosixPath(path).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return [parts, *(parts[index + 1:] for index, part in enumerate(parts) if part == "src")]


def _first_line(node):
    return min([node.lineno, *(decorator.lineno for decorator in getattr(node, "decorator_list", ()))])


def _enclosing(tree, line):
    nodes = [node for node in ast.walk(tree) if isinstance(node, DEFINITIONS)
             and _first_line(node) <= line <= node.end_lineno]
    nodes.sort(key=lambda node: (_first_line(node), -node.end_lineno))
    return nodes


def _dotted(node):
    attributes = []
    while isinstance(node, ast.Attribute):
        attributes.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return (node.id, *reversed(attributes))
    return ()


@dataclass
class Module:
    path: str
    lines: list[str]
    tree: ast.Module

    @cached_property
    def imports(self):
        package = module_names(self.path)[-1]
        if PurePosixPath(self.path).stem != "__init__":
            package = package[:-1]
        bindings = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = tuple(alias.name.split("."))
                    bindings[(alias.asname,) if alias.asname else name] = name
            elif isinstance(node, ast.ImportFrom):
                if node.level > len(package):
                    continue
                prefix = package[:len(package) - node.level + 1] if node.level else ()
                name = tuple(node.module.split(".")) if node.module else ()
                for alias in node.names:
                    if alias.name != "*":
                        bindings[(alias.asname or alias.name,)] = (*prefix, *name, alias.name)
        return bindings

    def references(self, tree, *, calls_only=False):
        bindings = self.imports
        for node in ast.walk(tree):
            if calls_only and not isinstance(node, ast.Call):
                continue
            parts = _dotted(node.func if isinstance(node, ast.Call) else node)
            for length in range(len(parts), 0, -1):
                if parts[:length] in bindings:
                    yield (*bindings[parts[:length]], *parts[length:]), node.lineno
                    break


def _is_test_path(path):
    path = PurePosixPath(path)
    return "tests" in path.parts or path.stem.startswith("test_") or path.stem.endswith("_test")


class CommittedRelatedContext:
    """Read nearby definitions, direct callers, and tests from the selected commit."""

    def __init__(self, repository, revision):
        self.repository = repository
        self.revision = revision
        self.blobs = {}
        self.modules = {}
        self.loaded = {}

    def _index(self):
        for path, mode, object_id, size in self.repository.tree_blobs(self.revision):
            if mode not in {"100644", "100755"} or not is_python_source(path):
                continue
            if int(size) > MAX_CANDIDATE_BYTES or len(path) > 4096:
                continue
            self.blobs[path] = object_id
            for name in module_names(path):
                if name:
                    self.modules.setdefault(name, []).append(path)

    def _load(self, path):
        if path not in self.loaded and len(self.loaded) < MAX_CANDIDATE_FILES:
            raw = self.repository.output("cat-file", "blob", self.blobs[path])
            lines = raw.split("\n") if raw else []
            tree = _parse(lines)
            self.loaded[path] = Module(path, lines, tree) if tree is not None else None
        return self.loaded.get(path)

    def _helpers(self, primary, scope):
        for qualified, _ in primary.references(scope):
            for length in range(len(qualified), 0, -1):
                paths = self.modules.get(qualified[:length], [])
                if len(paths) > 1:
                    paths = [path for path in paths if PurePosixPath(path).suffix == ".py"]
                if len(paths) != 1:
                    continue
                if paths[0] == primary.path:
                    break
                module = self._load(paths[0])
                if module is not None and module.lines:
                    name = qualified[length:length + 1]
                    definition = next(
                        (node for node in module.tree.body if isinstance(node, DEFINITIONS) and (node.name,) == name),
                        None,
                    )
                    yield module, "helper", _first_line(definition) if definition else 1, (
                        definition.end_lineno if definition else min(len(module.lines), MAX_LINES_PER_BLOCK)
                    )
                break

    def _callers_and_tests(self, primary, outer):
        targets = {(*name, *((outer.name,) if outer else ())) for name in module_names(primary.path) if name}
        related = set(targets)
        paths = sorted(
            self.blobs.keys() - {primary.path},
            key=lambda path: (PurePosixPath(path).parent != PurePosixPath(primary.path).parent, path),
        )
        test_paths = [path for path in paths if _is_test_path(path)]
        source_paths = [path for path in paths if not _is_test_path(path)]
        test_budget = min(len(test_paths), MAX_CANDIDATE_FILES // 3)
        source_budget = max(0, MAX_CANDIDATE_FILES - test_budget - len(self.loaded))
        for path in source_paths[:source_budget]:
            module = self._load(path)
            if module is None:
                continue
            for name, line in module.references(module.tree, calls_only=True):
                if any(name[:len(target)] == target for target in targets):
                    boundary = _enclosing(module.tree, line)
                    if boundary:
                        related.update((*prefix, boundary[0].name) for prefix in module_names(path) if prefix)
                    yield self._location(module, "caller", line, boundary)
                    break
        fallback_names = {f"test_{PurePosixPath(primary.path).stem}", f"{PurePosixPath(primary.path).stem}_test"}
        test_paths.sort(key=lambda path: (PurePosixPath(path).stem not in fallback_names, path))
        for path in test_paths:
            module = self._load(path)
            if module is None:
                continue
            for name, line in module.references(module.tree, calls_only=True):
                if any(name[:len(target)] == target for target in related):
                    yield self._location(module, "test", line, _enclosing(module.tree, line))
                    break
            else:
                if PurePosixPath(path).stem in fallback_names:
                    test = next((node for node in module.tree.body
                                 if isinstance(node, DEFINITIONS) and node.name.startswith("test")), None)
                    if test:
                        yield self._location(module, "test", test.lineno, [test])

    @staticmethod
    def _location(module, relationship, line, boundary):
        node = boundary[-1] if boundary else None
        first = _first_line(node) if node else max(1, line - 2)
        last = node.end_lineno if node else min(len(module.lines), line + 2)
        if line >= first + MAX_LINES_PER_RELATED_FILE:
            first = max(first, line - 4)
        return module, relationship, first, last

    @staticmethod
    def _sibling_caller(primary, boundary, start, end):
        """Find a short, complete example of the same method call in this class."""
        if len(boundary) < 2 or not isinstance(boundary[-2], ast.ClassDef):
            return None
        owner, current = boundary[-2:]
        if not isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)) or end > current.end_lineno:
            return None

        def calls(method):
            args = method.args.posonlyargs + method.args.args
            if not args or args[0].arg != "self":
                return
            pending = list(method.body)
            while pending:
                node = pending.pop()
                if isinstance(node, (*DEFINITIONS, ast.Lambda)):
                    continue
                if isinstance(node, ast.Call):
                    parts = _dotted(node.func)
                    if len(parts) == 2 and parts[0] == "self":
                        yield parts[1], node.lineno
                pending.extend(ast.iter_child_nodes(node))

        targets = {name for name, line in calls(current) if start <= line <= end}
        if not targets:
            return None
        examples = []
        for method in owner.body:
            if method is current or not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            first = _first_line(method)
            length = method.end_lineno - first + 1
            if length <= MAX_LINES_PER_RELATED_FILE and any(name in targets for name, _ in calls(method)):
                examples.append((length, first, method.end_lineno))
        if examples:
            _, first, last = min(examples)
            return primary, "caller", first, last
        return None

    def build(self, path, lines, finding_line, finding_end=None):
        tree = _parse(lines)
        if tree is None:
            return []
        primary = Module(path, lines, tree)
        boundary = _enclosing(tree, finding_line)
        self._index()
        candidates = []
        if boundary:
            first = _first_line(boundary[-1])
            end = finding_end or finding_line
            # Replace a prefix that cannot reach the target with a complete usage example.
            example = None
            if end >= first + MAX_LINES_PER_BLOCK:
                example = self._sibling_caller(primary, boundary, finding_line, end)
            candidates.append(example or (primary, "enclosing", first, boundary[-1].end_lineno))
        helpers = list(self._take_distinct(self._helpers(primary, boundary[-1] if boundary else tree), 2))
        matches = list(self._callers_and_tests(primary, boundary[0] if boundary else None))
        callers = list(self._take_distinct((item for item in matches if item[1] == "caller"), 2))
        tests = list(self._take_distinct((item for item in matches if item[1] == "test"), 2))
        # Give each relationship a slot before adding extra excerpts of any one kind.
        for index in range(2):
            candidates.extend(group[index] for group in (helpers, callers, tests) if index < len(group))
        return self._bounded(candidates)

    @staticmethod
    def _take_distinct(candidates, limit):
        seen = set()
        for module, relationship, first, last in candidates:
            key = (module.path, first, last)
            if key in seen:
                continue
            seen.add(key)
            yield module, relationship, first, last
            if len(seen) == limit:
                break

    @staticmethod
    def _bounded(candidates):
        result = []
        remaining = MAX_RELATED_LINES
        candidates = candidates[:MAX_RELATED_EXCERPTS]
        for index, (module, relationship, first, last) in enumerate(candidates):
            if not remaining:
                break
            slots = len(candidates) - index
            used = related_size(result)
            allowance = (MAX_RELATED_BYTES - used) // slots
            limit = MAX_LINES_PER_BLOCK if relationship == "enclosing" else MAX_LINES_PER_RELATED_FILE
            cap = min(last, first + min(remaining // slots, limit) - 1)
            block = {
                "path": module.path, "relationship": relationship,
                "start_line": first, "end_line": cap,
                "excerpts": excerpt_lines(module.lines, first, cap), "truncated": cap < last,
            }
            while block["excerpts"] and related_size([*result, block]) - used > allowance:
                block["excerpts"].pop()
                block["end_line"] -= 1
                block["truncated"] = True
            if block["excerpts"]:
                result.append(block)
                remaining -= len(block["excerpts"])
        return result
