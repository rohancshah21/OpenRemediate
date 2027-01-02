"""Pinned repository evidence for functional URL review."""

import ast
from collections import Counter, defaultdict

from openremediate.scope import is_behavior_document

from .composition import CompositionIndex
from .context import MAX_SOURCE_BYTES, blob_lines
from .documented import FUNCTIONS, DocumentedExamples, Example
from .example_facts import literal_example_fact
from .input_bindings import cases, fixtures
from .properties import document_relations, relations
from .related import Module, _dotted, _is_test_path, _parse


class EvidenceIndex(DocumentedExamples):
    """Keep linked observations separate from model predictions."""

    def __init__(self, modules):
        super().__init__(modules)
        self.composition = CompositionIndex(modules)
        self.relations = {}
        self.callables = {**self.constructors, **self.targets}
        for name in self.constructors.keys() & self.targets.keys():
            self.callables.pop(name)
        self.inventory = Counter()
        self.files = Counter()
        self.support = Counter()
        self.rejected = Counter()
        self.outcomes = Counter()
        self.unresolved = defaultdict(list)
        self.mismatches = defaultdict(list)

    def _raises(self, path, statements, bindings):
        for stmt in statements:
            if not isinstance(stmt, ast.With) or len(stmt.items) != 1 or len(stmt.body) != 1:
                continue
            guard, body = stmt.items[0].context_expr, stmt.body[0]
            if not isinstance(guard, ast.Call) or len(guard.args) != 1:
                continue
            name = _dotted(guard.func)
            resolved = (*bindings.get(name[:1], name[:1]), *name[1:])
            if resolved != ("pytest", "raises") or not _dotted(guard.args[0]):
                continue
            if not isinstance(body, ast.Expr) or not isinstance(body.value, ast.Call):
                continue
            example = Example(path, stmt.lineno, stmt.end_lineno, "raises",
                              ast.unparse(body.value), ast.unparse(guard.args[0]))
            yield self._link(example, body, bindings)

    def _identity_examples(self, path, statements, bindings):
        for stmt in statements:
            if not isinstance(stmt, ast.Assert) or not isinstance(stmt.test, ast.Compare):
                continue
            comparison = stmt.test
            if len(comparison.ops) != 1 or not isinstance(comparison.ops[0], ast.Is):
                continue
            value = comparison.comparators[0]
            if not isinstance(value, ast.Constant) or type(value.value) not in (type(None), bool):
                continue
            example = Example(path, stmt.lineno, stmt.end_lineno, "identity",
                              ast.unparse(comparison.left), repr(value.value))
            yield self._link(example, comparison.left, bindings)

    def _test_examples(self, path, lines):
        tree = _parse(lines)
        if tree is None:
            self.rejected["parse_error"] += 1
            return
        self.composition.collect(path, lines, tree)
        local = fixtures(tree)
        imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        for fn in ast.walk(tree):
            if not isinstance(fn, FUNCTIONS) or not fn.name.startswith("test"):
                continue
            bindings = Module(path, lines, ast.Module(body=[*imports, *fn.body])).imports
            shadowed = {a.arg for a in (*fn.args.args, *fn.args.posonlyargs, *fn.args.kwonlyargs)}
            shadowed.update(n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
            bindings = {k: v for k, v in bindings.items() if k[0] not in shadowed}
            for statements in cases(fn, local):
                self.composition.functions.collect(path, statements, bindings, self.composition.jobs)
                for relation in relations(path, statements, bindings, self.callables):
                    self.relations.setdefault(relation.key, relation)
                yield from self._raises(path, statements, bindings)
                yield from self._identity_examples(path, statements, bindings)
                for example, body in self._assertions(path, statements):
                    yield self._link(example, body, bindings)

    def load(self, repository, entries):
        for path, mode, blob, size in entries:
            if is_behavior_document(path):
                kind, extract = "documents", self._document_examples
            elif path.endswith(".py") and _is_test_path(path):
                kind, extract = "tests", self._test_examples
            else:
                continue
            self.inventory[kind] += 1
            if mode not in {"100644", "100755"} or size > MAX_SOURCE_BYTES:
                self.rejected["unsupported_file"] += 1
                continue
            lines = self.modules.get(path) or blob_lines(repository, blob)
            if not lines:
                self.rejected["empty_or_binary"] += 1
                continue
            self.files[kind] += 1
            if kind == "documents":
                for relation in document_relations(path, lines, self.callables):
                    self.relations.setdefault(relation.key, relation)
            for linked in extract(path, lines):
                if linked:
                    self.support[kind] += 1
                    self.modules[path] = lines
                else:
                    self.rejected["unresolved_binding"] += 1
        self._compare()

    def _compare(self):
        by_file = defaultdict(list)
        for key in self.examples:
            by_file[key[0]].append(key)
        for path, keys in by_file.items():
            tree = _parse(self.modules[path])
            visible = range(1, len(self.modules[path]) + 1)
            for key in keys:
                for example in self.examples[key]:
                    if example.kind == "raises":
                        self.outcomes["expected_exception"] += 1
                        self.unresolved[key].append(example)
                        continue
                    fact = literal_example_fact(tree, key[1], visible, example.expression, example.setup)
                    if fact is None:
                        self.outcomes["unsupported"] += 1
                        if example.expected is not None:
                            self.unresolved[key].append(example)
                    elif example.option or example.disagrees(fact["actual"]):
                        self.outcomes["option" if example.option else "discrepancy"] += 1
                        self.mismatches[key].append((example, fact))
                    else:
                        self.outcomes["matched"] += 1

    def summary(self):
        return {"files_found": dict(self.inventory), "files_read": dict(self.files),
                "linked_from_files": dict(self.support),
                "linked_examples": sum(self.outcomes.values()),
                "linked_targets": len(self.examples), "static_results": dict(self.outcomes),
                "skipped": dict(self.rejected)}
