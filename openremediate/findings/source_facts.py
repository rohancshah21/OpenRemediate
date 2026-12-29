"""Bounded observations about calls and values in committed Python source."""

import ast
import json
from pathlib import PurePosixPath

from .related import _parse

MAX_FACTS = 12
MAX_FACT_BYTES = 2400
LITERAL_TYPES = (str, bool, int, type(None))
SOURCE_FACT_GUIDANCE = (
    "\nSource facts are observations with path and line references. Use them to check which values "
    "reach each call. A preceding assignment is a lexical hint. Base security conclusions on the "
    "supplied code and cite the decisive lines."
)


def literal(node):
    return isinstance(node, ast.Constant) and type(node.value) in LITERAL_TYPES


class SourceFacts:
    def __init__(self, modules):
        self.trees = {path: tree for path, lines in modules.items() if (tree := _parse(lines)) is not None}

    def _bindings(self, path, call, visible):
        """Map an unshadowed, directly imported sibling function's positional inputs."""
        if not isinstance(call.func, ast.Name) or call.keywords or any(isinstance(a, ast.Starred) for a in call.args):
            return None
        tree = self.trees[path]
        name = call.func.id
        imports = [(node, alias) for node in tree.body if isinstance(node, ast.ImportFrom)
                   for alias in node.names if (alias.asname or alias.name) == name]
        if len(imports) != 1:
            return None
        node, alias = imports[0]
        if (node.level > 1 or not node.module or "." in node.module or node.lineno >= call.lineno
                or not all(line in visible[path] for line in range(node.lineno, node.end_lineno + 1))):
            return None
        if any(
            (isinstance(item, ast.Name) and item.id == name and isinstance(item.ctx, (ast.Store, ast.Del)))
            or (isinstance(item, ast.arg) and item.arg == name)
            or (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and item.name == name)
            or (isinstance(item, ast.alias) and item is not alias and (item.asname or item.name.split(".")[0]) == name)
            or (isinstance(item, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and item.name == name)
            for item in ast.walk(tree)
        ):
            return None
        sibling = (PurePosixPath(path).parent / f"{node.module}.py").as_posix()
        if sibling not in visible or sibling not in self.trees:
            return None
        definitions = [item for item in self.trees[sibling].body
                       if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == alias.name]
        if len(definitions) != 1:
            return None
        target = definitions[0]
        parameters = [item.arg for item in (*target.args.posonlyargs, *target.args.args)]
        if (target.decorator_list or target.lineno not in visible[sibling] or len(parameters) != len(call.args)
                or not all(isinstance(value, (ast.Name, ast.Constant, ast.Attribute, ast.Subscript))
                           for value in call.args)):
            return None
        return {
            "kind": "sibling_import_arguments", "path": path, "line": call.lineno,
            "callee": name, "import_line": node.lineno,
            "definition": {"path": sibling, "line": target.lineno},
            "arguments": dict(zip(parameters, (ast.unparse(value) for value in call.args))),
        }

    def _observations(self, visible):
        for path in visible:
            tree = self.trees.get(path)
            if tree is None:
                continue
            assignments = {}
            top_level_calls = {
                node.value for node in tree.body
                if isinstance(node, (ast.Assign, ast.Expr)) and isinstance(node.value, ast.Call)
            }
            for node in tree.body:
                if isinstance(node, ast.Assign) and literal(node.value):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            assignments.setdefault(target.id, []).append(node)
            for call in sorted((node for node in ast.walk(tree) if isinstance(node, ast.Call)),
                               key=lambda item: (item.lineno, item.col_offset)):
                if not all(line in visible[path] for line in range(call.lineno, call.end_lineno + 1)):
                    continue
                if binding := self._bindings(path, call, visible):
                    yield binding
                for keyword in call.keywords:
                    if keyword.arg is None:
                        continue
                    value = keyword.value
                    fact = {"path": path, "line": call.lineno, "callee": ast.unparse(call.func),
                            "keyword": keyword.arg}
                    if literal(value):
                        yield {**fact, "kind": "literal_keyword", "value": value.value}
                    elif call in top_level_calls and isinstance(value, ast.Name):
                        hints = [item for item in assignments.get(value.id, [])
                                 if item.lineno < call.lineno and item.lineno in visible[path]]
                        if len(hints) == 1:
                            yield {**fact, "kind": "preceding_module_assignment", "name": value.id,
                                   "assignment_line": hints[0].lineno, "literal": hints[0].value.value}

    def select(self, blocks):
        visible = {}
        for block in blocks:
            for excerpt in (*block["excerpts"], *block.get("module_imports", [])):
                if not excerpt["truncated"]:
                    visible.setdefault(block["path"], set()).add(excerpt["line"])
        chosen = []
        # Keep call relationships and configuration switches when the table is crowded.
        observations = sorted(self._observations(visible), key=lambda fact: (
            fact["kind"] != "sibling_import_arguments",
            type(fact.get("value")) is not bool,
            fact["kind"] != "preceding_module_assignment",
        ))
        for fact in observations:
            entry = {"id": f"F{len(chosen) + 1}", **fact}
            if len(json.dumps([*chosen, entry]).encode()) <= MAX_FACT_BYTES:
                chosen.append(entry)
            if len(chosen) >= MAX_FACTS:
                break
        return chosen
