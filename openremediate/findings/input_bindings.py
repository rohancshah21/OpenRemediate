"""Recover literal inputs from committed tests without importing their modules."""

import ast
from copy import deepcopy

from .related import _dotted


def _literal(node):
    try:
        value = ast.literal_eval(node)
        return node if len(repr(value)) <= 180 else None
    except (ValueError, TypeError, RecursionError):
        return None


def fixtures(tree):
    """Only local fixtures with a single constant return and no dependencies."""
    values = {}
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or len(fn.decorator_list) != 1:
            continue
        decorator = fn.decorator_list[0]
        if isinstance(decorator, ast.Call) and not decorator.args and not decorator.keywords:
            decorator = decorator.func
        if _dotted(decorator) not in {("pytest", "fixture"), ("fixture",)}:
            continue
        if fn.args.args or fn.args.kwonlyargs or fn.args.posonlyargs or len(fn.body) != 1:
            continue
        stmt = fn.body[0]
        if isinstance(stmt, ast.Return) and _literal(stmt.value) is not None:
            values[fn.name] = stmt.value
    return values


def parameters(fn):
    marks = [d for d in fn.decorator_list if isinstance(d, ast.Call)
             and _dotted(d.func)[-2:] == ("mark", "parametrize")]
    if not marks:
        yield {}
        return
    if len(marks) != 1:
        return
    mark, = marks
    if len(mark.args) != 2 or any(k.arg in (None, "indirect") for k in mark.keywords):
        return
    names, cases = mark.args
    if not isinstance(names, ast.Constant) or not isinstance(names.value, str):
        return
    keys = [key.strip() for key in names.value.split(",")]
    if not all(k.isidentifier() for k in keys) or not isinstance(cases, (ast.List, ast.Tuple)):
        return
    for row in cases.elts:
        if isinstance(row, ast.Call) and _dotted(row.func) == ("pytest", "param"):
            if any(k.arg != "id" for k in row.keywords):
                continue
            items = row.args
        elif len(keys) == 1:
            items = [row]
        elif isinstance(row, (ast.List, ast.Tuple)):
            items = row.elts
        else:
            continue
        if len(keys) == len(items) and all(_literal(v) is not None for v in items):
            yield dict(zip(keys, items))


class BindInputs(ast.NodeTransformer):
    def __init__(self, values):
        self.values = values

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load) and node.id in self.values:
            return deepcopy(self.values[node.id])
        return node


def cases(fn, local):
    """Bind parameters in straight-line tests, stopping at ambiguous writes."""
    args = {a.arg for a in (*fn.args.args, *fn.args.posonlyargs, *fn.args.kwonlyargs)}
    for row in parameters(fn):
        values = {key: value for key, value in local.items() if key in args}
        values.update(row)
        if not values:
            yield fn.body
            continue
        body = []
        for stmt in fn.body:
            if any(isinstance(n, (ast.Lambda, ast.comprehension, ast.NamedExpr)) for n in ast.walk(stmt)):
                break
            if not isinstance(stmt, (ast.Assign, ast.Assert, ast.Expr, ast.With)):
                break
            body.append(BindInputs(values).visit(deepcopy(stmt)))
            for n in ast.walk(stmt):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    values.pop(n.id, None)
        yield body
