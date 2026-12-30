"""Pick a source-backed branch of an oversized Python function."""

import ast
from collections import defaultdict

from .behavior import _walk


def _weight(node):
    if isinstance(node, ast.Assign):
        if any(isinstance(t, (ast.Tuple, ast.List)) for t in node.targets):
            return 5
        if isinstance(node.value, ast.Call):
            return 2
    if isinstance(node, ast.If):
        return 3
    if isinstance(node, (ast.Return, ast.Raise, ast.For, ast.While)):
        return 1
    return 0


def branch_ranges(fn, width=30):
    """Keep a compact header, dominant decision region and its nearby inputs.

    Score executable lines only. Collapsing the docstring lets code deep in
    documented APIs compete with short functions without sending whole pages.
    """
    first = fn.body[0]
    if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)):
        if len(fn.body) == 1:
            return ()
        first = fn.body[1]
    weights = defaultdict(int)
    statements = []
    for node in _walk(fn.body):
        if isinstance(node, ast.stmt):
            statements.append(node)
            weights[node.lineno] += _weight(node)
    # A sliding window avoids scoring every possible line against every AST node.
    left = first.lineno
    score = best = 0
    start = left
    for right in range(left, fn.end_lineno + 1):
        score += weights.get(right, 0)
        if right - left >= width:
            score -= weights.get(left, 0)
            left += 1
        if score > best:
            start, best = left, score
    if not best:
        return ()
    end = min(fn.end_lineno, start + width - 1)
    header_end = min(fn.lineno + 7, fn.body[0].lineno + 1, fn.end_lineno)
    ranges = [(fn.lineno, header_end), (start, end)]
    # Include enclosing conditions and recent assignments read by this window.
    names = {n.id for n in _walk(fn.body) if isinstance(n, ast.Name)
             and isinstance(n.ctx, ast.Load) and start <= n.lineno <= end}
    for stmt in reversed(statements):
        if stmt.lineno >= start:
            continue
        if isinstance(stmt, (ast.If, ast.For, ast.While)) and stmt.end_lineno >= start:
            ranges.append((stmt.lineno, min(stmt.body[0].lineno, stmt.lineno + 2)))
        elif isinstance(stmt, ast.Assign) and stmt.end_lineno < start:
            bound = {t.id for t in stmt.targets if isinstance(t, ast.Name)}
            if not bound & names or stmt.end_lineno - stmt.lineno > 2:
                continue
            ranges.append((stmt.lineno, stmt.end_lineno))
            names -= bound
        if len(ranges) >= 6:
            break
    return tuple(ranges)


def module_bindings(tree):
    """Index potential reads of module data for ranking, without assuming scope resolution."""
    definitions = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    definitions[target.id] = stmt.lineno
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value:
            definitions[stmt.target.id] = stmt.lineno
    return [(definitions[n.id], n.lineno) for n in ast.walk(tree)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in definitions]
