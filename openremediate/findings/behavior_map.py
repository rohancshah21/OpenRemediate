"""Static, intraprocedural summaries. No imports or execution of project code."""

import ast
import dis
from collections import defaultdict
from itertools import pairwise
from types import CodeType

from .related import Module

JUMPS = set(getattr(dis, "hasjump", dis.hasjrel + dis.hasjabs))
TERMINATORS = {"RETURN_VALUE", "RETURN_CONST", "RAISE_VARARGS", "RERAISE"}


def _accesses(op):
    """Expand fused instructions on Python 3.13+ in execution order."""
    name = op.opname
    if isinstance(op.argval, tuple) and "_FAST_" in name and name.endswith("_FAST"):
        for action, var in zip(name.split("_FAST_"), op.argval):
            yield action.split("_")[0], var
    elif name.startswith(("LOAD_FAST", "STORE_FAST", "DELETE_FAST")):
        yield name.split("_")[0], op.argval
        if name == "LOAD_FAST_AND_CLEAR":
            yield "DELETE", op.argval
    elif name in {"LOAD_NAME", "STORE_NAME", "DELETE_NAME", "LOAD_DEREF", "STORE_DEREF", "DELETE_DEREF"}:
        yield name.split("_")[0], op.argval


def _flow(code):
    """Find possible reaching writes on normal paths, stopping at each overwrite."""
    ops = list(dis.get_instructions(code))
    predecessors = defaultdict(set)
    blocks = {0}
    branches = []
    lines = {op.offset: op.positions.lineno for op in ops}
    for op, after in pairwise(ops):
        jump = op.opcode in JUMPS
        if jump or op.opname in TERMINATORS:
            blocks.add(after.offset)
        if jump:
            blocks.add(op.argval)
            if not op.opname.startswith("JUMP") or "IF" in op.opname:
                branches.append([lines[op.offset], lines[after.offset], lines.get(op.argval)])

    last_write = defaultdict(dict)
    pending = set()
    links = set()
    block = 0
    for i, op in enumerate(ops):
        if op.offset in blocks:
            previous = ops[i - 1]
            if i and previous.opname not in TERMINATORS and not (
                previous.opname.startswith("JUMP") and "IF" not in previous.opname
            ):
                predecessors[op.offset].add(block)
            block = op.offset
        if op.opcode in JUMPS:
            predecessors[op.argval].add(block)
        line = lines[op.offset]
        for action, name in _accesses(op):
            if action != "LOAD":
                last_write[block][name] = line if action == "STORE" else None
            elif name not in last_write[block]:
                pending.add((block, name, line))
            elif line and (start := last_write[block][name]):
                links.add((start, line, name))

    for block, name, line in pending:
        if not line:
            continue
        todo = list(predecessors[block])
        visited = set()
        while todo:
            parent = todo.pop()
            if parent in visited:
                continue
            visited.add(parent)
            if name not in last_write[parent]:
                todo.extend(predecessors[parent])
            elif start := last_write[parent][name]:
                links.add((start, line, name))
    return branches, sorted(links)


def _scopes(code):
    decisions, links = _flow(code)
    summary = {"name": code.co_qualname, "line": code.co_firstlineno}
    if decisions:
        summary["branches"] = decisions
    if links:
        summary["write_reads"] = links
    if code.co_exceptiontable:
        summary["exception_edges_omitted"] = True
    yield summary
    for item in code.co_consts:
        if isinstance(item, CodeType):
            yield from _scopes(item)


def summarize(path, tree, code):
    """Retain source locations and syntactic dependencies, not inferred runtime targets."""
    locations = defaultdict(set)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Return, ast.Raise, ast.Yield, ast.YieldFrom, ast.Await, ast.Call)):
            locations[type(node).__name__.lower()].add(node.lineno)
        elif isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            locations["mutation"].add(node.lineno)
    return {
        "imports": sorted({".".join(name) for name in Module(path, [], tree).imports.values()}),
        "sites": {key: sorted(values) for key, values in locations.items()},
        "scopes": list(_scopes(code)),
    }
