"""Trace an argument's declared type to an operation that type does not support."""

import ast

from .behavior import BehaviorProbe
from .related import _dotted

# These are known built-in shapes, never classes imported from a checkout.
TYPES = {t.__name__: t for t in (object, bool, int, float, complex, str, bytes, tuple, list, set, dict)}
MAX_CALLS = 2
MAX_STEPS = 256


def _kinds(annotation):
    """Unpack only explicit type alternatives, without evaluating annotations."""
    if isinstance(annotation, ast.Name) and annotation.id in TYPES:
        yield TYPES[annotation.id]
    elif isinstance(annotation, ast.Constant) and annotation.value is None:
        yield type(None)
    elif isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        yield from _kinds(annotation.left)
        yield from _kinds(annotation.right)
    elif isinstance(annotation, ast.Subscript):
        base = _dotted(annotation.value)
        if base in {("Optional",), ("typing", "Optional")}:
            yield type(None)
            yield from _kinds(annotation.slice)
        elif base in {("Union",), ("typing", "Union")} and isinstance(annotation.slice, ast.Tuple):
            for alternative in annotation.slice.elts:
                yield from _kinds(alternative)
        elif base in {("tuple",), ("list",), ("dict",), ("set",)}:
            yield TYPES[base[0]]


def _inputs(fn):
    positional = fn.args.posonlyargs + fn.args.args
    defaults = [None] * (len(positional) - len(fn.args.defaults)) + fn.args.defaults
    for arg, default in zip(positional + fn.args.kwonlyargs, defaults + fn.args.kw_defaults):
        kinds = dict.fromkeys(_kinds(arg.annotation))
        if isinstance(default, ast.Constant) and default.value is None:
            yield arg.arg, type(None), "defaults to None"
            kinds.pop(type(None), None)
        for kind in kinds:
            label = "None" if kind is type(None) else kind.__name__
            yield arg.arg, kind, f"accepts {label} by annotation"


def _guard(test, names, kind, classes):
    """Only skip branches known to be unreachable for this input."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        answer = _guard(test.operand, names, kind, classes)
        return None if answer is None else not answer
    if isinstance(test, ast.BoolOp):
        stop = isinstance(test.op, ast.Or)
        for operand in test.values:
            result = _guard(operand, names, kind, classes)
            if result is None or result == stop:
                return result
        return not stop
    if isinstance(test, ast.Name) and test.id in names and kind is type(None):
        return False
    if (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id in names
            and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Is, ast.IsNot))
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None):
        return (kind is type(None)) == isinstance(test.ops[0], ast.Is)
    if (isinstance(test, ast.Call) and _dotted(test.func) == ("isinstance",) and len(test.args) == 2
            and isinstance(test.args[0], ast.Name) and test.args[0].id in names
            and isinstance(test.args[1], ast.Name)):
        name = test.args[1].id
        if name in TYPES:
            return issubclass(kind, TYPES[name])
        if name in classes:
            return False
    return None


def _unsupported(node, names, kind):
    """Compare required operations with a plain instance of a known type."""
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in names:
            return "calling it raises TypeError"
    elif isinstance(node.value, ast.Name) and node.value.id in names:
        if isinstance(node, ast.Attribute) and not hasattr(kind, node.attr):
            return f"reading .{node.attr} raises AttributeError"
        if isinstance(node, ast.Subscript) and not hasattr(kind, "__getitem__"):
            return "indexing it raises TypeError"


class ArgumentFlow:
    """Follow a value through simple assignments and statically resolved calls."""

    def __init__(self, tree):
        self.tree = tree
        self.functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.classes = {n.name for n in tree.body if isinstance(n, ast.ClassDef) and not n.keywords}
        self.remaining = MAX_STEPS

    def _expression(self, expr, names, kind, methods, local, depth):
        if isinstance(expr, ast.IfExp):
            branch = _guard(expr.test, names, kind, self.classes)
            if branch is None:
                return
            expr = expr.body if branch else expr.orelse
        if isinstance(expr, ast.BoolOp):
            for operand in expr.values:
                hit = self._expression(operand, names, kind, methods, local, depth)
                if hit:
                    return hit
                if _guard(operand, names, kind, self.classes) != isinstance(expr.op, ast.And):
                    return
            return
        if not isinstance(expr, (ast.Call, ast.Attribute, ast.Subscript, ast.Compare, ast.BinOp,
                                 ast.Tuple, ast.List, ast.UnaryOp, ast.keyword)):
            return
        self.remaining -= 1
        if self.remaining < 0:
            return
        if isinstance(expr, (ast.Call, ast.Attribute, ast.Subscript)):
            failure = _unsupported(expr, names, kind)
            if failure:
                return [expr], failure
        for child in ast.iter_child_nodes(expr):
            if self.remaining <= 0:
                return
            hit = self._expression(child, names, kind, methods, local, depth)
            if hit:
                return hit
        if not isinstance(expr, ast.Call) or depth >= MAX_CALLS:
            return
        callee = _dotted(expr.func)
        bound = len(callee) == 2 and callee[0] == "self"
        if bound:
            target = methods.get(callee[1])
        elif len(callee) == 1:
            target = local.get(callee[0], self.functions.get(callee[0]))
        else:
            return
        if not target or target.decorator_list or any(isinstance(a, ast.Starred) for a in expr.args):
            return
        args = target.args
        params = (args.posonlyargs + args.args)[int(bound):]
        bindings = [(p.arg, a) for p, a in zip(params, expr.args)]
        named = {p.arg for p in args.args + args.kwonlyargs}
        bindings.extend((kw.arg, kw.value) for kw in expr.keywords if kw.arg in named)
        for param, arg in bindings:
            if isinstance(arg, ast.Name) and arg.id in names:
                hit = self._trace(target, param, kind, methods if bound else {}, depth + 1)
                if hit:
                    chain, failure = hit
                    return [expr, target, *chain], failure

    def _trace(self, fn, name, kind, methods, depth=0):
        local, names = {}, {name}
        pending = list(reversed(fn.body))
        while pending:
            stmt = pending.pop()
            self.remaining -= 1
            if self.remaining < 0:
                return
            if isinstance(stmt, ast.FunctionDef):
                local[stmt.name] = stmt
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                continue
            if isinstance(stmt, ast.If):
                hit = self._expression(stmt.test, names, kind, methods, local, depth)
                if hit:
                    return hit
                branch = _guard(stmt.test, names, kind, self.classes)
                if branch is None:
                    return
                pending.extend(reversed(stmt.body if branch else stmt.orelse))
                continue
            if isinstance(stmt, ast.AnnAssign):
                if stmt.value is None:
                    continue
                stmt = ast.Assign(targets=[stmt.target], value=stmt.value)
            if not isinstance(stmt, (ast.Assign, ast.Return, ast.Expr)):
                return
            value = stmt.value
            if isinstance(value, ast.IfExp):
                branch = _guard(value.test, names, kind, self.classes)
                if branch is None:
                    return
                value = value.body if branch else value.orelse
            hit = self._expression(value, names, kind, methods, local, depth)
            if hit or isinstance(stmt, ast.Return):
                return hit
            if isinstance(stmt, ast.Assign):
                alias = isinstance(value, ast.Name) and value.id in names
                for target in stmt.targets:
                    if not isinstance(target, ast.Name):
                        return
                    if alias:
                        names.add(target.id)
                    else:
                        names.discard(target.id)
                if not names:
                    return

    def _probe(self, path, fn, methods):
        self.remaining = MAX_STEPS
        for name, kind, declaration in _inputs(fn):
            if self.remaining <= 0:
                break
            hit = self._trace(fn, name, kind, methods)
            if not hit:
                continue
            chain, failure = hit
            spans = [(fn.lineno, min(fn.end_lineno, fn.lineno + 5))]
            scope = fn
            for node in chain:
                if isinstance(node, ast.FunctionDef):
                    scope = node
                spans.append((max(scope.lineno, node.lineno - 3), min(scope.end_lineno, node.lineno + 1)))
            operation = chain[0].lineno
            last = chain[-1].lineno
            support = last if last != operation else fn.lineno
            sample = "None" if kind is type(None) else f"{kind.__name__}()"
            trace = (f"{name} {declaration}. With {name}={sample}, the value reaches line {last} where "
                     f"{failure}. Check that the path is reachable and this input is supported.")
            probe = BehaviorProbe(path, operation, f"Argument flow in {fn.name}"[:160], trace[:300],
                                  tuple(spans), (support, support) if support != operation else None)
            # For a shared operation retain the entry point with the most context.
            return (last, kind), (-len(chain), fn.name), probe

    def probes(self, path):
        best = {}
        for node in self.tree.body:
            if isinstance(node, ast.ClassDef):
                methods = {fn.name: fn for fn in node.body if isinstance(fn, ast.FunctionDef)}
                functions = methods.values()
            elif isinstance(node, ast.FunctionDef):
                methods, functions = {}, (node,)
            else:
                continue
            for fn in functions:
                candidate = self._probe(path, fn, methods)
                if candidate:
                    key, rank, probe = candidate
                    if key not in best or rank < best[key][0]:
                        best[key] = rank, probe
        for _, probe in sorted(best.values(), key=lambda item: item[0]):
            yield probe
