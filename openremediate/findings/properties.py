"""Collect independently asserted, unary Python API relations without importing a project."""

import ast
from dataclasses import asdict, dataclass

from .related import _dotted


@dataclass(frozen=True)
class Relation:
    path: str
    start_line: int
    end_line: int
    left: tuple[str, ...]
    right: tuple[str, ...]
    seed: str

    @property
    def key(self):
        return self.left, self.right, self.seed

    def describe(self):
        def apply(names):
            value = "x"
            for name in names:
                value = f"{name}({value})"
            return value

        return {**asdict(self), "relation": f"{apply(self.left)} == {apply(self.right)}"}


def _chain(expr, bindings, values, targets):
    """Resolve only literal data and uniquely imported project calls, in source order."""
    if isinstance(expr, ast.Name):
        return values[expr.id]
    if not isinstance(expr, ast.Call):
        return (), repr(ast.literal_eval(expr))
    if len(expr.args) != 1 or expr.keywords:
        raise ValueError
    parts = _dotted(expr.func)
    names, seed = _chain(expr.args[0], bindings, values, targets)
    if names and parts in {("list",), ("tuple",), ("str",), ("bytes",)} and parts not in bindings:
        return (*names, f"builtins.{parts[0]}"), seed
    for size in reversed(range(1, len(parts) + 1)):
        if prefix := bindings.get(parts[:size]):
            symbol = (*prefix, *parts[size:])
            if len(targets.get(symbol, ())) == 1 and not any(x.startswith("__") for x in symbol):
                return (*names, ".".join(symbol)), seed
            break
    raise ValueError


def relations(path, statements, bindings, targets):
    """Follow straight-line assignments. Unknown statements invalidate prior setup."""
    values = {}
    first = None
    for stmt in statements:
        try:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                key = stmt.targets[0].id
                values[key] = _chain(stmt.value, bindings, values, targets)
                first = first or stmt.lineno
                continue
            test = stmt.test if isinstance(stmt, ast.Assert) else None
            if not isinstance(test, ast.Compare) or len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq):
                raise ValueError
            left, seed = _chain(test.left, bindings, values, targets)
            right, other = _chain(test.comparators[0], bindings, values, targets)
            if not left:
                left, right = right, left
            if (seed == other and left != right and len(left) + len(right) >= 2
                    and len(seed) <= 256 and len(left) + len(right) <= 8):
                yield Relation(path, first or stmt.lineno, stmt.end_lineno, left, right, seed)
        except (ValueError, KeyError, RecursionError, TypeError):
            pass
        values.clear()
        first = None


def document_relations(path, lines, targets):
    """Reconstruct adjacent single-line doctest setup and expected literal output."""
    bindings, statements = {}, []
    for i, line in enumerate(lines, 1):
        if not line.strip().startswith(">>> "):
            statements.clear()
            if not line.strip():
                bindings.clear()
            continue
        try:
            stmt, = ast.parse(line.strip()[4:]).body
            ast.increment_lineno(stmt, i - 1)
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    if isinstance(stmt, ast.Import):
                        name = alias.asname or alias.name.split(".")[0]
                        bindings[(name,)] = tuple(alias.name.split(".")) if alias.asname else (name,)
                    elif stmt.module and not stmt.level:
                        bindings[(alias.asname or alias.name,)] = (*stmt.module.split("."), alias.name)
            elif isinstance(stmt, ast.Assign):
                statements.append(stmt)
            elif isinstance(stmt, ast.Expr) and i < len(lines):
                want = ast.parse(lines[i].strip(), mode="eval").body
                ast.literal_eval(want)
                check = ast.Assert(ast.Compare(stmt.value, [ast.Eq()], [want]), lineno=i, end_lineno=i + 1)
                yield from relations(path, [*statements, check], bindings, targets)
                statements.clear()
            else:
                statements.clear()
        except (ValueError, SyntaxError, TypeError, RecursionError):
            statements.clear()
