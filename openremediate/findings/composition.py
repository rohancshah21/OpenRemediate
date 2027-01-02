"""Combine independently observed settings for public functions, constructors and methods."""

import ast
from collections import defaultdict
from itertools import combinations

from .related import Module, _dotted, _parse, module_names


def _boundary(annotation):
    """Distinguish text inputs from callbacks returning text. Reject constrained types."""
    if isinstance(annotation, ast.Name) and annotation.id == "str":
        return "empty_text"
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _boundary(annotation.left) or _boundary(annotation.right)
    if isinstance(annotation, ast.Subscript):
        name = _dotted(annotation.value)[-1:]
        args = getattr(annotation.slice, "elts", [annotation.slice])
        if name in (("Union",), ("Optional",)):
            return next((kind for arg in args if (kind := _boundary(arg))), None)
        if name == ("Callable",) and len(args) == 2 and _boundary(args[1]) == "empty_text":
            return "empty_callback"
    return None


def _options(init):
    args = init.args
    defaulted = args.args[len(args.args) - len(args.defaults):]
    defaulted += [a for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
    return {a.arg: kind for a in defaulted if (kind := _boundary(a.annotation))}


def _literal_args(call):
    if call.keywords:
        return None
    try:
        values = tuple(ast.literal_eval(arg) for arg in call.args)
    except (ValueError, TypeError, RecursionError):
        return None
    return repr(values) if len(repr(values)) <= 256 else None


class CompositionIndex:
    def __init__(self, modules):
        self.functions = FunctionPairs()
        self.apis = {}
        self.instances = {}
        self.jobs = {}
        exports = {}
        for path, lines in modules.items():
            tree = _parse(lines)
            if not tree:
                continue
            module = module_names(path)[-1]
            imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
            for alias, target in Module(path, lines, ast.Module(body=imports)).imports.items():
                exports[(*module, *alias)] = target
            for cls in tree.body:
                if isinstance(cls, ast.FunctionDef):
                    self.functions.add(module, cls)
                if not isinstance(cls, ast.ClassDef):
                    continue
                methods = {f.name: f for f in cls.body if isinstance(f, ast.FunctionDef)}
                if "__init__" not in methods:
                    continue
                self.functions.add(module, methods["__init__"], cls.name)
                options = _options(methods["__init__"])
                if len(options) < 2:
                    continue
                symbol = (*module, cls.name)
                self.apis[symbol] = options, methods
                for stmt in tree.body:
                    if (isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call)
                            and _dotted(stmt.value.func) == (cls.name,) and not stmt.value.args
                            and not stmt.value.keywords and len(stmt.targets) == 1
                            and isinstance(stmt.targets[0], ast.Name)):
                        self.instances[(*module, stmt.targets[0].id)] = symbol
        for alias, target in exports.items():
            if target in self.functions.targets and alias not in self.functions.targets:
                self.functions.targets[alias] = self.functions.targets[target]
        # A package may re-export an instance from a sibling module.
        for path, lines in modules.items():
            if not path.endswith("/__init__.py") or not (tree := _parse(lines)):
                continue
            package = module_names(path)[-1]
            for stmt in tree.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.level == 1 and stmt.module:
                    prefix = (*package, *stmt.module.split("."))
                    for alias in stmt.names:
                        for name, cls in list(self.instances.items()):
                            if name[:-1] == prefix and alias.name in ("*", name[-1]):
                                self.instances[(*package, alias.asname or name[-1])] = cls

    def collect(self, path, lines, tree):
        if not self.apis:
            return
        imports = Module(path, lines, ast.Module(body=[s for s in tree.body if isinstance(
            s, (ast.Import, ast.ImportFrom))])).imports
        owners = {k[0]: self.instances[v] for k, v in imports.items() if len(k) == 1 and v in self.instances}
        factories = {k[0]: v for k, v in imports.items() if len(k) == 1 and v in self.apis}
        # Trace fixture helpers that forward named settings to a known receiver.
        forwarding = defaultdict(dict)
        for fn in tree.body:
            if not isinstance(fn, ast.FunctionDef) or fn.name.startswith("test"):
                continue
            for call in (n for n in ast.walk(fn) if isinstance(n, ast.Call)):
                parts = _dotted(call.func)
                if len(parts) == 2 and parts[0] in owners:
                    owner = owners[parts[0]]
                    if parts[1] in self.apis[owner][1]:
                        for kw in call.keywords:
                            if isinstance(kw.value, ast.Name) and kw.arg:
                                forwarding[fn.name][kw.value.id] = owner, kw.arg

        seen, operations = defaultdict(lambda: defaultdict(dict)), {}
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith("test"):
                continue
            receivers = owners.copy()
            for stmt in fn.body:
                if (isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call)
                        and isinstance(stmt.value.func, ast.Name) and stmt.value.func.id in factories
                        and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)):
                    receivers[stmt.targets[0].id] = factories[stmt.value.func.id]
            for call in (n for n in ast.walk(fn) if isinstance(n, ast.Call)):
                parts = _dotted(call.func)
                if len(parts) == 1:
                    for kw in call.keywords:
                        if parts[0] in factories:
                            owner, option = factories[parts[0]], kw.arg
                        elif kw.arg in forwarding.get(parts[0], {}):
                            owner, option = forwarding[parts[0]][kw.arg]
                        else:
                            continue
                        if option in self.apis[owner][0]:
                            seen[owner][option].setdefault(fn.lineno, call.lineno)
                if len(parts) != 2 or parts[0] not in receivers or parts[1].startswith("_"):
                    continue
                owner = receivers[parts[0]]
                method = self.apis[owner][1].get(parts[1])
                if method and _result_type(method) and (args := _literal_args(call)):
                    operations.setdefault((owner, parts[1]), (args, call.lineno))

        for (owner, method), (args, line) in operations.items():
            for pair in combinations(sorted(seen[owner]), 2):
                first, second = (seen[owner][name] for name in pair)
                # Repeated settings in large test suites should not multiply the work.
                a, b = next(iter(first)), next(iter(second))
                if a == b:
                    if len(first) > 1:
                        a = next(n for n in first if n != b)
                    elif len(second) > 1:
                        b = next(n for n in second if n != a)
                    else:
                        continue
                options = {k: self.apis[owner][0][k] for k in pair}
                self.jobs.setdefault((owner, method, pair), {
                    "factory": ".".join(owner), "method": method, "args": args, "options": options,
                    "returns": _result_type(self.apis[owner][1][method]),
                    "path": path, "lines": [first[a], second[b], line],
                })


def _result_type(fn):
    """Only use simple, explicit return contracts as checks."""
    annotation = fn.returns
    if isinstance(annotation, ast.Subscript):
        annotation = annotation.value
    name = _dotted(annotation)
    if len(name) == 1 and name[0] in {"str", "bytes", "list", "tuple", "dict", "set", "int", "float", "bool"}:
        return name[0]
    return None


def _function_calls(statements):
    """Avoid borrowing calls from exception tests, fixtures or unrelated nested scopes."""
    for stmt in statements:
        if isinstance(stmt, (ast.Assert, ast.Assign, ast.Expr, ast.AnnAssign)):
            for node in ast.walk(stmt):
                if isinstance(node, ast.Call) and node.keywords and all(k.arg for k in node.keywords):
                    yield node


class FunctionPairs:
    """Combine actual keyword values on the same function and compatible positional inputs."""

    def __init__(self):
        self.targets = {}
        self.seeds = defaultdict(dict)
        self.exercised = set()

    def add(self, module, fn, constructor=None):
        name = constructor or fn.name
        if name.startswith("_") or any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(fn)):
            return
        args = fn.args
        names = [a.arg for a in args.args[len(args.args) - len(args.defaults):]]
        names.extend(a.arg for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None)
        if len(names) >= 2:
            self.targets[(*module, name)] = set(names), None if constructor else _result_type(fn)

    def collect(self, path, statements, bindings, jobs):
        for call in _function_calls(statements):
            parts = _dotted(call.func)
            if not parts or parts[:1] not in bindings:
                continue
            key = (*bindings[parts[:1]], *parts[1:])
            name = call.keywords[0].arg
            if key not in self.targets or name not in self.targets[key][0]:
                continue
            try:
                args = tuple(ast.literal_eval(a) for a in call.args)
                settings = {kw.arg: repr(ast.literal_eval(kw.value)) for kw in call.keywords}
            except (ValueError, TypeError, RecursionError):
                continue
            if len(settings) > 1:
                # A test may exercise the exact same pair before or after its single-option examples.
                if len(settings) == 2:
                    ident = (key, None, tuple(sorted(settings)))
                    self.exercised.add((ident, repr(args), tuple(sorted(settings.items()))))
                    job = jobs.get(ident)
                    if job and job["args"] == repr(args) and job["options"] == settings:
                        del jobs[ident]
                continue
            value = settings[name]
            if len(repr(args)) + len(value) > 256:
                continue
            # Preserve positional shapes. Replay each option alone on the chosen seed.
            seeds = self.seeds[path, key, tuple(map(type, args))]
            for other, (prior, line) in seeds.items():
                if name == other or call.lineno == line:
                    continue
                pair = tuple(sorted((name, other)))
                ident = (key, None, pair)
                options = {other: prior, name: value}
                if (ident, repr(args), tuple(sorted(options.items()))) in self.exercised:
                    continue
                jobs.setdefault(ident, {
                    "factory": ".".join(key), "method": None, "args": repr(args),
                    "options": options, "returns": self.targets[key][1],
                    "path": path, "lines": [line, call.lineno],
                })
            seeds.setdefault(name, (value, call.lineno))
