"""Compute literal example facts with a small, fail-closed AST evaluator."""

import ast
import operator

COMPARISONS = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Gt: operator.gt, ast.GtE: operator.ge, ast.In: lambda value, group: value in group,
    ast.NotIn: lambda value, group: value not in group,
}
ARITHMETIC = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
}
ALLOWED_METHODS = {
    (str, "casefold"): str.casefold, (str, "lower"): str.lower, (str, "strip"): str.strip,
    (list, "append"): list.append, (set, "add"): set.add,
}
MAX_STEPS = 192
MAX_RESULT = 160


class UnsupportedExample(ValueError):
    pass


class LiteralFrame:
    def __init__(self, parameters, values):
        self.locals = dict(zip(parameters, values, strict=True))
        self.steps = MAX_STEPS
        self.yields = []
        self.last_line = None

    def visit(self):
        self.steps -= 1
        if self.steps < 0:
            raise UnsupportedExample

    def expression(self, node):
        self.visit()
        if isinstance(node, ast.Name):
            return self.locals[node.id]
        if isinstance(node, ast.IfExp):
            return self.expression(node.body if self.expression(node.test) else node.orelse)
        if isinstance(node, ast.ListComp) and len(node.generators) == 1:
            loop = node.generators[0]
            if loop.is_async or not isinstance(loop.target, ast.Name):
                raise UnsupportedExample
            values = self.expression(loop.iter)
            if type(values) not in (list, tuple, str) or len(values) > 12:
                raise UnsupportedExample
            outer = self.locals
            self.locals = outer.copy()
            result = []
            try:
                for value in values:
                    self.locals[loop.target.id] = value
                    if all(self.expression(test) for test in loop.ifs):
                        result.append(self.expression(node.elt))
            finally:
                self.locals = outer
            return result
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            if isinstance(node.ops[0], (ast.Is, ast.IsNot)):
                right = node.comparators[0]
                if not isinstance(right, ast.Constant) or type(right.value) not in (bool, type(None)):
                    raise UnsupportedExample
                return (self.expression(node.left) is right.value) == isinstance(node.ops[0], ast.Is)
            return COMPARISONS[type(node.ops[0])](self.expression(node.left), self.expression(node.comparators[0]))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not self.expression(node.operand)
        if isinstance(node, ast.BoolOp):
            result = None
            for operand in node.values:
                result = self.expression(operand)
                if bool(result) == isinstance(node.op, ast.Or):
                    break
            return result
        if isinstance(node, ast.BinOp):
            first, second = self.expression(node.left), self.expression(node.right)
            if type(first) is not int or type(second) is not int or max(first.bit_length(), second.bit_length()) > 64:
                raise UnsupportedExample
            return ARITHMETIC[type(node.op)](first, second)
        if isinstance(node, ast.JoinedStr):
            return "".join(self.expression(part) for part in node.values)
        if isinstance(node, ast.FormattedValue) and node.conversion == -1 and node.format_spec is None:
            value = self.expression(node.value)
            if type(value) in (int, str, bool):
                return str(value)
            raise UnsupportedExample
        if isinstance(node, ast.Call) and not node.keywords:
            args = [self.expression(arg) for arg in node.args]
            if isinstance(node.func, ast.Attribute):
                value = self.expression(node.func.value)
                return ALLOWED_METHODS[type(value), node.func.attr](value, *args)
            if isinstance(node.func, ast.Name) and node.func.id not in self.locals:
                if node.func.id == "set" and not args:
                    return set()
                if node.func.id == "len" and len(args) == 1:
                    return len(args[0])
            raise UnsupportedExample
        return ast.literal_eval(node)

    def statements(self, statements):
        for statement in statements:
            self.visit()
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                target = statement.targets[0]
                if not isinstance(target, ast.Name):
                    raise UnsupportedExample
                self.locals[target.id] = self.expression(statement.value)
                self.last_line = statement.lineno
            elif isinstance(statement, ast.If):
                outcome = self.statements(statement.body if self.expression(statement.test) else statement.orelse)
                if outcome is not None:
                    return outcome
            elif isinstance(statement, ast.For) and isinstance(statement.target, ast.Name) and not statement.orelse:
                values = self.expression(statement.iter)
                if type(values) not in (list, tuple, str) or len(values) > 12:
                    raise UnsupportedExample
                for value in values:
                    self.visit()
                    self.locals[statement.target.id] = value
                    outcome = self.statements(statement.body)
                    if outcome is not None:
                        return outcome
            elif isinstance(statement, ast.Return):
                self.last_line = statement.lineno
                return (self.expression(statement.value) if statement.value is not None else None,)
            elif isinstance(statement, ast.Expr):
                if isinstance(statement.value, ast.Yield):
                    self.yields.append(self.expression(statement.value.value))
                    self.last_line = statement.lineno
                else:
                    self.expression(statement.value)
            else:
                raise UnsupportedExample
        return None


def _bind_literals(args, call):
    """Bind positional and named literal arguments without importing the function."""
    positional = [arg.arg for arg in (*args.posonlyargs, *args.args)]
    if args.vararg or args.kwarg or len(call.args) > len(positional):
        raise UnsupportedExample
    values = dict(zip(positional, call.args))
    named = {arg.arg for arg in (*args.args, *args.kwonlyargs)}
    for item in call.keywords:
        if item.arg not in named or item.arg in values:
            raise UnsupportedExample
        values[item.arg] = item.value
    defaults = dict(zip(reversed(positional), reversed(args.defaults)))
    defaults.update((arg.arg, value) for arg, value in zip(args.kwonlyargs, args.kw_defaults))
    parameters = positional + [arg.arg for arg in args.kwonlyargs]
    bound = []
    for name in parameters:
        node = values.get(name, defaults.get(name))
        # Mutable defaults may depend on earlier calls.
        if name not in values and not isinstance(node, ast.Constant):
            raise UnsupportedExample
        bound.append(ast.literal_eval(node))
    return parameters, bound


def literal_example_fact(tree, first_line, visible, expression, setup):
    """Return a concrete result only for an unambiguous, fully supported call."""
    if tree is None:
        return None
    function = next((node for node in ast.walk(tree)
                     if isinstance(node, ast.FunctionDef)
                     and min([node.lineno, *(item.lineno for item in node.decorator_list)]) == first_line), None)
    if function is None or function not in tree.body or function.decorator_list:
        return None
    doc = function.body[0] if ast.get_docstring(function, clean=False) is not None else None
    if any(line not in visible and not (doc and doc.lineno <= line <= doc.end_lineno)
           for line in range(function.lineno, function.end_lineno + 1)):
        return None
    try:
        call = ast.parse(expression, mode="eval").body
        if setup:
            statement, = ast.parse(setup).body
            if (not isinstance(statement, ast.Assign) or not isinstance(call, ast.Name) or len(statement.targets) != 1
                    or not isinstance(statement.targets[0], ast.Name) or statement.targets[0].id != call.id):
                return None
            call = statement.value
        consume = (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "list"
                   and len(call.args) == 1 and isinstance(call.args[0], ast.Call) and not call.keywords)
        if consume:
            call = call.args[0]
        if not isinstance(call, ast.Call) or not isinstance(call.func, (ast.Name, ast.Attribute)):
            return None
        if isinstance(call.func, ast.Attribute) and call.func.attr != function.name:
            return None
        parameters, values = _bind_literals(function.args, call)
        builtins = {node.func.id for node in ast.walk(function)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)} & {"len", "set"}
        if builtins and any(
            isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id in builtins
            or isinstance(node, ast.alias) and ((node.asname or node.name.split(".")[0]) in builtins or node.name == "*")
            or isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in builtins
            for node in ast.walk(tree)
        ):
            return None
        is_generator = any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in ast.walk(function))
        if consume != is_generator:
            return None
        frame = LiteralFrame(parameters, values)
        result = frame.statements(function.body)
        value = frame.yields if is_generator else result[0] if result is not None else None
        rendered = repr(value)
        if frame.last_line is not None and len(rendered) <= MAX_RESULT:
            return {"actual": rendered, "line": frame.last_line}
    except (ArithmeticError, LookupError, RecursionError, SyntaxError, TypeError, ValueError):
        return None
    return None
