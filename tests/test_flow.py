import unittest

from openremediate.findings.contracts import Contract


def questions(source):
    return list(Contract.collect("library.py", source.splitlines()))


class ArgumentFlowTests(unittest.TestCase):
    def test_plain_functions_alias_and_keyword_binding(self):
        source = """def paint(brush, *, pigment):
    return pigment.rgb

def mix(color: str):
    choice = color
    return paint(None, pigment=choice)
"""
        probe, = questions(source)
        self.assertEqual((probe.line, probe.support), (6, (2, 2)))
        self.assertIn("color=str()", probe.observation)
        self.assertIn("reading .rgb", probe.observation)
        self.assertTrue(all(1 <= a <= b <= 6 for a, b in probe.ranges))
        self.assertTrue(any(a == 1 and b >= 2 for a, b in probe.ranges))
        for safe in (source.replace("pigment.rgb", "pigment.upper()"),
                     source.replace("choice = color", "choice = something_else()"),
                     source.replace("color: str", "color"),
                     source.replace("paint(None, pigment=choice)", "paint(choice, pigment=other)")):
            with self.subTest(safe=safe):
                self.assertFalse(questions(safe))

    def test_follow_methods_and_renamed_parameters_without_special_names(self):
        source = """class Inventory:
    def describe(self, entry: object):
        return self.display(1, entry)

    def display(self, indent, record):
        def format_item(row):
            return row.label
        return format_item(record)
"""
        probe, = questions(source)
        self.assertEqual((probe.line, probe.support), (3, (7, 7)))
        self.assertTrue(all(any(a <= i <= b for a, b in probe.ranges) for i in (2, 3, 5, 6, 7, 8)))
        for safe in (source.replace("return self.display", "if not isinstance(entry, Inventory): return ''\n        return self.display"),
                     source.replace("self.display(1, entry)", "self.display(entry, self)"),
                     source.replace("self.display", "peer.display"),
                     source.replace("return row.label", "return str(row)"),
                     source.replace("return format_item(record)", "record = self\n        return format_item(record)")):
            with self.subTest(safe=safe):
                self.assertFalse(questions(safe))

    def test_defaults_and_unsupported_operations(self):
        for expr, error in (("x[0]", "TypeError"), ("x()", "TypeError"), ("x.unit", "AttributeError")):
            with self.subTest(expr=expr):
                case, = questions(f"def label(*, x=None):\n    return {expr}")
                self.assertIn("x=None", case.observation)
                self.assertIn(error, case.observation)
        self.assertFalse(questions("def prefix(data: bytes): return data[0]"))
        self.assertFalse(questions("def draw(x: Brush): return x.paint()"))

    def test_skip_unknown_or_guarded_paths(self):
        for expr in ("arg is None or arg.value", "arg and arg.value", "getattr(arg, 'value', 0)",
                     "arg.__class__", "lambda: arg.value", "arg.value if arg else None"):
            with self.subTest(expr=expr):
                self.assertFalse(questions(f"def read(arg=None): return {expr}"))
        self.assertFalse(questions("def read(arg=None):\n    if arg is None: return ''\n    return arg.value"))
        self.assertFalse(questions("def read(arg=None):\n    if arg is not None: return arg.value\n    return ''"))

    def test_shared_read_deduplicates_callers_and_bounds_recursion(self):
        source = """class Stamp:
    def first(self, data: int):
        return self.key(data)
    def second(self, item: int):
        return self.key(item)
    def key(self, value):
        return value.rank
"""
        probe, = questions(source)
        self.assertEqual(probe.support, (7, 7))
        self.assertFalse(questions(source.replace("value.rank", "self.key(value)")))

    def test_definition_order_does_not_hide_the_argument_origin(self):
        step = "def measure(x: bytes): return x.pages"
        callers = ["def send(item: bytes): return measure(item)",
                   "def archive(blob: bytes): return measure(blob)"]
        for blocks in ([step, *callers], [*reversed(callers), step], [callers[0], step, callers[1]]):
            with self.subTest(blocks=blocks):
                probe, = questions("\n".join(blocks))
                self.assertIn("archive", blocks[probe.line - 1])
                self.assertEqual(blocks[probe.support[0] - 1], step)

    def test_protocol_names_and_boolean_bindings_do_not_trigger_questions(self):
        self.assertFalse(questions("""class Example:
    def __eq__(self, other):
        return self.key == other.key

def last(flags):
    state = False
    for state in flags:
        print(state)
    return state
"""))


class BranchFlowTests(unittest.TestCase):
    def test_nullable_parameter_through_an_annotated_alias(self):
        for annotation in ("bytes | None", "Optional[bytes]", "typing.Union[bytes, None]"):
            code = f"""def inspect_item(x: {annotation}):
    current: object = x
    if current is not None:
        return 1
    else:
        return current[0]
"""
            with self.subTest(annotation=annotation):
                probe, = questions(code)
                self.assertIn("x=None", probe.observation)
                self.assertEqual(probe.line, 6)
                self.assertFalse(questions(code.replace("is not None", "is None")))

    def test_branch_rebinding_and_termination(self):
        code = """def render(blob: str | bytes):
    if isinstance(blob, str):
        blob = blob.encode()
    return blob.decode()
"""
        self.assertFalse(questions(code))
        self.assertFalse(questions(code.replace("blob = blob.encode()", "return blob")))
        probe, = questions(code.replace("blob = blob.encode()", "original = blob"))
        self.assertIn("blob=str()", probe.observation)

    def test_short_circuit_evaluation(self):
        for expr in ("x is None and x.name", "x is not None or x.name",
                     "x.name if x is None else 0", "use(x.name if x is None else 0)"):
            with self.subTest(expr=expr):
                probe, = questions(f"def f(x=None): return {expr}")
                self.assertIn("AttributeError", probe.observation)
        for expr in ("x is not None and x.name", "x is None or x.name",
                     "x.name if unknown else 0", "not x or x.name"):
            self.assertFalse(questions(f"def f(x=None): return {expr}"))

    def test_container_parameter_is_not_its_element_type(self):
        self.assertFalse(questions("def f(x: list[int]): return x.append(1)"))
        probe, = questions("def f(x: dict[str, int]): return x.append(1)")
        self.assertIn("dict()", probe.observation)

    def test_unknown_branch_stops_propagation(self):
        self.assertFalse(questions("def f(x=None):\n    if condition(): x = make()\n    return x.label"))
