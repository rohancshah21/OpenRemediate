import ast
import unittest

from openremediate.findings.behavior_map import summarize


def describe(source):
    tree = ast.parse(source)
    return summarize("pkg/service.py", tree, compile(tree, "service.py", "exec"))


class BehaviorMapTests(unittest.TestCase):
    def test_alternative_writes_and_overwrite(self):
        result = describe("""def choose(flag):
    x = 0
    if flag:
        x = 1
    else:
        x = 2
    y = x
    return y
""")
        _, scope = result["scopes"]
        self.assertIn([3, 4, 6], scope["branches"])
        self.assertEqual(scope["write_reads"], [(4, 7, "x"), (6, 7, "x"), (7, 8, "y")])
        self.assertEqual(result["sites"]["return"], [8])

    def test_loop_carried_writes_and_independent_scopes(self):
        result = describe("""total = 10
def sum_items(items):
    total = 0
    for value in items:
        total += value
    return total
""")
        module, worker = result["scopes"]
        self.assertNotIn("write_reads", module)
        self.assertIn((3, 5, "total"), worker["write_reads"])
        self.assertIn((5, 5, "total"), worker["write_reads"])
        self.assertNotIn((1, 5, "total"), worker["write_reads"])

    def test_calls_relative_imports_async_mutation_and_exception_limit(self):
        result = describe("""from .io import fetch
async def load(obj):
    try:
        obj.items = await fetch()
    finally:
        obj.done = True
""")
        self.assertEqual(result["imports"], ["pkg.io.fetch"])
        self.assertEqual(result["sites"]["mutation"], [4, 6])
        self.assertEqual(result["sites"]["await"], [4])
        self.assertEqual(result["sites"]["call"], [4])
        self.assertTrue(result["scopes"][1]["exception_edges_omitted"])
