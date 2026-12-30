import ast
import json
import unittest

from openremediate.findings.review import (
    MAX_CHUNK_BYTES,
    PackedReviewChunk,
    ReviewSource,
)
from openremediate.findings.windows import branch_ranges, module_bindings


class BranchWindowTest(unittest.TestCase):
    def test_documented_function_keeps_contract_and_body(self):
        lines = [
            "def classify(text):",
            '    """Classify a line of input.',
            *["    description" for _ in range(155)],
            '    """',
            "    if text.startswith('#'):",
            "        return 'comment'",
            "    return 'content'",
        ]
        review = ReviewSource(None, "pinned")
        review.modules = {"parse.py": lines}
        batches = list(review.focused_batches(4))
        self.assertLessEqual(len(batches), 4)
        window = batches[0]["parse.py"]
        self.assertIsInstance(window, PackedReviewChunk)
        self.assertEqual(set(window.by_line), {1, 2, 3, 159, 160, 161})
        self.assertLess(window.cost, MAX_CHUNK_BYTES // 2)
        with self.assertRaisesRegex(ValueError, "gap"):
            window.citation(2, 159)
        self.assertTrue(any(item["start_line"] <= 120 <= item["end_line"] for item in review.skipped))

    def test_window_preserves_earlier_binding_and_outer_guard(self):
        source = [
            "async def evaluate(value, active):",
            "    prepare()",
            "    key = normalize(value)",
            "    if active:",
            *["        await work()" for _ in range(160)],
            "        left, right = lookup(key)",
            "        if left:",
            "            return right",
        ]
        spans = branch_ranges(ast.parse("\n".join(source)).body[0])
        included = {line for a, b in spans for line in range(a, b + 1)}
        self.assertTrue({1, 3, 4, 165, 166, 167} <= included)
        self.assertLessEqual(len(included), 50)

    def test_skip_documentation_only_and_nested_definitions(self):
        for code in ('def f():\n    """doc"""', 'def f():\n    def g():\n        return work()'):
            with self.subTest(code=code):
                self.assertFalse(branch_ranges(ast.parse(code).body[0]))

    def test_windows_share_the_existing_budget(self):
        review = ReviewSource(None, "pinned")
        review.modules = {
            f"file{i}.py": ["def f(x):", *["    run()" for _ in range(110)], "    return x"]
            for i in range(14)
        }
        batches = list(review.focused_batches(12))
        windows = [c for batch in batches for c in batch.values() if isinstance(c, PackedReviewChunk)]
        self.assertEqual(len(windows), 3)
        self.assertLessEqual(len(batches), 12)

    def test_ordinary_excerpts_stay_within_shared_byte_budget(self):
        review = ReviewSource(None, "pinned")
        review.modules = {
            f"module{i}.py": ["def measure(x):", *["    x = transform(x, '" + "é" * 25 + "')" for _ in range(24)],
                              "    return x"]
            for i in range(15)
        }
        batches = list(review.focused_batches(12))
        # Two fallback excerpts have their own slots.
        cost = sum(len(json.dumps(c.prompt_payload(True), ensure_ascii=False).encode())
                   for batch in batches[:-2] for c in batch.values())
        self.assertGreater(cost, MAX_CHUNK_BYTES // 2)
        self.assertLessEqual(cost, MAX_CHUNK_BYTES)
        self.assertTrue(review.skipped)

    def test_fallback_prefers_used_bindings_and_rotates_modules(self):
        review = ReviewSource(None, "pinned")
        review.modules = {
            "config.py": ["MIN: int = 1", "MAX = 3", "def limit(v):", "    return min(MAX, max(MIN, v))"],
            "other.py": ["x = 1"] * 30,
        }
        tree = ast.parse("\n".join(review.modules["config.py"]))
        self.assertEqual(set(module_bindings(tree)), {(1, 4), (2, 4)})
        scheduled = {("config.py", 3, 4)}
        bindings = {"config.py": {1, 2}}
        first = review._coverage_chunk(scheduled, set(), bindings)
        self.assertEqual(first.path, "config.py")
        second = review._coverage_chunk(scheduled, {first.path}, bindings)
        self.assertEqual(second.path, "other.py")
