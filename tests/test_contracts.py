import unittest
from unittest.mock import Mock

from openremediate.findings.contracts import Contract, review_examples
from openremediate.findings.related import excerpt_lines
from openremediate.findings.review import (
    PackedReviewChunk,
    ReviewChunk,
    ReviewFindings,
    ReviewSource,
)


def cases(code):
    return list(Contract.collect("example.py", code.splitlines()))


class TransferTests(unittest.TestCase):
    def test_optional_value_stored_then_called_in_a_sibling(self):
        code = """class Stream:
    def install(self, *, hook=None):
        if hook:
            self.convert = hook

    def push(self, packet):
        return self.convert(packet)
"""
        case, = cases(code)
        self.assertEqual(case.line, 3)
        self.assertTrue(any(a <= 7 <= b for a, b in case.ranges))
        for variant in (
            code.replace("if hook:", "if hook is not None:"),
            code.replace("return self.convert", "return peer.convert"),
            code.replace("    def push", "class Other:\n    def push"),
            code.replace("if hook:", "hook = normalise(hook)\n        if hook:"),
        ):
            with self.subTest(variant=variant):
                self.assertFalse(cases(variant))

    def test_read_before_rebinding_an_iterator(self):
        code = """def total(xs: collections.abc.Iterator[int]):
    if -1 in xs:
        raise ValueError()
    xs = sorted(xs)
    return sum(xs)
"""
        case, = cases(code)
        self.assertEqual(case.line, 2)
        self.assertIn("line 4", case.observation)
        self.assertFalse(cases(code.replace("collections.abc.Iterator", "list")))
        self.assertFalse(cases(code.replace("if -1", "xs = list(xs)\n    if -1")))
        self.assertFalse(cases(code.replace("xs = sorted(xs)", "xs = []")))

    def test_iterator_peek_requires_a_fallible_operation(self):
        code = """def drop_marker(rows):
    items = iter(rows)
    next(items)
    return items
"""
        case, = cases(code)
        self.assertEqual(case.line, 3)
        self.assertFalse(cases(code.replace("next(items)", "next(items, None)")))
        self.assertFalse(cases(code.replace("return items", "return rows")))

    def test_documentation_alone_does_not_schedule_a_prompt(self):
        code = ('def ship(quantity):\n    """Units.\n' + "    Details.\n" * 80 +
                '    :param quantity: Number of units, zero is allowed.\n    """\n' +
                '    units = 2\n' * 55 + '    if quantity:\n        return quantity\n')
        self.assertFalse(cases(code))
        self.assertFalse(cases("def unfinished("))


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.provider = Mock()
        self.answer = {
            "path": "shipping.py", "line": 6, "contract_line": 2, "input": "price(0)",
            "operation": "price", "expected": "0", "actual": "5", "verdict": "bug",
        }
        self.provider.request_structured.return_value = self.answer

    def test_abstentions_and_contradictions_do_not_become_findings(self):
        for override in ({"verdict": "abstain"}, {"actual": "0 "}, {"expected": ""},
                         {"input": "  "}, {"line": 2}, {"operation": ""}):
            with self.subTest(override=override):
                self.provider.request_structured.return_value = self.answer | override
                self.assertEqual(review_examples(self.provider, {}), [])

    def test_malformed_model_fields_are_diagnosed(self):
        for bad in (None, {}, {"verdict": "bug"}, self.answer | {"verdict": "maybe"},
                    self.answer | {"input": []}, self.answer | {"line": True}):
            with self.subTest(response=bad), self.assertRaises(ValueError):
                self.provider.request_structured.return_value = bad
                review_examples(self.provider, {})

    def test_model_must_cite_visible_implementation_and_contract(self):
        code = ["def price(weight):", '    """Zero weight ships free."""', "", "", "", "    return 5"]
        path = self.answer["path"]
        batch = {path: PackedReviewChunk(path, [ReviewChunk(path, excerpt_lines(code, i, i))
                                               for i in (1, 2, 6)])}
        item, = review_examples(self.provider, {})
        candidate = ReviewFindings.validate_candidate(item, batch)
        self.assertEqual([c["start_line"] for c in candidate["citations"]], [6, 2])
        for extra in ({"contract_line": 3}, {"line": 99}, {"path": "other.py"}):
            self.provider.request_structured.return_value = self.answer | extra
            item, = review_examples(self.provider, {})
            with self.assertRaises(ValueError):
                ReviewFindings.validate_candidate(item, batch)


class ContractSchedulingTests(unittest.TestCase):
    def test_late_module_beats_earlier_docs_and_does_not_add_review_slots(self):
        from openremediate.findings.review import ReviewSource

        sources = {f"pkg/part{i}.py": 'def add(n):\n    """Add n to the count."""\n    if n:\n        return n+1\n'
                   for i in range(18)}
        sources["pkg/stream.py"] = ("def rows(records):\n    stream = iter(records)\n"
                                    "    next(stream)\n    return stream\n")
        repo = Mock()
        repo.tree_blobs.return_value = [(p, "100644", p, len(s)) for p, s in sources.items()]
        repo.run.side_effect = lambda _, kind, path: Mock(returncode=0, stdout=sources[path])
        source = ReviewSource(repo, "revision")
        source.load(5, focused=True)
        self.assertEqual(len(source.modules), 5)
        self.assertEqual(source.probes[0].path, "pkg/stream.py")
        self.assertEqual(len(source.probes), 1)
        self.assertLessEqual(len(list(source.focused_batches(6))), 6)

    def test_replayable_trace_keeps_the_use_site_and_the_decision(self):
        code = """def format_rows(data: Iterable[int]):
    if 0 in data:
        return "zero"
    return str(sorted(data))
"""
        probe, = cases(code)
        provider = Mock()
        provider.request_structured.return_value = {
            "verdict": "bug", "explanation": "An iterator with no zero is exhausted before sorting."
        }
        result, = probe.review(provider, {}, code.splitlines()[1])
        self.assertEqual([c["start_line"] for c in result["citations"]], [2, 4])
        self.assertEqual(result["assumptions"], [probe.observation])


class FunctionalReviewTests(unittest.TestCase):
    def test_repetitive_example_does_not_block_later_batches(self):
        from unittest.mock import patch

        from openremediate.findings.review import FunctionalReview
        from openremediate.repair.proposal import OllamaProvider

        provider = OllamaProvider("local")
        source = Mock()
        source.skipped = []
        first = ReviewChunk("one.py", excerpt_lines(["x = 1"], 1, 1))
        second = ReviewChunk("two.py", excerpt_lines(["def scale(x):", "    return x * 2"], 1, 2))
        source.batches.return_value = [{c.path: c} for c in (first, second)]
        answer = {
            "done": True, "done_reason": "stop",
            "message": {"content": '{"input":"1","operation":"scale","actual":"2","expected":"2",'
                                    '"path":"two.py","line":2,"contract_line":1,"verdict":"bug"}'},
        }
        with (
            patch("openremediate.findings.review.ReviewSource", return_value=source),
            patch.object(provider, "require_local_model"),
            patch.object(provider, "_post", side_effect=[{"done": True, "done_reason": "length"}, answer]) as post,
        ):
            report, code = FunctionalReview().review_checkout(None, "0" * 40, "local", 12, provider=provider)
        self.assertEqual((report["status"], code), ("partial", 2))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["reviewed_modules"][0]["path"], "two.py")
        self.assertEqual(report["skipped_modules"][0]["path"], "one.py")
        self.assertIn("token limit", report["failure"]["diagnostic"])
        self.assertEqual([c.args[1]["options"]["num_predict"] for c in post.call_args_list], [256, 256])


class FunctionalSelectionTests(unittest.TestCase):
    @staticmethod
    def select(files, limit, functional=True):
        repo = Mock()
        repo.tree_blobs.return_value = [(p, "100644", p, len(code)) for p, code in files.items()]
        repo.run.side_effect = lambda cmd, kind, key: Mock(stdout=files[key], returncode=0)
        source = ReviewSource(repo, "0" * 40, functional=functional)
        source.load(limit, focused=True)
        return list(source.modules)

    def test_decisions_beat_file_order_and_large_constant_tables(self):
        files = {
            "alpha.py": "x = 'if branch'\n" * 100,
            "beta.py": "def scale(n): return 2 * n if n else 0",
            "gamma.py": "def other(n): return 5 if n else 1",
            "tests/test_scale.py": "if x:\n    if y: pass",
        }
        self.assertEqual(self.select(files, 1), ["beta.py"])
        self.assertEqual(self.select(files, 1, functional=False), ["alpha.py"])

    def test_explicit_behavior_probe_keeps_priority(self):
        files = {
            "alpha.py": "def scale(n): return n if n else 0",
            "beta.py": "def adapt(x: int): return x.strip()",
        }
        self.assertEqual(self.select(files, 1), ["beta.py"])

    def test_fallback_visits_an_unseen_path(self):
        source = ReviewSource(None, "0" * 40, functional=True)
        source.modules = {
            "first.py": ["def scale(n): return n + 1", "class Table:"] + ["    x = 0"] * 20,
            "second.py": ["class Options:", "    enabled = True"],
        }
        batches = list(source.focused_batches(3))
        self.assertEqual([list(batch) for batch in batches], [["first.py"], ["second.py"]])


class ImplementationEvidenceTests(unittest.TestCase):
    def test_documentation_is_support_only(self):
        from openremediate.findings.review import implementation_line

        lines = ['def count(values):', '    """Count', '    the values."""', '    # comment', '    return len(values)']
        for line in (2, 3, 4):
            self.assertFalse(implementation_line(lines, line))
        self.assertTrue(implementation_line(lines, 5))


class ComparisonTests(unittest.TestCase):
    def test_recover_full_decision_and_return_within_budget(self):
        from openremediate.findings.contracts import function_span

        lines = ["class Shape:", "    def area(self, scale=1):", "        if scale:", "            return scale", "        return 0"]
        self.assertEqual(function_span(lines, 3), (2, 5))
        self.assertIsNone(function_span(lines, 1))
        self.assertIsNone(function_span(lines + ["        pass"] * 40, 3))
        self.assertIsNone(function_span(lines + ["        # " + "a" * 301, "        pass"], 3))

    def test_comparison_needs_two_distinct_outcomes(self):
        from openremediate.findings.contracts import compare_behavior

        model = Mock()
        def review(expected, actual, verdict):
            model.request_structured.return_value = {"expected": expected, "actual": actual, "verdict": verdict}
            return compare_behavior(model, {}, 2, "if value:", "Try zero")
        self.assertIsNone(review("A", "a ", "bug"))
        self.assertIsNone(review("A", "", "bug"))
        self.assertIsNone(review("A", "B", "abstain"))
        self.assertIn("B", review("A", "B", "bug"))
        with self.assertRaises(ValueError):
            review(1, "B", "bug")
