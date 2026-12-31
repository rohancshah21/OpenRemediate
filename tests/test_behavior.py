import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cli_support import invoke

from openremediate.findings.behavior import BehaviorProbe
from openremediate.findings.context import ContextBuilder
from openremediate.findings.contracts import COMPARISON_FIELDS
from openremediate.findings.review import ReviewSource
from openremediate.repository import GitRepository
from openremediate.workflows.remote import PublicGitSource, PublicScan


def probes(source):
    return list(BehaviorProbe.collect("sample.py", source.splitlines()))


CALLBACK = """def transform(items, *, callback=None):
    return list(map(callback, items)) if callback else items
"""


class BehaviorTest(unittest.TestCase):
    def test_callback_uses_its_own_scope_and_true_branch(self):
        question, = probes(CALLBACK)
        self.assertEqual(question.line, 2)
        for safe in (
            CALLBACK.replace("if callback", "if callback is not None"),
            CALLBACK.replace("if callback", "if other"),
            "def f(cb=None):\n    if cb:\n        def g(cb): return cb()",
            "def f(cb=None):\n    cb = bool(cb)\n    if cb: cb()",
            "def invalid(:",
        ):
            with self.subTest(safe=safe):
                self.assertEqual(probes(safe), [])

    def test_presence_comparison_requires_matching_receiver_and_class(self):
        code = """class Records:
    def present(self):
        return self.fetch() is not None
    def visit(self):
        if self.fetch():
            return 'ok'
"""
        question, = probes(code)
        self.assertEqual(question.line, 5)
        self.assertIn((2, 3), question.ranges)
        self.assertFalse(probes(code.replace("if self.fetch()", "if peer.fetch()")))
        self.assertFalse(probes(code.replace("    def visit", "class Other:\n    def visit")))
        self.assertFalse(probes(code.replace("if self.fetch()", "if self.fetch() is not None")))

    def test_string_dispatch_needs_a_conversion_fallback(self):
        code = """def display(value):
    if isinstance(value, int): return 'number'
    elif value == 'unset': return '?'
    else: return str(value)
"""
        self.assertEqual(probes(code)[0].line, 3)
        self.assertFalse(probes(code.replace("str(value)", "raise_error()")))
        self.assertFalse(probes(code.replace("elif value", "elif isinstance(value, str) and value")))

    def test_peer_early_return_and_inherited_call(self):
        code = """class Base:
    def run(self):
        if self.paused: return
        self.start()
        self.step()
class Child(Base):
    def repeat(self):
        self.start()
        self.step()
"""
        self.assertEqual(probes(code)[0].line, 8)
        self.assertFalse(probes(code.replace("Child(Base)", "Child")))
        self.assertFalse(probes(code.replace("def repeat(self):", "def repeat(self):\n        if self.paused: return")))

    def test_abstention_and_malformed_responses(self):
        question, = probes(CALLBACK)
        model = Mock()
        model.request_structured.return_value = {"explanation": "Missing contract.", "verdict": "abstain"}
        self.assertEqual(question.review(model, {}, "if callback:"), [])
        for bad in (None, {}, {"verdict": "bug", "explanation": False}, {"verdict": "maybe", "explanation": "?"}):
            model.request_structured.return_value = bad
            with self.assertRaises(ValueError):
                question.review(model, {}, "if callback:")


class PinnedBehaviorTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.repo = GitRepository(self.root)
        self.repo.output("init", "-q")
        for i in range(15):
            (self.root / f"a{i}.py").write_text("flag = True\n")
        source = self.root / "z.py"
        source.write_text(("#" * 150 + "\n") * 900 + CALLBACK)
        self.repo.output("add", ".")
        self.repo.output("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
        self.sha = self.repo.output("rev-parse", "HEAD")
        source.write_text("# working copy\n")

    def test_public_model_review_finds_late_large_file_without_hints(self):
        scan = {"schema_version": 2, "provenance": {"commit_sha": self.sha, "working_tree": "clean"}, "findings": []}

        def answer(payload, *args, **kwargs):
            if "operation" in payload:
                self.assertIn("902:", payload["operation"])
                self.assertNotIn("working copy", str(payload))
                return {"verdict": "bug", "explanation": "A false-valued callable is skipped."}
            return {"candidates": []}

        with (
            patch.object(PublicGitSource, "fetch", return_value=(self.repo, self.sha)),
            patch.object(PublicScan, "scan_checkout", return_value=(scan, 0)),
            patch("openremediate.findings.review.OllamaProvider.require_local_model"),
            patch("openremediate.findings.review.OllamaProvider.request_structured", side_effect=answer) as model,
        ):
            code, out, err = invoke("scan-url", "https://example.org/project.git", "--model", "local")
        self.assertEqual(code, 0, err)
        report = json.loads(out)["review"]
        finding, = report["findings"]
        self.assertEqual((finding["path"], finding["start_line"]), ("z.py", 902))
        self.assertLessEqual(model.call_count, 12)
        self.assertLessEqual(len({item["path"] for item in report["reviewed_modules"]}), 12)

        candidate = finding["sources"][0]["candidate"]
        self.assertEqual(candidate["basis"], "behavior_trace")
        _, original, _ = ContextBuilder.review_selection(report, 0)
        self.assertEqual(original["description"], candidate["explanation"])
        candidate["explanation"] = "Explain this behavior. " * 50
        _, brief, evidence = ContextBuilder.review_selection(report, 0)
        self.assertIn("callback", brief["description"])
        self.assertLess(len(brief["description"]), len(evidence["explanation"]) // 2)
        self.assertEqual(evidence["explanation"], candidate["explanation"])
        candidate["assumptions"] = []
        with self.assertRaisesRegex(ValueError, "observation"):
            ContextBuilder.review_selection(report, 0)

    def test_public_focused_review_compares_expected_behavior_after_probe_abstains(self):
        scan = {"schema_version": 2, "provenance": {"commit_sha": self.sha, "working_tree": "clean"}, "findings": []}

        def run_with(verdict):
            comparisons = []

            def answer(payload, instructions, fields, **options):
                if fields == COMPARISON_FIELDS:
                    comparisons.append(payload)
                    return {"verdict": verdict, "expected": "Apply the supplied callback.",
                            "actual": "Skip a false-valued callback."}
                if "operation" in payload:
                    return {"verdict": "abstain", "explanation": "The first review deferred the judgment."}
                return {"candidates": []}

            with (
                patch.object(PublicGitSource, "fetch", return_value=(self.repo, self.sha)),
                patch.object(PublicScan, "scan_checkout", return_value=(scan, 0)),
                patch("openremediate.findings.review.OllamaProvider.require_local_model"),
                patch("openremediate.findings.review.OllamaProvider.request_structured", side_effect=answer),
            ):
                code, output, error = invoke("scan-url", "https://example.org/project.git", "--model", "local")
            self.assertEqual(code, 0, error)
            return json.loads(output)["review"], comparisons

        for verdict in ("bug", "abstain"):
            with self.subTest(verdict=verdict):
                report, comparisons = run_with(verdict)
                self.assertEqual(len(comparisons), 1)
                comparison, = comparisons
                self.assertEqual(comparison["revision"], self.sha)
                self.assertTrue(comparison["operation"].startswith("902:"))
                self.assertNotIn("working copy", str(comparison))
                if verdict == "abstain":
                    self.assertEqual(report["findings"], [])
                else:
                    finding, = report["findings"]
                    self.assertEqual((finding["path"], finding["start_line"]), ("z.py", 902))
                    candidate = finding["sources"][0]["candidate"]
                    self.assertEqual(candidate["basis"], "behavior_trace")
                    self.assertIn("Skip a false-valued callback.", candidate["explanation"])

    def test_index_limits_bound_work_beyond_the_model_module_limit(self):
        source = ReviewSource(self.repo, self.sha)
        with patch("openremediate.findings.review.MAX_INDEX_FILES", 1):
            source.load(2, focused=True)
        self.assertEqual(len(source.modules), 2)
        self.assertFalse(source.probes)
        with patch("openremediate.findings.review.MAX_INDEX_BYTES", 100):
            source = ReviewSource(self.repo, self.sha)
            source.load(2, focused=True)
            self.assertFalse(source.probes)


class BehaviorEvidenceTest(unittest.TestCase):
    def test_parallel_return_needs_the_same_condition(self):
        source = """class Runner:
    def loop(self):
        if not self.active: return
        self.start()
        self.step()
    def wrap(self, fn):
        def wrapped(value):
            if not self.active:
                return fn(value)
            return self.run(value)
        return wrapped
    def run(self, value):
        self.start()
        self.step()
"""
        probe, = probes(source)
        self.assertIn((8, 9), probe.ranges)
        self.assertIn("Line 8", probe.observation)
        model = Mock()
        model.request_structured.return_value = {"verdict": "bug", "explanation": "The switch is bypassed."}
        finding, = probe.review(model, {}, "self.start()")
        self.assertEqual([c["start_line"] for c in finding["citations"]], [probe.line, 8])
        other, = probes(source.replace("if not self.active:\n", "if self.active:\n"))
        self.assertEqual(len(other.ranges), 2)
        self.assertNotIn("Line 8", other.observation)

    def test_range_comparison_requires_the_same_operand(self):
        for expr in ("origin - (origin + step)", "(origin + step) - origin"):
            probe, = probes(f"def advance(origin, step):\n    return {expr}")
            self.assertEqual(probe.line, 2)
            self.assertIn("origin + step", probe.observation)
        for expr in ("origin - (other + step)", "origin - offset", "abs(step)", "load() - (load() + step)"):
            self.assertFalse(probes(f"def advance(origin, step):\n    return {expr}"))
