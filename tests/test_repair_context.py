import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from openremediate.repair.grounding import ExpressionEdit, check_edit, repair_hints
from openremediate.repair.proposal import ProposalGenerator
from openremediate.workflows.remote import PublicIssueRun


class RepairContextTest(unittest.TestCase):
    def test_annotations_include_only_visible_values(self):
        source = """def load() -> bytes:
    raise AssertionError("source must not run")

def combine(prefix: bytes, enabled: bool) -> bytes:
    if enabled:
        body = load()
        return body + prefix
    return prefix"""
        hints = repair_hints(source.splitlines(), 7, 7)
        self.assertIn("body: bytes", hints)
        self.assertIn("prefix: bytes", hints)
        self.assertNotIn("enabled: bool", hints)
        self.assertIn("return type is bytes", hints)
        self.assertNotIn("body:", repair_hints(source.splitlines(), 8, 8))

    def test_unknown_and_shadowed_types_are_omitted(self):
        for code in ("bad syntax(", "result = build()",
                     "def build() -> str: pass\ndef f(build):\n    item = build()\n    return item",
                     "def build() -> str: pass\ndef f():\n    item = build()\n    item = x\n    return item"):
            lines = code.splitlines()
            self.assertFalse(repair_hints(lines, len(lines), len(lines)))

    def test_forwarded_callable_is_scoped_to_current_function(self):
        lines = ["def choose(action, *values, **opts):", "    prepare()",
                 "    def nested(): return action(999)", "    return action(*values, **opts)"]
        hints = repair_hints(lines, 2, 2)
        self.assertIn("action(*values, **opts)", hints)
        self.assertNotIn("999", hints)

    def test_expression_and_guard_preserve_normal_path(self):
        provider = Mock()
        payload = {"target": {"start_line": 8, "lines": ["    record()"]},
                   "repair_hints": "Target parameters are action, value.",
                   "related_excerpts": [{"role": "citation", "source": "if paused:\n    return f(x)"}]}
        edit = ExpressionEdit.select(payload)
        for expr in ("action(value)", "return action(value)", "if paused:\n    return action(value)"):
            provider.request_structured.return_value = {
                "rationale": "Honor pause.", "condition": "paused", "expression": expr, "manual_review": None,
            }
            self.assertEqual(edit.request(provider, payload)["replacement"]["lines"],
                             ["    if paused:", "        return action(value)", "    record()"])
        payload["related_excerpts"][0]["role"] = "test"
        self.assertIsNone(ExpressionEdit.select(payload))

    def test_return_preserves_manual_review_and_rejects_extra_statements(self):
        edit = ExpressionEdit(5, "    return old", False)
        provider = Mock()
        provider.request_structured.return_value = {
            "manual_review": "Missing contract.", "expression": None, "rationale": "Unclear."
        }
        self.assertIsNone(edit.request(provider, {})["replacement"])
        for value in ("x; y", "return a\nprint(b)", "if other: return a", "if x:\n    return y\nelse: return z"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ExpressionEdit._expression(value, "x")

    def test_preflight_compares_names_without_executing_code(self):
        lines = ["def convert(data):", "    return existing(data)"]
        def check(value):
            return check_edit(lines, 1, {"start_line": 2, "end_line": 2, "lines": ["    " + value]})
        self.assertIn("missing", check("return existing(missing)"))
        self.assertIn("Invalid Python", check("if data:"))
        self.assertIsNone(check("return existing(str(data))"))

    def test_single_corrective_attempt_only(self):
        provider = Mock(name="fixture", model="fixture")
        provider.name = "fixture"
        lines = ["def convert(data):", "    return data"]
        context = {
            "schema_version": 1, "revision": "b" * 40,
            "finding": {"path": "labels.py", "start_line": 2, "end_line": 2, "description": "Normalize."},
            "excerpts": [{"line": i, "text": line, "truncated": False} for i, line in enumerate(lines, 1)],
        }
        provider.request.return_value = {
            "rationale": "Convert.", "manual_review": None,
            "replacement": {"start_line": 2, "end_line": 2, "lines": ["    return other.upper()"]},
        }
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "context.json"
            path.write_text(json.dumps(context))
            with self.assertRaisesRegex(ValueError, "unbound names"):
                ProposalGenerator(provider).generate(path, source_lines=lines)
        self.assertEqual(provider.request.call_count, 2)
        self.assertIn("other", provider.request.call_args.args[0]["failed_attempt"]["reason"])

    def test_feedback_omits_command_and_output(self):
        failure = {"status": "failed", "exit_code": 1, "stderr": "TypeError: PRIVATE"}
        report = {"check_command": ["PRIVATE"], "checks": {"base": failure, "patched": failure}}
        record = {"diff": "--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n"}
        feedback = PublicIssueRun._retry_feedback(record, report)
        self.assertNotIn("PRIVATE", repr(feedback))
        self.assertIn("TypeError", feedback["reason"])
        self.assertEqual(feedback["previous"], "b")
        self.assertIsNone(PublicIssueRun._retry_feedback({**record, "retry": feedback}, report))
        for status in ("timed_out", "passed", "error", "omitted"):
            report["checks"]["base"] = {"status": status, "exit_code": 0}
            self.assertIsNone(PublicIssueRun._retry_feedback(record, report))
