"""Independent API checks should survive batching and incomplete replies."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from openremediate.findings.assignments import Assignment, AssignmentPlan
from openremediate.findings.documented import Example
from openremediate.findings.related import excerpt_lines
from openremediate.findings.review import ReviewChunk, ReviewSource


class AssignmentTests(unittest.TestCase):
    def setUp(self):
        self.lines = ["def transform(x):", "    return x * 2"]
        self.chunk = ReviewChunk("api.py", excerpt_lines(self.lines, 1, 2))
        self.example = Example("tests/test_api.py", 4, 4, "assertion", "transform(3)", "6")
        self.modules = {"api.py": self.lines}
        self.answer = {"input": "3", "actual": "6", "expected": "7", "line": 2, "contract_line": 1}

    def test_oracle_is_owned_by_the_repository(self):
        job = Assignment(self.chunk, self.example)
        self.assertEqual(job.prediction("6"), {"prediction": "6", "status": "predicted_match"})
        self.assertEqual(job.prediction("7"), {"prediction": "7", "status": "needs_confirmation"})
        self.assertEqual(job.prediction(None), {"status": "abstained"})
        self.assertEqual(job.prediction("unknown"), {"status": "invalid"})

    def test_missing_or_bad_ids_do_not_shift_other_answers(self):
        plan = AssignmentPlan(3)
        provider = Mock()
        provider.request_structured.return_value = {
            "q3": self.answer, "q2": dict(self.answer, line=50), "unassigned": self.answer,
        }
        run = SimpleNamespace(provider=provider, source=SimpleNamespace(modules=self.modules))
        items = plan.review(run, [Assignment(self.chunk)] * 3, {})
        self.assertEqual(len(items), 1)
        self.assertEqual([r["status"] for r in plan.records], ["unanswered", "invalid", "discrepancy"])

    def test_declaration_cannot_substitute_for_executable_evidence(self):
        job = Assignment(self.chunk)
        for line in (True, 1, 0, 100):
            answer = dict(self.answer, line=line, contract_line=2)
            self.assertEqual(job.evaluate(answer, self.modules), ("invalid", None))

    def test_all_pages_have_a_bounded_size_and_keep_the_last_group(self):
        group = Assignment(self.chunk), {"api.py": self.chunk}
        pages = list(AssignmentPlan(13).pages([group] * 13))
        self.assertEqual(list(map(len, pages)), [6, 6, 1])

    def test_links_imported_caller_to_target(self):
        source = ReviewSource(None, "pinned", functional=True)
        source.modules = {**self.modules, "client.py": ["from api import transform", "def execute():",
                                                          "    return transform(3)"]}
        units, definitions, _, _ = source._focused_units(12)
        job, group = next(source._assignments(units, definitions, set()))
        self.assertEqual(job.key, ("api.py", 1))
        self.assertIn("client.py", group)
