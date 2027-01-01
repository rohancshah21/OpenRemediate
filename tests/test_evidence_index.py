import unittest
from unittest.mock import Mock, patch

from openremediate.findings.evidence_index import EvidenceIndex
from openremediate.findings.review import ReviewSource


class EvidenceIndexTests(unittest.TestCase):
    def index(self, files, implementation="def double(x):\n    return x * 2"):
        index = EvidenceIndex({"library.py": implementation.splitlines()})
        entries = [(p, "100644", p, len(text)) for p, text in files.items()]
        with patch("openremediate.findings.evidence_index.blob_lines",
                   side_effect=lambda _, p: files[p].splitlines()):
            index.load(Mock(), entries)
        return index

    def test_large_late_test_and_alias_are_indexed(self):
        docs = {f"docs/{n}.md": "Usage" for n in range(75)}
        test = "#" + "x" * 110000 + """
from library import double as render
def test_example():
    answer = render(2)
    assert answer == 3
"""
        index = self.index({**docs, "tests/test_late.py": test})
        self.assertEqual(index.files, {"documents": 75, "tests": 1})
        example, fact = index.mismatches["library.py", 1][0]
        self.assertEqual((example.start, example.end), (4, 5))
        self.assertEqual(fact, {"actual": "4", "line": 2})

    def test_parameter_rows_and_fixture_are_bound_without_imports(self):
        index = self.index({"tests/test_api.py": """
import pytest
from library import double
raise RuntimeError('never execute')
@pytest.fixture
def number():
    return 4
def test_fixture(number):
    assert double(number) == 8
@pytest.mark.parametrize("n, result", [(3, 6), pytest.param(-1, -2, id="negative"), (0, 1)])
def test_double(n, result):
    assert double(n) == result
"""})
        self.assertEqual(index.outcomes, {"matched": 3, "discrepancy": 1})
        example, fact = index.mismatches["library.py", 1][0]
        self.assertEqual((example.expression, fact["actual"]), ("double(0)", "0"))

    def test_indirect_parameters_and_shadowed_imports_are_ignored(self):
        index = self.index({"tests/test_cases.py": """
from library import double
@pytest.mark.parametrize("n", [2], indirect=True)
def test_indirect(n):
    assert double(n) == 4
def test_other(double):
    assert double(2) == 5
"""})
        self.assertFalse(index.examples)

    def test_unresolved_prediction_cannot_promote_itself(self):
        index = self.index({"tests/test_api.py": """
from library import double
import pytest
def test_invalid():
    with pytest.raises(ValueError):
        double(None)
def test_answer():
    assert double(7) == 14
"""}, "def double(x):\n    return transform(x)")
        self.assertEqual(len(index.unresolved["library.py", 1]), 2)
        source = ReviewSource(None, "pinned", functional=True)
        source.examples = index
        source.modules = {"library.py": index.modules["library.py"]}
        batch, _ = next(source.api_batches())
        job, = next(iter(batch.values())).assignments
        self.assertEqual(job.prompt(), {"path": "library.py", "function_line": 1})
        self.assertFalse(index.relations)
        self.assertFalse(index.mismatches)

    def test_identity_is_stricter_than_equality(self):
        index = self.index({"tests/test_api.py": """
from library import double
def test_identity():
    assert double(0) is False
    assert double(0) == False
"""})
        self.assertEqual(index.outcomes, {"matched": 1, "discrepancy": 1})
        self.assertEqual(index.mismatches["library.py", 1][0][0].kind, "identity")
