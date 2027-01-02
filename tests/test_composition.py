"""Exercise option interactions using unrelated APIs and synthetic inputs."""

import unittest
from unittest.mock import patch

from openremediate.findings.evidence_index import EvidenceIndex
from openremediate.findings.property_worker import combination


def plans(api, tests):
    index = EvidenceIndex({"api.py": api.splitlines()})
    list(index._test_examples("tests/test_api.py", tests.splitlines()))
    return list(index.composition.jobs.values())


FUNCTION = """
def arrange(data, *, descending=False, unique=False) -> list:
    return data
"""
CALLS = """
from api import arrange as order
def test_direction():
    assert order([1, 2], descending=True)
def test_filter():
    assert order([2, 2], unique=True)
"""


class CompositionTests(unittest.TestCase):
    def test_alias_preserves_literal_settings_and_citations(self):
        job, = plans(FUNCTION, CALLS)
        self.assertEqual(job["factory"], "api.arrange")
        self.assertEqual(job["options"], {"descending": "True", "unique": "True"})
        self.assertEqual(job["lines"], [4, 6])
        self.assertEqual(job["returns"], "list")

    def test_already_exercised_inputs_are_skipped_in_either_order(self):
        extra = "def test_pair():\n    assert order([2, 2], unique=True, descending=True)\n"
        self.assertFalse(plans(FUNCTION, CALLS + extra))
        self.assertFalse(plans(FUNCTION, extra + CALLS))

    def test_no_dynamic_inputs_shadowing_or_incompatible_shapes(self):
        for changed in ("lookup()", "'text'", "*args"):
            with self.subTest(changed=changed):
                self.assertFalse(plans(FUNCTION, CALLS.replace("[2, 2]", changed)))
        self.assertFalse(plans(FUNCTION, CALLS.replace("test_filter()", "test_filter(order)")))
        self.assertFalse(plans(FUNCTION, CALLS.replace("unique=True", "unique=dynamic()")))

    def test_method_on_configured_instance(self):
        api = """
class Label:
    def __init__(self, prefix: str = '-', suffix: Callable[[], str] = str): ...
    def render(self, item) -> str: ...
"""
        tests = """
from api import Label
def test_prefix():
    label = Label(prefix='>')
    assert label.render(42)
def test_suffix():
    label = Label(suffix=str)
    assert label.render(7)
"""
        job, = plans(api, tests)
        self.assertEqual(job["options"], {"prefix": "empty_text", "suffix": "empty_callback"})

        class Label:
            def __init__(self, prefix="-", suffix=lambda: "!"):
                self.text = prefix + suffix()

            def render(self, item):
                return self.text[0] + str(item)

        with patch("openremediate.findings.property_worker.load", return_value=[Label]):
            self.assertEqual(combination(job)["status"], "counterexample")

    def test_control_failures_rejections_and_unstable_exceptions(self):
        job, = plans(FUNCTION, CALLS)
        for outcomes, status in (
            ([[], [], [], []], "passed"),
            ([[], IndexError()], "control_failed"),
            ([[], [], [], ValueError()], "inconclusive"),
            ([[], [], [], IndexError(), [], [], [], []], "unstable"),
            ([[], [], [], IndexError(), [], [], [], IndexError()], "counterexample"),
        ):
            with self.subTest(status=status):
                results = iter(outcomes)

                def arrange(data, results=results, **kwargs):
                    self.assertEqual(data, [2, 2])
                    data.clear()
                    result = next(results)
                    if isinstance(result, Exception):
                        raise result
                    return result

                with patch("openremediate.findings.property_worker.load", return_value=[arrange]):
                    self.assertEqual(combination(job)["status"], status)
