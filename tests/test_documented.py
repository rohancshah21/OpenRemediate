import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cli_support import init_fixture, invoke

from openremediate.findings.documented import EXAMPLE_FIELDS
from openremediate.repository import GitRepository
from openremediate.workflows.remote import PublicGitSource, PublicScan


class DocumentedReviewTest(unittest.TestCase):
    def test_public_review_pairs_pinned_examples_with_code_and_carries_citations_to_proposal(self):
        cases = {
            "doctest": ("engine.py", 3, 4, None),
            "assertion": ("tests/test_engine.py", 4, 5,
                          ("from engine import convert as render\n\ndef test_edges():\n"
                           "    actual = render(0)\n    assert actual == 1\n")),
            "documentation": ("README.md", 4, 4,
                              "# Usage\n```python\nfrom engine import convert\nassert convert(0) == 1\n```\n"),
        }
        for label, (evidence, first, last, content) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                checkout = Path(directory).resolve() / "checkout"
                checkout.mkdir()
                source = checkout / "engine.py"
                if content is None:
                    source.write_text('def convert(value):\n    """Convert a value.\n    >>> convert(0)\n    1\n    """\n'
                                      '    return value\n')
                else:
                    source.write_text("def convert(value):\n    return value\n")
                    support = checkout / evidence
                    support.parent.mkdir(parents=True, exist_ok=True)
                    support.write_text(content)
                revision = init_fixture(checkout, ".")
                implementation_line = 6 if content is None else 2
                original = source.read_text()
                source.write_text("# hidden working tree edit\n")
                scan = {"schema_version": 2, "findings": [],
                        "provenance": {"commit_sha": revision, "working_tree": "clean"}}
                observed = []

                def answer(payload, instructions, fields, *, observed=observed, line=implementation_line, **options):
                    if fields == EXAMPLE_FIELDS:
                        observed.append(payload)
                        return {"status": "known", "line": line,
                                "trace": "The return expression is the input.", "actual": "0"}
                    return {"candidates": []}

                with (
                    patch.object(PublicGitSource, "fetch", return_value=(GitRepository(checkout), revision)),
                    patch.object(PublicScan, "scan_checkout", return_value=(scan, 0)),
                    patch("openremediate.findings.review.OllamaProvider.require_local_model"),
                    patch("openremediate.findings.review.OllamaProvider.request_structured", side_effect=answer),
                ):
                    code, output, error = invoke("scan-url", "https://example.org/engine.git", "--model", "local")

                self.assertEqual(code, 0, error)
                self.assertEqual(len(observed), 1)
                self.assertNotIn("hidden working tree edit", str(observed))
                self.assertIn("convert", str(observed[0]))
                self.assertEqual(observed[0]["literal_result"]["actual"], "0")
                report = Path(directory) / "scan.json"
                report.write_text(output)
                finding, = json.loads(output)["review"]["findings"]
                candidate = finding["sources"][0]["candidate"]
                self.assertEqual(candidate["basis"], "documented_behavior")
                self.assertEqual(
                    [(cite["path"], cite["start_line"], cite["end_line"]) for cite in candidate["citations"]],
                    [("engine.py", implementation_line, implementation_line), (evidence, first, last)],
                )

                source.write_text(original)
                code, output, error = invoke(
                    "context", str(checkout), "--review-report", str(report), "--finding-index", "0",
                )
                self.assertEqual(code, 0, error)
                context = Path(directory) / "context.json"
                context.write_text(output)
                with patch("openremediate.repair.proposal.OllamaProvider.request", return_value={
                    "rationale": "Match the pinned example.", "manual_review": None,
                    "replacement": {"start_line": implementation_line, "end_line": implementation_line,
                                    "lines": ["    return value + 1"]},
                }) as provider:
                    code, output, error = invoke("propose", str(context), "--provider", "ollama", "--model", "local")
                self.assertEqual(code, 0, error)
                self.assertEqual(json.loads(output)["path"], "engine.py")
                self.assertTrue(any(block["path"] == evidence and block["relationship"] == "citation"
                                    for block in provider.call_args.args[0]["related_excerpts"]))


class DocumentedInputsTest(unittest.TestCase):
    def test_binds_literal_arguments_and_skips_unknown_values(self):
        import ast

        from openremediate.findings.example_facts import literal_example_fact

        tree = ast.parse("def scale(value, /, offset=1, *, factor):\n    return value * factor + offset")
        self.assertEqual(literal_example_fact(tree, 1, {1, 2}, "scale(4, factor=2)", ""),
                         {"line": 2, "actual": "9"})
        for expr in ("scale(value=1, factor=2)", "scale(2)", "scale(2, factor=unknown)",
                     "scale(2, **options)", "scale(1, 2, offset=1, factor=3)"):
            with self.subTest(expr=expr):
                self.assertIsNone(literal_example_fact(tree, 1, {1, 2}, expr, ""))

    def test_option_help_links_to_converter_and_skips_ambiguous_calls(self):
        from openremediate.findings.documented import DocumentedExamples
        from openremediate.findings.review import ReviewSource

        source = [
            'parser.add_argument("--mode", help="Use --mode=wide for 80 columns.")',
            'def columns(mode):',
            '    """Narrow uses 40 columns and wide uses 80."""',
            '    return 40',
            'width = columns(opts.mode)',
        ]

        def batches(lines):
            review = ReviewSource(None, "pinned", documented=True)
            review.modules = {"display.py": lines}
            review.examples = DocumentedExamples(review.modules)
            return [batch["display.py"] for batch in review.focused_batches(12) if batch["display.py"].example]

        item, = batches(source)
        self.assertEqual(item.example.option.usage, "--mode=wide")
        self.assertEqual(item.example.expression, "columns('wide')")
        self.assertEqual(item.fact, {"line": 4, "actual": "40"})
        self.assertEqual(batches(source + ["other = columns(config.mode)"]), [])
        self.assertEqual(batches([source[0].replace("help=", "type=int, help="), *source[1:]]), [])
        self.assertEqual(batches([*source[:4], "width = columns(opts.other)"]), [])

    def test_append_option_comparison_rejects_undocumented_results_and_preserves_input(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        from openremediate.findings.documented import DocumentedExamples
        from openremediate.findings.review import PythonReview, ReviewSource

        lines = [
            'parser.add_argument("--label", action="append", dest="labels",',
            '                    help="Use --label=auto to return None.")',
            'def normalize(labels):',
            '    """Return None for automatic labels and the list otherwise."""',
            '    return None if True in labels else [label for label in labels if label is not True]',
            'result = normalize(settings.labels)',
        ]
        source = ReviewSource(None, "pinned", documented=True)
        source.modules = {"display.py": lines}
        source.examples = DocumentedExamples(source.modules)
        run = SimpleNamespace(source=source, provider=Mock())
        batch, = [b for b in source.focused_batches(12) if b["display.py"].example]
        primary = batch["display.py"]
        self.assertEqual(primary.fact["actual"], "['auto']")
        for verdict, expected in (("abstain", "None"), ("bug", "42"), ("bug", "['auto']")):
            run.provider.request_structured.return_value = {"verdict": verdict, "expected": expected}
            self.assertEqual(PythonReview._compare_example(run, primary), [])
        run.provider.request_structured.return_value = {"verdict": "bug", "expected": "None"}
        finding, = PythonReview._compare_example(run, primary)
        self.assertEqual([item["start_line"] for item in finding["citations"]], [5, 2, 6])
        self.assertIn("True in labels", finding["explanation"])
        self.assertIn("list containing the string 'auto'", finding["explanation"])
