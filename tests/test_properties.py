"""Functional relations are sourced from the repository. Only data crosses the model boundary."""

import ast
import os
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from openremediate.findings.properties import Relation, document_relations, relations
from openremediate.findings.property_runner import (
    check_property,
    discover_properties,
    parse_result,
    repair_site,
)
from openremediate.findings.property_worker import check

IMAGE = "sha256:" + "1" * 64


class RelationTests(unittest.TestCase):
    def setUp(self):
        self.targets = {("api", name): {("api.py", i)} for i, name in enumerate(("pack", "unpack"), 1)}

    def test_doctest_keeps_order_and_links_import_alias(self):
        lines = [">>> import api as lib", ">>> seed = [2]", ">>> data = lib.pack(seed)",
                 ">>> lib.unpack(data)", "[2]"]
        relation, = document_relations("guide.md", lines, self.targets)
        self.assertEqual(relation, Relation("guide.md", 2, 5, ("api.pack", "api.unpack"), (), "[2]"))
        for bad in (["[3]"], ["get_value()"], []):
            self.assertEqual(list(document_relations("guide.md", lines[:-1] + bad, self.targets)), [])

    def test_intervening_mutation_or_ambiguous_binding_breaks_chain(self):
        body = ast.parse("v = api.pack(3)\nv.clear()\nassert api.unpack(v) == 3").body
        imports = {("api",): ("api",)}
        self.assertFalse(list(relations("test_api.py", body, imports, self.targets)))
        self.targets["api", "pack"].add(("other.py", 9))
        self.assertFalse(list(relations("test_api.py", body[::2], imports, self.targets)))

    def test_equivalent_calls_and_nested_relationships(self):
        body = ast.parse("assert api.pack('a') == api.unpack('a')\nassert api.pack(api.unpack(5)) == 5").body
        a, b = relations("test_api.py", body, {("api",): ("api",)}, self.targets)
        self.assertEqual(a.describe()["relation"], "api.pack(x) == api.unpack(x)")
        self.assertEqual(b.describe()["relation"], "api.pack(api.unpack(x)) == x")


class WorkerTests(unittest.TestCase):
    def observe(self, fn):
        with patch("openremediate.findings.property_worker.load", side_effect=[[fn], []]):
            return check({"left": ["api.f"], "right": [], "seed": "[1]", "variants": ["[1, 7, 3]"]})

    def test_pass_control_failure_and_minimal_witness(self):
        self.assertEqual(self.observe(list)["status"], "passed")
        self.assertEqual(self.observe(lambda x: x + [1])["status"], "control_failed")

        def transform(x):
            if 7 in x:
                raise ValueError("bad input")
            return x

        result = self.observe(transform)
        self.assertEqual(result["status"], "counterexample")
        self.assertEqual(result["input"], "[7]")

    def test_unstable_result_is_not_a_counterexample(self):
        values = iter(([1], None, [7], [3], [1], [1], [1, 7, 3]))
        self.assertEqual(self.observe(lambda _: next(values))["status"], "unstable")

    def test_malformed_runner_output_is_rejected(self):
        for raw in (b'{}', b'{"status":"counterexample"}', b'{"status":"unchecked"}',
                    (b'{"status":"counterexample","input":"1","observation":{"error":"E","message":"m",'
                    b'"trace":[["file.py",false]]},"passing_lines":[]}')):
            with self.assertRaises(ValueError):
                parse_result(raw)

    def test_caller_requires_evidence_of_alternative_branch(self):
        source = SimpleNamespace(modules={"api.py": ["if small:", "    narrow()", "else:", "    wide()"]})
        record = {"observation": {"trace": [["api.py", 2], ["other.py", 9]]},
                  "passing_lines": [["api.py", 1], ["api.py", 4]]}
        self.assertEqual(repair_site(source, None, record), ("api.py", 1))
        record["passing_lines"] = []
        self.assertEqual(repair_site(source, None, record), ("other.py", 9))


class PropertyReviewTests(unittest.TestCase):
    def setUp(self):
        self.relation = Relation("guide.rst", 2, 4, ("box.pack", "box.unpack"), (), "[3]")
        self.source = SimpleNamespace(repository=Mock(), revision="pin",
                                      examples=SimpleNamespace(composition=SimpleNamespace(jobs={}), relations={self.relation.key: self.relation}))
        self.provider = Mock()

    @patch.dict(os.environ, {}, clear=True)
    def test_read_only_default(self):
        result = check_property(self.source, self.provider, self.relation)
        self.assertEqual(result["status"], "skipped")
        self.provider.request_structured.assert_not_called()

    @patch.dict(os.environ, OPENREMEDIATE_PROPERTY_IMAGE=IMAGE)
    @patch("openremediate.findings.property_runner.run_container")
    def test_only_known_choices_run_and_all_families_remain_eligible(self, runner):
        for choice, status in (("print(123)", "invalid"), (None, "invalid")):
            self.provider.request_structured.return_value = {"choice": choice}
            self.assertEqual(check_property(self.source, self.provider, self.relation)["status"], status)
        runner.assert_not_called()
        self.provider.request_structured.return_value = {"choice": "abstain"}
        runner.return_value = {"status": "passed"}
        row = check_property(self.source, self.provider, self.relation)
        self.assertTrue(row["model_abstained"])
        self.assertEqual(row["status"], "passed")
        job = runner.call_args.args[-1]
        self.assertEqual(job["variants"][0], "[]")
        self.assertIn("[-129]", job["variants"])
        self.assertNotIn(job["seed"], job["variants"])

    @patch.dict(os.environ, OPENREMEDIATE_PROPERTY_IMAGE=IMAGE)
    @patch("openremediate.findings.property_runner.run_container", side_effect=FileNotFoundError("docker"))
    def test_missing_runtime_is_reported_without_a_finding(self, runner):
        self.provider.request_structured.return_value = {"choice": "sequence"}
        findings = Mock()
        row, = discover_properties(self.source, self.provider, findings)
        self.assertEqual(row["status"], "setup_error")
        findings.merge.assert_not_called()


@unittest.skipUnless(os.environ.get("OPENREMEDIATE_PROPERTY_IMAGE"), "requires approved local Docker image")
class DockerIntegrationTests(unittest.TestCase):
    def test_url_review_executes_only_pinned_code_and_cites_the_decision(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from cli_support import init_fixture, invoke

        from openremediate.repository import GitRepository
        from openremediate.workflows.remote import PublicGitSource

        def answer(payload, *args, **kwargs):
            return {"choice": "text"} if "variations" in payload else {}

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "guide.rst").write_text(">>> import box\n>>> v = box.pack('hi')\n>>> box.unpack(v)\n'hi'\n")
            api = root / "box.py"
            api.write_text("""def special(s):
    raise ValueError('unhandled empty string')

def pack(s):
    if not s:
        return special(s)
    else:
        return s[::-1]

def unpack(s):
    return s[::-1]
""")
            sha = init_fixture(root, ".")
            api.write_text("raise RuntimeError('worktree must not be imported')")
            with (
                patch.object(PublicGitSource, "fetch", return_value=(GitRepository(root), sha)),
                patch("openremediate.findings.review.OllamaProvider.require_local_model"),
                patch("openremediate.findings.review.OllamaProvider.request_structured", side_effect=answer),
            ):
                code, out, err = invoke("review", "https://example.org/demo.git")
            self.assertEqual(code, 0, err)
            report = json.loads(out)["review"]
            record, = report["property_checks"]
            self.assertEqual(record["status"], "counterexample", record)
            self.assertEqual(record["input"], "''")
            finding, = report["findings"]
            self.assertEqual((finding["path"], finding["start_line"]), ("box.py", 5))
            self.assertEqual(report["revision"], sha)
            self.assertIn("worktree", api.read_text())

    def test_url_review_checks_option_interactions_without_model_selection(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from cli_support import init_fixture, invoke

        from openremediate.repository import GitRepository
        from openremediate.workflows.remote import PublicGitSource

        for broken in (True, False):
            with self.subTest(broken=broken), TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "test_api.py").write_text("""from api import render
def test_reverse():
    assert render([1], reverse=True) == [1]
def test_collapse():
    assert render([1], collapse=True) == [1]
""")
                (root / "api.py").write_text(f"""def render(items, *, reverse=False, collapse=False) -> list:
    if reverse and collapse:
        return {('[items[1]]' if broken else 'items')}
    return items
""")
                sha = init_fixture(root, ".")
                with (
                    patch.object(PublicGitSource, "fetch", return_value=(GitRepository(root), sha)),
                    patch("openremediate.findings.review.OllamaProvider.require_local_model"),
                    patch("openremediate.findings.review.OllamaProvider.request_structured", return_value={}),
                ):
                    code, out, err = invoke("review", "https://example.org/demo.git")
                self.assertEqual(code, 0, err)
                report = json.loads(out)["review"]
                record, = report["property_checks"]
                self.assertEqual(record["status"], "counterexample" if broken else "passed", record)
                self.assertEqual(len(report["findings"]), int(broken))
                if broken:
                    self.assertEqual(report["findings"][0]["path"], "api.py")
