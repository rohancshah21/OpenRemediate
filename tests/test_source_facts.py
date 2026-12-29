import unittest

from openremediate.findings.related import excerpt_lines
from openremediate.findings.source_facts import SourceFacts


class SourceFactsTest(unittest.TestCase):
    def test_links_a_literal_and_assignment_to_their_original_lines(self):
        lines = ["setting = ''", "configure(active=setting)", "configure(active=False)"]
        index = SourceFacts({"app.py": lines})
        facts = index.select([{"path": "app.py", "excerpts": excerpt_lines(lines, 1, 3)}])
        self.assertEqual([(fact["line"], fact["kind"]) for fact in facts], [
            (3, "literal_keyword"), (2, "preceding_module_assignment"),
        ])
        self.assertEqual(facts[1]["assignment_line"], 1)
        self.assertIs(facts[0]["value"], False)
        without_assignment = index.select([{"path": "app.py", "excerpts": excerpt_lines(lines, 2, 3)}])
        self.assertEqual([fact["line"] for fact in without_assignment], [3])

    def test_boolean_setting_survives_a_crowded_fact_table(self):
        lines = [f"widget(label={number!r})" for number in range(20)] + ["client(verify=False)"]
        found = SourceFacts({"app.py": lines}).select([
            {"path": "app.py", "excerpts": excerpt_lines(lines, 1, len(lines))},
        ])
        self.assertEqual(found[0]["line"], 21)
        self.assertIs(found[0]["value"], False)

    def test_a_local_parameter_does_not_inherit_a_module_literal(self):
        lines = ["setting = False", "def configure_local(setting):", "    configure(active=setting)"]
        facts = SourceFacts({"app.py": lines}).select([
            {"path": "app.py", "excerpts": excerpt_lines(lines, 1, len(lines))},
        ])
        self.assertEqual(facts, [])

    def test_links_positional_arguments_only_when_the_import_and_helper_are_visible(self):
        modules = {"pkg/caller.py": ["from policy import match", "match(actor, actor)"],
                   "pkg/policy.py": ["def match(actor, owner):", "    return actor == owner"]}
        index = SourceFacts(modules)
        caller = {"path": "pkg/caller.py", "excerpts": excerpt_lines(modules["pkg/caller.py"], 1, 2)}
        helper = {"path": "pkg/policy.py", "excerpts": excerpt_lines(modules["pkg/policy.py"], 1, 2)}
        fact, = index.select([caller, helper])
        self.assertEqual(fact["arguments"], {"actor": "actor", "owner": "actor"})
        self.assertEqual(fact["definition"], {"path": "pkg/policy.py", "line": 1})
        self.assertEqual(index.select([caller]), [])

    def test_evidence_check_receives_the_same_source_facts(self):
        from unittest.mock import Mock, patch
        from openremediate.findings.evidence import check_evidence

        lines = ["client.configure(verify=False)"]
        provider = Mock()
        provider.request_structured.return_value = {
            "reason": "The explicit flag is visible.",
            "premises": [{
                "claim": "verify is False", "status": "supported",
                "references": [{"path": "app.py", "line": 1, "quote": "verify=False"}],
            }],
        }
        report = {"revision": "pinned", "findings": [{"sources": [{
            "kind": "ollama", "candidate": {"title": "Setting", "explanation": "The verify flag is False.",
                                            "assumptions": [], "citations": [
                                                {"path": "app.py", "start_line": 1, "end_line": 1},
                                            ]},
        }]}]}
        with patch("openremediate.findings.context.ContextBuilder._committed_lines", return_value=lines):
            checked = check_evidence(report, "repo", provider)
        payload, _, _ = provider.request_structured.call_args.args
        self.assertEqual(payload["source_facts"], SourceFacts({"app.py": lines}).select(payload["source"]))
        self.assertEqual(checked["findings"][0]["sources"][0]["evidence_check"]["verdict"], "supported")
