import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from cli_support import init_fixture

from openremediate.findings.inventory import MAX_PARSE_BYTES, SourceInventory
from openremediate.findings.review import ReviewChunk, ReviewSource
from openremediate.repository import GitRepository


class InventoryTests(unittest.TestCase):
    def test_all_roles_survive_model_limit_and_dirty_checkout(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                "lib/__init__.py": "def f(x):\n    return x+1",
                "lib/a.py": "x = '�'", "lib/a.pyi": "x: int",
                "tools/run.py": "raise RuntimeError('never import')",
                "tests/test_units.py": "def test_x():\n    assert True",
                "examples/demo.py": "print(1)", "broken.py": "def bad(:",
                "bin/run": "#!/usr/bin/env python3\nprint(1)",
                "bin/sh": "#!/bin/sh\nexit 1", "empty.py": "",
            }
            for name, text in files.items():
                file = root / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text)
                if name.startswith("bin/"):
                    file.chmod(0o755)
            revision = init_fixture(root, ".")
            (root / "lib/__init__.py").write_text("x=1")
            source = ReviewSource(GitRepository(root), revision, functional=True)
            source.load(1, focused=True)
            self.assertEqual(len(source.modules), 1)
            rows = source.inventory.files
            self.assertEqual(set(rows), set(files) - {"bin/sh"})
            self.assertEqual(rows["lib/__init__.py"]["ranges"], [[1, 2]])
            self.assertEqual(rows["lib/a.py"]["status"], "parsed")
            self.assertEqual(rows["lib/a.pyi"]["mapped_lines"], 0)
            self.assertEqual(rows["tests/test_units.py"]["role"], "test")
            self.assertEqual(rows["bin/run"]["ranges"], [[2, 2]])
            self.assertEqual(rows["broken.py"]["status"], "parse_error")
            self.assertEqual(rows["empty.py"]["status"], "empty")
            report = source.inventory.report()
            self.assertEqual(report["by_role"]["test"]["scopes"], 2)
            self.assertEqual(report["by_role"]["tool"]["raise_lines"], 1)
            self.assertEqual(report["totals"]["excerpt_lines"], 0)
            self.assertNotIn("ranges", report["files"]["lib/__init__.py"])

    def test_excerpt_counts_require_mapped_nontruncated_distinct_lines(self):
        source = SourceInventory({"work.py"})
        repo = Mock()
        repo.run.return_value = Mock(returncode=0, stdout="# comment\nx = 1\ny = x\n")
        source.read(repo, ("work.py", "100644", "oid", 22))
        chunk = ReviewChunk("work.py", [
            {"line": n, "text": "", "truncated": n == 3} for n in (1, 2, 3)
        ])
        source.note_batch([chunk, chunk])
        report = source.report()
        self.assertEqual(report["totals"]["mapped_lines"], 2)
        self.assertEqual(report["totals"]["excerpt_lines"], 1)
        self.assertEqual(report["totals"]["write_reads"], 1)

    def test_large_and_non_regular_files_are_explicit(self):
        inventory = SourceInventory(set())
        repo = Mock()
        inventory.read(repo, ("big.py", "100644", "oid", MAX_PARSE_BYTES + 1))
        inventory.read(repo, ("link.py", "120000", "oid", 20))
        repo.run.assert_not_called()
        self.assertEqual(inventory.report()["statuses"], {"size_limit": 1, "non_regular": 1})
