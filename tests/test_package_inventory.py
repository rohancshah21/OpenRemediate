import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from cli_support import init_fixture

from openremediate.findings.package_inventory import (
    MAX_MANIFEST_BYTES,
    production_paths,
)
from openremediate.repository import GitRepository


class PackageInventoryTest(unittest.TestCase):
    def test_committed_manifest_takes_precedence_over_tutorials_and_worktree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "pyproject.toml"
            manifest.write_text('[project]\nname = "Field-Notes"\n')
            for path in ("docs_src/start/__init__.py", "field_notes/main.py", "field_notes/__init__.py",
                         "app/__init__.py", "field_notes/testing/test_notes.py"):
                (root / path).parent.mkdir(exist_ok=True, parents=True)
                (root / path).touch()
            revision = init_fixture(root, ".")
            manifest.write_text('[project]\nname = "app"\n')
            repository = GitRepository(root)
            self.assertEqual(production_paths(repository, repository.tree_blobs(revision)),
                             {"field_notes/main.py", "field_notes/__init__.py"})

    def test_nested_distributions_and_custom_package_directory(self):
        metadata = {
            "project": '[tool.setuptools]\npackage-dir = {"" = "python"}\npackages = ["foo"]',
            "sibling": '[tool.hatch.build.targets.wheel]\npackages = ["lib/a", "lib/b"]',
            "poetry": '[tool.poetry]\npackages = [{include = "engine", from = "backend"}]',
        }
        repository = Mock()
        repository.output.side_effect = lambda command, kind, blob: metadata[blob]
        entries = [(f"libs/{folder}/pyproject.toml", "100644", folder, len(body))
                   for folder, body in metadata.items()]
        expected = {"libs/project/python/foo/mod.py", "libs/sibling/lib/a/sub.py", "libs/sibling/lib/b/stubs.pyi",
                    "libs/poetry/backend/engine/part.py"}
        for path in expected | {"libs/project/stale/__init__.py", "libs/sibling/util.py", "libs/poetry/src/other.py"}:
            entries.append((path, "100644", "unused", 1))
        self.assertEqual(production_paths(repository, entries), expected)

    def test_layout_fallback_and_manifest_read_limits(self):
        repository = Mock()
        repository.output.return_value = "invalid ["
        entries = [
            ("pyproject.toml", "100644", "bad", 9),
            ("src/worker.py", "100755", "code", 400),
            ("src/tools/pack.py", "100644", "tool", 30),
            ("src/demo/run.py", "100644", "demo", 50),
            ("src/shortcut.py", "120000", "link", 15),
            ("setup.py", "100644", "ignored", 7),
            ("project/pyproject.toml", "100644", "large", MAX_MANIFEST_BYTES + 1),
            ("project/lib/__init__.py", "100644", "pkg", 0),
            ("project/try_it.py", "100644", "script", 42),
        ]
        self.assertEqual(production_paths(repository, entries),
                         {"src/worker.py", "src/tools/pack.py", "project/lib/__init__.py"})
        repository.output.assert_called_once_with("cat-file", "blob", "bad")

    def test_script_only_and_no_production_sources(self):
        support = [(name, "100644", "ignored", 10) for name in (
            "setup.py", "test_main.py", "data_test.py", "examples/main.py", "docs_src/start.py", ".venv/util.py",
        )]
        self.assertFalse(production_paths(None, support))
        self.assertEqual(production_paths(None, [*support, ("job.py", "100755", "job", 20)]), {"job.py"})
