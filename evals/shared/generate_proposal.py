"""Ask the pinned Ollama provider for line edits and save a contributor proposal."""

import json
import sys
from pathlib import Path

from openremediate.repair.proposal import OllamaProvider, ProposalGenerator, UnifiedDiff


class LineEditProvider(OllamaProvider):
    """Use the existing structured edit protocol for this contributor report."""

    def request(self, context, *, edit_lines=False):
        result = super().request(context, edit_lines=True)
        if not isinstance(result, dict) or result.keys() != {"rationale", "replacement", "manual_review"}:
            raise ValueError("Ollama did not return a structured edit or a manual-review reason.")
        edit = result["replacement"]
        patch = None if edit is None else UnifiedDiff.from_replacement(context["path"], edit, context["excerpts"])
        return {
            "rationale": result["rationale"],
            "diff": patch.text if patch else None,
            "manual_review": result["manual_review"],
        }


if __name__ == "__main__":
    try:
        proposal = ProposalGenerator(LineEditProvider(sys.argv[2])).generate(Path(sys.argv[1]))
    except (OSError, ValueError) as error:
        sys.exit(f"Propose failed: {error}")
    print(json.dumps(proposal, indent=2))
