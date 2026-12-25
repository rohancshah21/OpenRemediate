"""Run source-only local reviews and rescore saved evidence without Ollama."""
import argparse
import json
import re
import time
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory

from harbor_eval import GitPin, HarborEval, ROOT
from openremediate.findings.review import PythonReview
from openremediate.findings.evidence import check_evidence
from openremediate.repair.proposal import OllamaProvider
from openremediate.repository import GitRepository


def read(path):
    return json.loads(path.read_text())


def save(path, record):
    path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n")


class ScopedRepository(GitRepository):
    def __init__(self, path, files):
        super().__init__(path)
        self.files = set(files)

    def tree_blobs(self, revision):
        entries = super().tree_blobs(revision)
        selected = [entry for entry in entries if not self.files or entry[0] in self.files]
        if self.files - {entry[0] for entry in selected}:
            raise ValueError("A pinned benchmark source file is missing.")
        return selected


class RecordingProvider(OllamaProvider):
    def __init__(self, model, directory):
        super().__init__(model)
        self.directory = directory
        self.calls = 0
        self.resident_bytes = []

    def _post(self, endpoint, payload):
        if endpoint != "/api/chat":
            return super()._post(endpoint, payload)
        self.calls += 1
        prefix = self.directory / f"batch-{self.calls:02}"
        save(prefix.with_suffix(".request.json"), payload)
        response = super()._post(endpoint, payload)
        save(prefix.with_suffix(".response.json"), response)
        for model in HarborEval.ollama_info("ps")["models"]:
            if model["name"] == self.model:
                self.resident_bytes.append(model["size"])
        return response


def score(case, report):
    candidates = [s["candidate"] for finding in report["findings"] for s in finding["sources"] if s["kind"] == "ollama"]
    result = {"candidates": len(candidates), "matched": [], "status": "not_scored"}
    if report["status"] != "completed":
        result["status"] = "incomplete"
    elif case["kind"] == "clean":
        result["status"] = "flagged_clean" if candidates else "clean"
    elif case["kind"] == "defect":
        path, line = case["primary"], case["line"]
        def covers(entry):
            return entry["path"] == path and entry["start_line"] <= line <= entry["end_line"]
        for index, candidate in enumerate(candidates):
            claim = candidate["title"] + " " + candidate["explanation"]
            if any(covers(c) for c in candidate["citations"]) and all(
                re.search(term, claim, re.I) for term in case["concepts"]
            ):
                result["matched"].append(index)
        result["status"] = ("found" if result["matched"] else "missed"
                            if any(covers(c) for c in report["reviewed_modules"]) else "unreviewed")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["run", "score", "check"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--model", default="qwen2.5-coder:7b")
    parser.add_argument("--structured-context", action="store_true")
    parser.add_argument("--output", type=Path, help="New output directory for the check mode")
    parser.add_argument("--cases", type=Path, default=ROOT / "discovery.toml")
    parser.add_argument("--repairs", type=Path, help="Existing Harbor benchmark summary.json")
    args = parser.parse_args()
    directory = args.directory.resolve()
    if args.mode == "check":
        if args.output is None:
            parser.error("check requires --output")
        args.output.mkdir(parents=True)
        run = read(directory / "run.json")
        installed = next(m for m in HarborEval.ollama_info("tags")["models"] if m["name"] == args.model)
        if run["digest"] != installed["digest"]:
            raise ValueError("Evidence check requires the same model digest as the discovery run.")
        save(args.output / "run.json", run)
        for name, case in read(directory / "cases.json").items():
            dest = args.output / name
            dest.mkdir()
            with TemporaryDirectory() as temp:
                GitPin(case["url"], case["revision"]).checkout(temp)
                provider = RecordingProvider(args.model, dest)
                provider.require_local_model()
                started = time.monotonic()
                report = check_evidence(read(directory / name / "review.json"), GitRepository(Path(temp)), provider)
                save(dest / "review.json", report)
                save(dest / "metrics.json", {"elapsed_seconds": round(time.monotonic() - started, 2),
                     "requests": provider.calls, "ollama_loaded_bytes": max(provider.resident_bytes, default=None)})
        return 0
    live = args.mode == "run"
    if live:
        directory.mkdir(parents=True)
        config = tomllib.loads(args.cases.read_text())
        for name, case in config.items():
            if "revision" not in case:
                case.update(tomllib.loads((ROOT / name / "case.toml").read_text())["fixture"])
        save(directory / "cases.json", config)
        model = next(m for m in HarborEval.ollama_info("tags")["models"] if m["name"] == args.model)
        save(directory / "run.json", {"model": model["name"], "digest": model["digest"],
             "openremediate": GitRepository(ROOT.parent).output("rev-parse", "HEAD"),
             "configuration": "structured-source-only" if args.structured_context else "chunked-source-only", "max_modules": 12})
        if args.repairs:
            save(directory / "repair-summary.json", read(args.repairs))
    config = read(directory / "cases.json")
    results = {}
    for name, case in config.items():
        dest = directory / name
        if live:
            dest.mkdir()
            with TemporaryDirectory() as temp:
                GitPin(case["url"], case["revision"]).checkout(temp)
                repo = ScopedRepository(Path(temp), case.get("files", []))
                provider = RecordingProvider(args.model, dest)
                started = time.monotonic()
                report, _ = PythonReview().review_checkout(repo, case["revision"], args.model, 12, provider=provider,
                                                            structured=args.structured_context)
                save(dest / "review.json", report)
                save(dest / "metrics.json", {"elapsed_seconds": round(time.monotonic() - started, 2),
                     "ollama_loaded_bytes": max(provider.resident_bytes, default=None), "requests": provider.calls})
        report = read(dest / "review.json")
        if report["revision"] != case["revision"]:
            raise ValueError(f"Revision mismatch: {name}")
        results[name] = {**score(case, report), **read(dest / "metrics.json")}
        print(name, results[name], flush=True)
    repairs = directory / "repair-summary.json"
    controls = {name: result["outcome"] for name, result in read(repairs)["cases"].items()} if repairs.exists() else {}
    save(directory / "summary.json", {"discovery": results, "saved_proposal_controls": controls})
    return int(any(row["status"] == "incomplete" for row in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
