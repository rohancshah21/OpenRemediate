"""Standalone worker. Run only inside the isolated Python container."""

import ast
import contextlib
import importlib
import json
import os
import subprocess
import sys
import tarfile
import traceback
from pathlib import Path

ROOT = Path("/tmp/project")
SITE = Path("/tmp/packages")


def prepare():
    ROOT.mkdir()
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tree:
        for entry in tree:
            if entry.isfile():
                tree.extract(entry, ROOT, filter="data")
    os.chdir(ROOT)
    sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(SITE)]


def resolve(name):
    if name in {"builtins.str", "builtins.tuple", "builtins.list", "builtins.bytes"}:
        return getattr(importlib.import_module("builtins"), name.split(".")[1])
    module, attr = name.rsplit(".", 1)
    mod = importlib.import_module(module)
    if not Path(mod.__file__).resolve().is_relative_to(ROOT):
        raise ValueError("Imported module is outside the checkout")
    return getattr(mod, attr)


def load(names):
    try:
        return [resolve(n) for n in names]
    except ModuleNotFoundError:
        if SITE.exists() or not (ROOT / "pyproject.toml").exists():
            raise
        # Some packages generate version modules during an offline build.
        subprocess.run([sys.executable, "-I", "-m", "pip", "install", "--no-index", "--no-deps",
                        "--no-build-isolation", "--target", str(SITE), "."],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=20,
                       env={**os.environ, "SETUPTOOLS_SCM_PRETEND_VERSION": "0+local", "HOME": "/tmp"})
        importlib.invalidate_caches()
        return [resolve(n) for n in names]


def apply(functions, value):
    for fn in functions:
        value = fn(value)
    return value


def observe(left, right, value):
    try:
        a = apply(left, ast.literal_eval(value))
        b = apply(right, ast.literal_eval(value))
        if a != b:
            return {"actual": repr(a)[:160], "expected": repr(b)[:160]}
    except Exception as error:  # noqa: BLE001 - record exceptions from the project
        frames = [f for f in traceback.extract_tb(error.__traceback__) if Path(f.filename).is_relative_to(ROOT)]
        result = {"error": type(error).__name__, "message": str(error)[:180]}
        if frames:
            result["trace"] = [[str(Path(f.filename).relative_to(ROOT)), f.lineno] for f in frames[-12:]]
        return result
    return None


def minimize(left, right, value, failure):
    """Keep only reductions that reproduce the same observation."""
    witness = ast.literal_eval(value)
    if isinstance(witness, (list, tuple, str, bytes)):
        for i in reversed(range(len(witness))):
            smaller = witness[:i] + witness[i + 1:]
            if observe(left, right, repr(smaller)) == failure:
                witness = smaller
    return repr(witness)


def passing_lines(left, right, value, failure):
    paths = {str(ROOT / file) for file, _ in failure.get("trace", [])}
    seen = set()

    def trace(frame, event, arg):
        file = frame.f_code.co_filename
        if file not in paths:
            return None
        if event == "line":
            seen.add((str(Path(file).relative_to(ROOT)), frame.f_lineno))
        return trace

    sys.settrace(trace)
    try:
        if observe(left, right, value) is None:
            return sorted(seen)[:512]
        return []
    finally:
        sys.settrace(None)


def check(job):
    left, right = load(job["left"]), load(job["right"])
    seed = job["seed"]
    if failure := observe(left, right, seed):
        return {"status": "control_failed", "observation": failure}
    passing = seed
    for i, value in enumerate(job["variants"], 1):
        failure = observe(left, right, value)
        if failure is None:
            passing = value
            continue
        value = minimize(left, right, value, failure)
        stable = observe(left, right, seed) is None and observe(left, right, value) == failure
        return {"status": "counterexample" if stable else "unstable", "input": value,
                "passing_lines": passing_lines(left, right, passing, failure),
                "passing": passing, "observation": failure, "tried": i}
    return {"status": "passed", "tried": len(job["variants"])}


def main(job):
    try:
        with contextlib.redirect_stdout(sys.stderr):
            prepare()
            result = check(job)
    except Exception as error:  # noqa: BLE001 - record exceptions from the project
        result = {"status": "setup_error", "reason": f"{type(error).__name__}: {str(error)[:200]}"}
    print(json.dumps(result))


if __name__ == "__main__":
    main(json.loads(sys.argv[1]))
