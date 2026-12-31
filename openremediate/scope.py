from pathlib import PurePosixPath

PYTHON_SUFFIXES = (".py", ".pyi")


def is_python_source(path):
    return PurePosixPath(path).suffix in PYTHON_SUFFIXES


def is_behavior_document(path):
    path = PurePosixPath(path)
    return path.suffix.lower() in {".md", ".rst"} and (
        path.stem.lower() == "readme" or not {"doc", "docs", "examples"}.isdisjoint(path.parts[:-1])
    )


def relative_path(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Expected a relative file path of at most 4096 characters.")
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or ".." in path.parts or "\\" in value or "\0" in value:
        raise ValueError("Source path must be relative and stay inside the checkout.")
    return path


def python_path(value):
    path = relative_path(value)
    if not is_python_source(path):
        raise ValueError("Expected a Python source or stub path ending in .py or .pyi.")
    return path


def behavior_evidence_path(value):
    path = relative_path(value)
    if not (is_python_source(path) or is_behavior_document(path)):
        raise ValueError("Expected Python source or repository documentation for behavior evidence.")
    return path
