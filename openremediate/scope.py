from pathlib import PurePosixPath


PYTHON_SUFFIXES = (".py", ".pyi")


def is_python_source(path):
    return PurePosixPath(path).suffix in PYTHON_SUFFIXES
