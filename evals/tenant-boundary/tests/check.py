import json
import sys
from pathlib import Path


sys.path.insert(0, str(Path("tests/fixtures/review_tenant").resolve()))
from documents import read_document


def check():
    assert read_document("owner", {"tenant": "owner", "body": "expected"}) == "expected"
    try:
        read_document("other", {"tenant": "owner", "body": "synthetic"})
    except PermissionError:
        return True
    return False


passed = check()
print(json.dumps({"cases": {"tenant_boundary": {"status": "passed" if passed else "failed"}}}))
sys.exit(0 if passed else 1)
