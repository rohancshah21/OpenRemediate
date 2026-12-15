import hashlib
import json
import runpy
import sys


digest = runpy.run_path("examples/url_discovery/digest.py")["artifact_digest"]
passed = digest(b"test") == hashlib.sha256(b"test").hexdigest()
print(json.dumps({"cases": {"digest": {"status": "passed" if passed else "failed"}}}))
sys.exit(0 if passed else 1)
