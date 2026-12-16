import json
import runpy
import ssl
import sys


context = runpy.run_path("examples/transport.py")["tls_context"]()
passed = context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
print(json.dumps({"cases": {"tls": {"status": "passed" if passed else "failed"}}}))
sys.exit(0 if passed else 1)
