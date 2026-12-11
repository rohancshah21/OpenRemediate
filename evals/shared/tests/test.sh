#!/bin/sh
set -eu
cd /opt/openremediate
exec python3 /tests/verify.py
