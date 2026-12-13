#!/usr/bin/env bash
# Runs the finding 1 reproduction tests on Linux or macOS.
# Usage (from this folder):  ./run.sh   or   AGY_GATEWAY_DIR=/path/to/agy-poc-main/gateway ./run.sh
# Creates .venv here, installs the gateway's packages from PyPI (or your pip mirror) plus pytest, then runs the tests.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export AGY_GATEWAY_DIR="$(cd "${AGY_GATEWAY_DIR:-$HERE/../agy-poc-main/gateway}" && pwd)"
PY="$(command -v python3.12 || command -v python3)"
[ -d "$HERE/.venv" ] || "$PY" -m venv "$HERE/.venv"
"$HERE/.venv/bin/python" -m pip install -q -r "$AGY_GATEWAY_DIR/requirements.txt" pytest
exec "$HERE/.venv/bin/python" -m pytest "$HERE" -v -p no:cacheprovider
