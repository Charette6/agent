"""Points the tests at the kit's gateway code, which stays where it is.

Gateway folder: the AGY_GATEWAY_DIR environment variable, else ../agy-poc-main/gateway next to this folder.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GATEWAY = os.path.abspath(os.environ.get("AGY_GATEWAY_DIR") or os.path.join(HERE, "..", "agy-poc-main", "gateway"))

if not os.path.isfile(os.path.join(GATEWAY, "main.py")) or \
        not os.path.isfile(os.path.join(GATEWAY, "tests", "test_gateway.py")):
    raise SystemExit(f"Gateway code not found at {GATEWAY}. Set AGY_GATEWAY_DIR to the kit's gateway folder.")

sys.path.insert(0, os.path.join(GATEWAY, "tests"))   # test_gateway.py: shared setup (environment, mocks, fixture)
sys.path.insert(0, GATEWAY)                          # main.py and the gateway modules
