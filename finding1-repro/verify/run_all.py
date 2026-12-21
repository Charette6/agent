#!/usr/bin/env python3
"""Checks every review finding against this copy of the code.

    python poc/verify/run_all.py                      all areas, at the same time
    python poc/verify/run_all.py --repo PATH          another copy, for example after fixes
    python poc/verify/check_gateway.py --only G02     one area or one finding

Needs Python 3.10+ only: no packages, no cloud access, no admin rights. Test commands are only given to the policy
code as text and are never executed. Network use is limited to this computer (127.0.0.1).

TRUE = the weakness is there, FALSE = it is not, UNSURE = no conclusion.
RUN = the project's code was run; CODE = read from the code, the live effect is not proven.
The Windows-only endpoint code (windows/, packaging/windows/) is not covered.
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import subprocess
import sys

from common import show

HERE = pathlib.Path(__file__).resolve().parent
AREAS = ("check_gateway.py", "check_endpoint.py", "check_admin.py", "check_infra.py")
ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def one(script, env):
    try:
        p = subprocess.run([sys.executable, "-B", str(HERE / script), "--json"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env=env, timeout=120)
    except subprocess.TimeoutExpired:
        return script, None, "took longer than 120 seconds"
    if "@@RESULT@@" not in p.stdout:
        return script, None, (p.stderr or p.stdout)[-600:]
    return script, json.loads(p.stdout.split("@@RESULT@@")[1]), ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=os.environ.get("AGY_REPO") or str(HERE.parents[1]))
    ap.add_argument("--json", metavar="FILE", help="also write the results to a file")
    a = ap.parse_args()
    env = {**os.environ, "AGY_REPO": str(pathlib.Path(a.repo).resolve()), "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
    results, broken = [], []
    with concurrent.futures.ThreadPoolExecutor(len(AREAS)) as ex:
        for script, doc, err in ex.map(lambda s: one(s, env), AREAS):
            if doc is None:
                broken.append(script)
                print(f"\n=== {script} did not finish\n{err}")
                continue
            print(f"\n=== {doc['area']}")
            for r in sorted(doc["results"], key=lambda r: ORDER[r["severity"]]):
                show(r)
            results += doc["results"]
    n = {v: [r["id"] for r in results if r["verdict"] == v] for v in ("TRUE", "FALSE", "UNSURE")}
    ran = sum(r["method"] == "RUN" for r in results if r["verdict"] == "TRUE")
    print(f"\n{len(results)} findings checked: {len(n['TRUE'])} true ({ran} by running the code, {len(n['TRUE']) - ran} by reading it), "
          f"{len(n['FALSE'])} not true, {len(n['UNSURE'])} unsure")
    for v in ("FALSE", "UNSURE"):
        if n[v]:
            print(f"{v}: {', '.join(n[v])}")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 2 if broken or n["UNSURE"] else 1 if n["TRUE"] else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
