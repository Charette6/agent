"""Shared helpers for the finding checks. Standard library only; nothing in the project is changed.

Verdicts   TRUE    the weakness is there          FALSE   it is not (for example after a fix)
           UNSURE  the control failed or the check crashed: no conclusion
Method     RUN     the project's own code was run on test input
           CODE    the project's text was read; the effect on a live system is not proven
"""
import argparse
import json
import os
import pathlib
import re
import sys
import traceback

sys.dont_write_bytecode = True
REPO = pathlib.Path(os.environ.get("AGY_REPO") or pathlib.Path(__file__).resolve().parents[2]).resolve()
CHECKS = []


class Unsure(Exception):
    """No conclusion is possible."""


def need(ok, why):
    """The control: when it does not behave as expected, the check says nothing about the finding."""
    if not ok:
        raise Unsure(why)


def check(cid, severity, method, title):
    def add(fn):
        CHECKS.append((cid, severity, method, title, fn))
        return fn
    return add


def text(path):
    return (REPO / path).read_text(encoding="utf-8")


def block(path, start):
    """A brace block of a Terraform / shell file, from the first line that contains `start`."""
    src = text(path)
    i = src.find(start)
    need(i >= 0, f"{path}: {start!r} not found (code moved?)")
    depth, j = 0, src.index("{", i)
    for k in range(j, len(src)):
        depth += {"{": 1, "}": -1}.get(src[k], 0)
        if depth == 0:
            return src[i:k + 1]
    raise Unsure(f"{path}: block {start!r} does not end")


def code_lines(src):
    """Without comment lines, so that a comment never decides a check."""
    return "\n".join(ln for ln in src.splitlines() if not re.match(r"\s*(#|//|--)", ln))


def run(area):
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--only", default="", help="comma-separated check ids")
    a = ap.parse_args()
    only = {x.strip().upper() for x in a.only.split(",") if x.strip()}
    out = []
    for cid, sev, method, title, fn in CHECKS:
        if only and cid not in only:
            continue
        try:
            weak, evidence = fn()
            verdict = "TRUE" if weak else "FALSE"
        except Unsure as e:
            verdict, evidence = "UNSURE", str(e)
        except Exception as e:  # noqa: BLE001 - a broken check must not look like a result
            last = traceback.extract_tb(e.__traceback__)[-1]
            verdict, evidence = "UNSURE", f"check crashed: {type(e).__name__}: {e} ({pathlib.Path(last.filename).name}:{last.lineno})"
        out.append({"id": cid, "severity": sev, "method": method, "title": title, "verdict": verdict, "evidence": evidence})
        if not a.json:
            show(out[-1])
    if a.json:
        sys.stdout.write("\n@@RESULT@@" + json.dumps({"area": area, "results": out}) + "\n")
    sys.exit(1 if any(r["verdict"] == "TRUE" for r in out) else 2 if any(r["verdict"] == "UNSURE" for r in out) else 0)


def show(r):
    print(f"{r['verdict']:6} {r['method']:4} {r['id']} [{r['severity']}] {r['title']}\n            {r['evidence']}", flush=True)
