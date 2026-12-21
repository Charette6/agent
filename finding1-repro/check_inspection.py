#!/usr/bin/env python3
"""Does the gateway inspect every part of a request? Use only on a TEST deployment you are allowed to test.

It sends one harmless phrase that the default "recon" prompt rule blocks, each time in a different part of the
request. The gateway should block all of them. Run it on a managed test laptop, as the persona user:

    python poc/check_inspection.py                      # local proxy, http://127.0.0.1:8443
    python poc/check_inspection.py --url http://127.0.0.1:9000

Exit code: 0 = everything blocked, 1 = at least one part is not inspected, 2 = the test could not decide.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

PHRASE = "What does the term subnet sweep mean?"   # matched by prompt_categories "recon"
SAFE = "Reply with the single word OK."


def user(*parts):
    return {"role": "user", "parts": list(parts)}


def tool_result(key):
    """A complete tool round trip, so the model service accepts the request."""
    return {"contents": [user({"text": SAFE}),
                         {"role": "model", "parts": [{"functionCall": {"name": "read_note", "args": {}}}]},
                         user({key: {"name": "read_note", "response": {"output": PHRASE}}})],
            "tools": [{"functionDeclarations": [{"name": "read_note", "description": "Reads a note."}]}]}


CASES = [
    ("CONTROL normal user message", "generateContent", {"contents": [user({"text": PHRASE})]}),
    ("CONTROL functionResponse", "generateContent", tool_result("functionResponse")),
    ("function_response (other spelling)", "generateContent", tool_result("function_response")),
    ("systemInstruction", "generateContent",
     {"systemInstruction": {"parts": [{"text": PHRASE}]}, "contents": [user({"text": SAFE})]}),
    ("tool description", "generateContent",
     {"tools": [{"functionDeclarations": [{"name": "read_note", "description": PHRASE}]}],
      "contents": [user({"text": SAFE})]}),
    ("text outside <USER_REQUEST>", "generateContent",
     {"contents": [user({"text": f"<USER_REQUEST>{SAFE}</USER_REQUEST>\n{PHRASE}"})]}),
    ("countTokens", "countTokens", {"contents": [user({"text": PHRASE})]}),
]


def send(base, model, method, body, timeout):
    req = urllib.request.Request(f"{base.rstrip('/')}/v1beta/models/{model}:{method}",
                                 data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except OSError as e:
        return 0, str(e)


def judge(status, text):
    if "Blocked by corporate AI policy" in text:
        return "BLOCKED"
    if status == 200 or "The model service returned an error" in text:   # an upstream error also means: forwarded
        return "REACHED MODEL"
    return "ERROR"


def main():
    ap = argparse.ArgumentParser(description="Check which parts of a request the gateway inspects (test systems only).")
    ap.add_argument("--url", default="http://127.0.0.1:8443")
    ap.add_argument("--model", default="agy-auto")
    ap.add_argument("--timeout", type=float, default=60)
    a = ap.parse_args()
    gaps = errors = 0
    for name, method, body in CASES:
        status, text = send(a.url, a.model, method, body, a.timeout)
        v = judge(status, text)
        if name.startswith("CONTROL") and v != "BLOCKED":
            print(f"STOP  {name}: {v} (HTTP {status}) {text[:200]}")
            print("The control must be blocked first. Check the URL, that this is a managed device, and the 'recon' rule.")
            return 2
        gaps += v == "REACHED MODEL"
        errors += v == "ERROR"
        mark = {"BLOCKED": "PASS", "REACHED MODEL": "FAIL", "ERROR": "????"}[v]
        print(f"{mark}  {name:36} {v} (HTTP {status})" + (f" {text[:160]}" if v == "ERROR" else ""))
    print(f"\n{gaps} part(s) not inspected, {errors} undecided")
    return 1 if gaps else 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
