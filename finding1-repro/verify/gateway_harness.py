"""Loads the real gateway/main.py with in-memory stand-ins for packages and Google services. No network."""
import asyncio
import json
import os
import sys
import types
from unittest.mock import MagicMock

from common import REPO


class Resp:
    def __init__(self, content=None, status_code=200, media_type=None, headers=None):
        self.content, self.status_code, self.headers = content, status_code, headers or {}


class JSONResponse(Resp): pass
class StreamingResponse(Resp): pass


class FastAPI:
    def __init__(self, *a, **k): pass
    def _route(self, *a, **k): return lambda f: f
    get = post = api_route = _route


class HTTPError(Exception): pass
class TransportError(HTTPError): pass


class HTTPStatusError(HTTPError):
    def __init__(self, m, request=None, response=None): super().__init__(m)


class _Base: pass


def _mod(name, **kw):
    m = types.ModuleType(name)
    m.__dict__.update(kw)
    sys.modules[name] = m


_mod("fastapi", FastAPI=FastAPI, Request=object, Response=Resp)
_mod("fastapi.responses", JSONResponse=JSONResponse, StreamingResponse=StreamingResponse)
_mod("httpx", HTTPError=HTTPError, TransportError=TransportError, HTTPStatusError=HTTPStatusError,
     AsyncClient=MagicMock, Response=object, Limits=MagicMock, Timeout=MagicMock, AsyncHTTPTransport=MagicMock)
_mod("httpcore", AsyncNetworkBackend=_Base, AsyncNetworkStream=_Base, AnyIOBackend=_Base)
for _n in ["cryptography", "cryptography.x509", "cryptography.x509.oid", "cryptography.x509.verification",
           "cryptography.exceptions", "cryptography.hazmat", "cryptography.hazmat.primitives",
           "cryptography.hazmat.primitives.asymmetric", "cryptography.hazmat.primitives.asymmetric.utils",
           "google", "google.auth", "google.auth.transport", "google.auth.transport.requests", "google.oauth2"]:
    sys.modules[_n] = MagicMock()
sys.modules["cryptography.exceptions"].InvalidSignature = type("InvalidSignature", (Exception,), {})

TIERS = {"light": "gemini-3.8-flash-low", "default": "gemini-3.8-flash-medium", "complex": "gemini-3.8-flash-high"}
os.environ.update({
    "PROJECT_ID": "p", "MA_ENABLED": "true", "BLOCK_RESPONSE_MODE": "error",
    "PROMPT_CATEGORIES": json.dumps({"recon": r"\bsubnet sweep\b"}),
    "AUTHORIZED_MODELS": json.dumps({"gemini-3.8-flash": {"levels": ["low", "medium", "high"]}}),
    "GROUP_POLICY": json.dumps({"agy-dev": {"tiers": TIERS}, "agy-contractor": {"tiers": TIERS, "pci_scope": True}})})
sys.path.insert(0, str(REPO / "gateway"))
import main  # noqa: E402

PII, BAD = "SECRET-PII", "INJECTION-MARKER"
MA_SEEN, CLASSIFIED, FORWARDED, LOGS = [], [], [], []


async def _token():
    return "t"


async def _model_armor(kind, text):
    """Model Armor stand-in: finds BAD and PII, with the real 50,000-character limit."""
    t = text[:main.MA_MAX_CHARS]
    MA_SEEN.append(t)
    f = {}
    if BAD in t: f["pi_and_jailbreak"] = {"x": "MATCH_FOUND"}
    if PII in t: f["sdp"] = {"x": "MATCH_FOUND"}
    return {"filterMatchState": "MATCH_FOUND" if f else "NO_MATCH_FOUND", "filterResults": f}

main.sa_token, main.model_armor = _token, _model_armor
main.log = lambda ev, sev="INFO", **k: LOGS.append((ev, k))


class Protect(main.DataProtect):
    """The real class; only its call to Sensitive Data Protection is replaced (same per-value limit)."""
    async def mask_values(self, values):
        from dataprotect import MAX_VALUE, mask_cards
        pre = [mask_cards(v) for v in values]
        found = ["CREDIT_CARD_NUMBER"] if any(p[1] for p in pre) else []
        if any(PII in v[:MAX_VALUE] for v in values): found.append("PII")
        return [p[0][:MAX_VALUE].replace(PII, "[PII]") for p in pre], found


def protect():
    return Protect(None, _token, project="p", location="l", inspect_template="i", deidentify_template="d", window=1200)


class _Classifier:
    enabled = True
    async def classify(self, text, images=None):
        CLASSIFIED.append(text)
        return {"verdict": "allow", "confidence": 0}
    def blocks(self, r): return False


class _Upstream:
    status_code, headers = 200, {"content-type": "text/event-stream"}
    async def aread(self): return b"{}"
    async def aclose(self): pass


class _Http:
    def build_request(self, m, url, params=None, headers=None, content=None): return content
    async def send(self, req, stream=False):
        FORWARDED.append(json.loads(req))
        return _Upstream()


class _Request:
    method, query_params, headers = "POST", {"alt": "sse"}, {"user-agent": "x"}
    class url: path = "/x"
    def __init__(self, body): self._b = json.dumps(body).encode()
    async def body(self): return self._b


def fresh():
    main.S.seen = main.hist.SeenCache(1000)
    main.S.http, main.S.dp, main.S.clf = _Http(), protect(), _Classifier()


def call(body, method="streamGenerateContent", group="agy-dev", keep=False):
    """One request through the real handler. keep=True: same gateway instance as the previous call."""
    if not keep:
        fresh()
    for x in (MA_SEEN, CLASSIFIED, FORWARDED, LOGS): x.clear()

    async def go():
        async def auth(_):
            return ({"incident": "i", "user": "u", "group": group, "device": {}, "os_user": "alice"}, main.POLICIES[group], None)
        main.authenticate = auth
        await main.model_call(f"v1beta/models/gemini-3.8-flash-medium:{method}", _Request(body))
        await asyncio.gather(*list(main.S.bg_tasks), return_exceptions=True)
    asyncio.run(go())
    return {"blocked": not FORWARDED, "forwarded": json.dumps(FORWARDED[0]) if FORWARDED else "",
            "classified": "\n".join(CLASSIFIED)}


def stream(text, mode="mask", step=40, extra=()):
    """Model answer `text` in pieces through the real response guard; returns the events sent to the client."""
    async def up():
        for i in range(0, len(text), step):
            yield b"data: " + json.dumps({"candidates": [{"content": {"parts": [{"text": text[i:i + step]}]}}]}).encode() + b"\n\n"
        for e in extra:
            yield b"data: " + json.dumps(e).encode() + b"\n\n"

    async def go():
        return [c async for c in protect().guard_stream(up(), mode, lambda f: None, lambda: b"data: {}\n\n")]
    return asyncio.run(go())


def answer(events):
    return "".join(p.get("text", "") for c in events for cand in json.loads(c[6:]).get("candidates", [])
                   for p in cand.get("content", {}).get("parts", []))
