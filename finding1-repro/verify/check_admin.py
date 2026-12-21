"""Admin portal and pipeline findings. Runs the real portal, policy and pipeline code on an in-memory bucket."""
import base64
import copy
import dataclasses
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import time
import types

from common import REPO, block, check, code_lines, need, run, text

ADMIN = REPO / "admin"
sys.path[:0] = [str(ADMIN), str(ADMIN / "portal"), str(ADMIN / "pipeline")]
import core  # noqa: E402
import pipeline_lib as pp  # noqa: E402
import policy_lib as pl  # noqa: E402
import portal_help as hp  # noqa: E402
from storage import Conflict  # noqa: E402

DEFAULTS = hp.TERRAFORM_DEFAULTS
LIVE = {k: copy.deepcopy(DEFAULTS[k]) for k in ("authorized_models", "group_policy", "prompt_categories")}
LIVE.update(classifier_threshold=0.7, prompt_logging="evidence", model_armor_fail_closed=True)


def problems(change, current=LIVE):
    return pl.validate_change(change, current, confirm_weakening=False)


def persona(name, **fields):
    g = copy.deepcopy(LIVE["group_policy"])
    g[name].update(fields)
    return {"group_policy": g}


class Bucket:
    def __init__(self): self.o, self.g, self.fail = {}, 1000, None
    def put(self, n, d):
        self.g += 1
        self.o.setdefault(n, []).append((self.g, d))
        return self.g
    def read(self, n): return (self.o[n][-1][1], self.o[n][-1][0]) if n in self.o else None
    def read_generation(self, n, g): return next((d for G, d in self.o.get(n, []) if G == g), None)
    def create(self, n, d):
        if self.fail and n.endswith(self.fail): raise RuntimeError("storage error (test)")
        if n in self.o: raise Conflict(n)
        return self.put(n, d)
    def list_change_ids(self): return sorted({n.split("/")[1] for n in self.o if n.startswith("changes/")})


class Key:
    def sign(self, d): return b"sig" + hashlib.sha256(d).digest()
    def verify(self, d, x): return x == self.sign(d)


class Bus:
    def publish(self, d): pass


SHA = "a" * 64


class World:
    """A portal, its bucket, and a stand-in for the pipeline's plan and apply steps."""
    def __init__(self, tmp):
        self.t, self.b, self.k = pathlib.Path(tmp), Bucket(), Key()
        self.p = core.Portal(self.b, Bus(), self.now, self.k, self.k, self.k)

    @staticmethod
    def now(): return dt.datetime.now(dt.timezone.utc)

    def file(self, name, data):
        (self.t / name).write_bytes(data)
        return str(self.t / name)

    def status(self, cid, state):
        self.b.put(f"changes/{cid}/status.json", json.dumps([{"state": state, "at": core.rfc3339(self.now()), "by": "p", "detail": ""}]).encode())

    def plan(self, cid, txt=b"Plan: 0 to add, 1 to change, 0 to destroy.\n"):
        b = self.b
        req, rg = b.read(f"changes/{cid}/request.json")
        st = b.read(f"changes/{cid}/request.statement.json")[0]
        cur = b.read(core.PORTAL_FILE)
        r, cand, out = self.file("r.json", req), str(self.t / "cand.json"), str(self.t / "att.json")
        pp.merge(self.file("cur.json", cur[0]) if cur else None, r, cand)
        gt = b.put(f"changes/{cid}/plan.txt", txt)
        pp.plan_attestation(cid, r, rg, cand, 5, self.file("p.bin", b"PLAN"), 6, self.file("p.txt", txt), gt,
                            cur[1] if cur else 0, SHA, SHA, out, None, self.file("st.json", st))
        a = pathlib.Path(out).read_bytes()
        b.put(f"changes/{cid}/plan-attestation.json", a)
        b.put(f"changes/{cid}/plan-attestation.sig", base64.b64encode(self.k.sign(a)))
        self.status(cid, "planned")
        return cand

    def apply(self, author, change, confirm=False):
        cid, errs = self.p.submit(author, change, confirm)
        need(cid and not errs, f"setup: change refused: {errs}")
        self.b.put(core.PORTAL_FILE, pathlib.Path(self.plan(cid)).read_bytes())
        self.status(cid, "applied")
        return cid


def device(status, user="u@b.co"):
    return {"fleet_devices": {"lt1.x.y": {"user": user, "group": "agy-dev", "status": status}}}


@check("A01", "High", "CODE", "Emptying the laptop policy leaves the old one live")
def _():
    f = code_lines(block("admin/pipeline/build.sh", "publish_bundle() {"))
    m = re.search(r"bundle-empty.*?return 0", f, re.S)
    need(m and "policy/current.json" in f, "the empty-policy branch was not found")
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "e.json"
        p.write_text("{}")
        empty = pp.bundle_empty(str(p))
    return empty and "gcs_put" not in m.group(0), f"empty policy detected: {empty}; anything published for it: {'gcs_put' in m.group(0)}"


@check("A02", "High", "RUN", "Weakening key protections asks for no confirmation")
def _():
    need(problems(persona("agy-dev", tool_policy="off")), "control: tool_policy=off is not flagged")
    deny = copy.deepcopy(LIVE)
    deny["group_policy"]["agy-contractor"]["image_input"] = "deny"
    ep = {"agy-dev": {"deny_commands": ["terraform destroy"]}, "agy-contractor": {"deny_commands": ["ssh"]}}
    c = {
        "all prompt rules removed": problems({"prompt_categories": {}}),
        "classifier threshold 1.0": problems({"classifier_threshold": 1.0}),
        "classifier off": problems(persona("agy-contractor", classifier="off")),
        "card blocking off": problems(persona("agy-contractor", pci_scope=False)),
        "images allowed": problems(persona("agy-contractor"), deny),
        "evidence off": problems({"prompt_logging": "none"}),
        "laptop persona rules removed": problems({"endpoint_policy": {"agy-dev": ep["agy-dev"]}}, {"endpoint_policy": ep}),
    }
    hit = [n for n, p in c.items() if not p]
    return bool(hit), f"accepted without confirmation, {len(hit)} of {len(c)}: {', '.join(hit)}"


@check("A03", "High", "RUN", "'All categories blocked' is shown as 'blocked none'")
def _():
    g = {"agy-dev": {**LIVE["group_policy"]["agy-dev"], "blocked_categories": []}}
    need("recon" in core.readable("group_policy", {"agy-dev": {**g["agy-dev"], "blocked_categories": ["recon"]}}), "control: a chosen category is not shown")
    need("if policy.blocked_categories and cat not in policy.blocked_categories" in text("gateway/main.py"), "the gateway rule for an empty list has changed")
    s = core.readable("group_policy", g)
    return "blocked none" in s, f"portal text for an empty list: '{s.split('; ')[-1]}' (the gateway then blocks every category)"


@check("A04", "Medium", "RUN", "The pipeline accepts an approver name invented by the portal")
def _():
    old = os.environ.get("PORTAL_FOUR_EYES")
    os.environ["PORTAL_FOUR_EYES"] = "true"
    try:
        with tempfile.TemporaryDirectory() as d:
            w = World(d)
            w.apply("a@b.co", {"classifier_threshold": 0.7})
            c, _e = w.p.submit("eve@b.co", {"classifier_threshold": 0.9}, False)
            cand = w.plan(c)
            vp, gen = w.p.verified_plan(c), w.p.current()[1]

            def accepted(by):
                rec = {"context": core.CTX_APPROVAL, "id": c, "by": by, "at": core.rfc3339(w.now()), "base_generation": gen,
                       **{k: vp[k] for k in ("plan_bin_sha256", "request_sha256", "plan_txt_sha256", "attestation_sha256")}}
                try:
                    pp.check_attested(w.file("a.json", w.b.read(f"changes/{c}/plan-attestation.json")[0]), w.file("ap.json", core.canonical(rec)),
                                      c, gen, SHA, SHA, w.file("rq.json", w.b.read(f"changes/{c}/request.json")[0]), cand,
                                      w.file("p2.bin", b"PLAN"), None, w.file("cu.json", w.b.read(core.PORTAL_FILE)[0]))
                    return True
                except pp.Refused:
                    return False
            need(not accepted("eve@b.co"), "control: approval by the author was accepted")
            ok = accepted("nobody.real@b.co")
    finally:
        os.environ.pop("PORTAL_FOUR_EYES") if old is None else os.environ.update(PORTAL_FOUR_EYES=old)
    return ok, f"invented approver accepted by the pipeline: {ok} (needs a compromised portal)"


@check("A05", "Medium", "RUN", "Rollback re-enables a revoked laptop without a warning")
def _():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        first = w.apply("a@b.co", device("active"))
        w.apply("a@b.co", device("disabled"))
        need(w.p.current()[0]["fleet_devices"]["lt1.x.y"]["status"] == "disabled", "setup: laptop is not disabled")
        r = w.p.rollback(first, "a@b.co", False)
        st = json.loads(w.b.read(f"changes/{r.cid}/request.json")[0])["variables"]["fleet_devices"]["lt1.x.y"]["status"] if r.ok else "-"
    return r.ok and st == "active", f"rollback accepted: {r.ok}; laptop status in it: {st}"


@check("A06", "Medium", "RUN", "Rollback does not undo later changes")
def _():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        a = w.apply("a@b.co", {"model_armor_fail_closed": True})
        w.apply("a@b.co", {"classifier_threshold": 1.0}, True)
        r = w.p.rollback(a, "a@b.co", True)
        need(r.ok, f"setup: rollback refused: {r.message}")
        v = json.loads(pathlib.Path(w.plan(r.cid)).read_text()).get("classifier_threshold")
    return v == 1.0, f"after rolling back to the earlier change, the later value is still {v}"


class _Any:
    def __getattr__(self, k): return self
    def __call__(self, *a, **k): return self
    def __enter__(self): return self
    def __exit__(self, *a): return False


@check("A07", "Medium", "RUN", "Review page shows the wrong warning, and one tick covers later changes")
def _():
    out, states, any_ = [], {}, _Any()
    me = types.ModuleType("mesop")

    def attr(k):
        if k.startswith("__"): raise AttributeError(k)
        return any_
    me.__getattr__ = attr
    me.text = lambda t="", **k: out.append(str(t))
    me.checkbox = lambda label, **k: out.append("CHECKBOX")
    me.button = lambda label, **k: out.append(f"BUTTON {label} disabled={k.get('disabled')}")
    me.stateclass, me.page = dataclasses.dataclass, lambda **k: (lambda f: f)
    me.state = lambda c: states.setdefault(c, c())
    sys.modules["mesop"] = me
    import ui

    class S:
        def read(self, n):
            return (json.dumps({k: LIVE[k] for k in ("authorized_models", "group_policy", "prompt_categories")}).encode(), 7) if n == core.PORTAL_FILE else None
    ui.configure(core.Portal(S(), None, None), lambda t: None)
    s = me.state(ui.State)
    ui.load_form("models")

    def page(g):
        ui.set_draft("group_policy", g)
        out.clear()
        ui.review_screen("models", ui._baseline()[0])
        return "\n".join(out)
    g = copy.deepcopy(LIVE["group_policy"])
    g["agy-dev"]["tool_policy"] = "off"
    a = page(g)
    need("CHECKBOX" in a and "Submit change disabled=True" in a, "control: no confirmation asked for tool_policy=off")
    wrong = hp.FAIL_OPEN_WARNING in a and "tool-call check" not in a
    s.confirm_weakening = True
    ui.on_back_edit(None)
    g["agy-contractor"]["tool_policy"] = "off"
    silent = "Submit change disabled=False" in page(g)
    return wrong or silent, f"unrelated warning shown instead of the reason: {wrong}; second weakening needs no new tick: {silent}"


@check("A08", "Medium", "RUN", "A cut-off plan can still be approved")
def _():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.apply("a@b.co", {"classifier_threshold": 0.7})
        c, _e = w.p.submit("a@b.co", {"classifier_threshold": 0.8}, False)
        w.plan(c, b"Plan: 0 to add, 1 to change, 0 to destroy.\n" + b"x" * 300_000 + b"\nTAIL")
        vp = w.p.verified_plan(c)
        reason = w.p.approve_block_reason(w.p.change(c, verify=True), w.p.current()[1])
    need(vp["plan_txt"].startswith("Plan:"), "control: plan not shown")
    return "TAIL" not in vp["plan_txt"] and not reason, f"shown {len(vp['plan_txt']):,} of 300,048 characters; approval blocked: {bool(reason)}"


@check("A09", "Medium", "RUN", "Weakening is compared with the portal file, not the live settings")
def _():
    new = {"endpoint_policy": {"agy-dev": {"deny_commands": []}}}
    live = {"endpoint_policy": {"agy-dev": {"deny_commands": ["terraform destroy"]}}}
    need(problems(new, live), "control: removing a denied command is not flagged")
    p = problems(new, None)
    uses = '"$POLICY_LIB" validate "$req"' in text("admin/pipeline/build.sh")
    return not p and uses, f"same removal when the rule exists only in the installer's settings: {'accepted' if not p else 'flagged'}"


@check("A10", "Medium", "RUN", "Slow prompt patterns pass the safety check")
def _():
    need(pl.regex_problem(r"(a+)+b"), "control: a nested pattern is accepted")
    rx = r"\b(send|upload)\b.*\bcustomer\b.*\bdata\b"

    def t(n):
        a = time.perf_counter()
        re.compile(rx, re.I).search("send customer " * n)
        return time.perf_counter() - a
    t(20)
    a, b = t(60), t(240)
    return pl.regex_problem(rx) is None and b / a > 12, f"pattern accepted: {pl.regex_problem(rx) is None}; 840 characters {a * 1000:.0f} ms, 3,360 characters {b * 1000:.0f} ms ({b / a:.0f}x for 4x the text)"


@check("A11", "Medium", "RUN", "A storage error during approval blocks the change for good")
def _():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.apply("a@b.co", {"classifier_threshold": 0.7})
        c, _e = w.p.submit("a@b.co", {"classifier_threshold": 0.8}, False)
        w.plan(c)
        h = w.p.verified_plan(c)["attestation_sha256"]
        w.b.fail = "approval.sig"
        try:
            first = w.p.approve(c, "bob@b.co", h).ok
        except RuntimeError:
            first = False
        need(not first, "control: the storage error had no effect")
        w.b.fail = None
        r = w.p.approve(c, "bob@b.co", h)
    return not r.ok, f"retry after the error: {r.message}"


@check("A12", "Medium", "CODE", "Settings go live before they are signed")
def _():
    s = code_lines(text("admin/pipeline/build.sh"))
    put, sign = s.find('gcs_put "$cand" "$CFG/portal.auto.tfvars.json"'), s.find('kms_sign "${PLAN_SIGNING_KEY:-}" "$WORK/portal-config.st"')
    need(put >= 0 and sign >= 0, "steps not found")
    return put < sign, f"file written first, signed after: {put < sign} (a failure in between blocks later changes)"


@check("A13", "Medium", "CODE", "The pipeline account can change IAM and key permissions")
def _():
    s = code_lines(text("install/permissions.txt"))
    n = code_lines(text("terraform/modules/admin_portal/iam.tf"))
    want = ("resourcemanager.projects.setIamPolicy", "iam.roles.update", "cloudkms.cryptoKeys.setIamPolicy")
    need("pipeline_never" in n, "the list of withheld permissions was not found")
    has = [p for p in want if p in s and p not in n]
    return bool(has), f"held by the pipeline: {', '.join(has) or 'none'} (partly documented as accepted)"


@check("A14", "Low", "RUN", "'Never without asking' command list is easy to bypass")
def _():
    need(pl.allow_command_problem("python", False) and pl.allow_command_problem("bash", False), "control: python / bash accepted")
    c = ["env python3", "python3.12", "busybox sh", "C:/Python312/python.exe", "xargs"]
    hit = [x for x in c if not pl.allow_command_problem(x, False)]
    return bool(hit), f"accepted: {hit}"


@check("A15", "Low", "RUN", "Device audit fields can be forged, and a trailing line break is accepted")
def _():
    need(pl.device_entry_problems("lt1.x.y", {"user": "not-an-address", "group": "agy-dev"}), "control: a bad address is accepted")
    e = {"user": "a@b.co", "group": "agy-dev", "changed_by": "someone.else@b.co", "changed_at": "2020-01-01T00:00:00Z"}
    forged = not problems({"fleet_devices": {"lt1.x.y": e}}, {"fleet_devices": {}})
    nl = not pl.device_entry_problems("lt1.x.y", {"user": "a@b.co\n", "group": "agy-dev"})
    return forged or nl, f"forged 'changed by' accepted: {forged}; address with a line break accepted: {nl}"


@check("A16", "Low", "RUN", "A storage error can be mistaken for 'not found'")
def _():
    m = re.search(r"is_not_found\(\) \{ grep -qiE '([^']+)'", text("admin/pipeline/build.sh"))
    need(m, "is_not_found was not found")
    rx = re.compile(m.group(1), re.I)
    need(not rx.search("HTTPError 503: Backend error"), "control: a plain 503 matches")
    hit = bool(rx.search("HTTPError 503: Backend error for changes/20261121T140404Z-abcdef/status.json"))
    return hit, f"a 503 for a change id containing 404 is read as 'not found': {hit}"


@check("A17", "Low", "CODE", "No alert for foreign writes to the laptop policy bucket")
def _():
    s = code_lines(text("terraform/modules/admin_portal/alert.tf"))
    need("/objects/config/" in s, "the foreign-write alert was not found")
    return "/objects/policy/" not in s, f"policy objects covered: {'/objects/policy/' in s}; config objects covered: True"


if __name__ == "__main__":
    run("Admin portal and pipeline")
