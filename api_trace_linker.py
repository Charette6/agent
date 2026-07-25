#!/usr/bin/env python3
"""
api_trace_linker.py — End-to-end API path tracer across Apigee and Istio.

Consumes the JSON data files written by the two inspector scripts:
  - apigee_inspector  →  <org>-<date>.json      (kind: apigee-inspector-data)
  - istio_inspector   →  <context>-<date>.json  (kind: istio-inspector-data)

and resolves, for every Apigee proxy deployment, where each of its target
URLs actually lands:

    developer app → product → Apigee proxy (env)
        → [optional: another Apigee org's proxy → …]      (Apigee → Apigee)
        → Istio cluster → Gateway → VirtualService route
        → Kubernetes Service → workload → pod images

Matching is static-configuration analysis:
  - the target URL's HOST is matched against Apigee environment-group
    hostnames (Apigee→Apigee hop) and against Istio Gateway server hosts,
    attached VirtualService hosts and LB entry points ('*' and '*.dom'
    wildcards honored);
  - the target URL's PATH is matched against Apigee base paths (longest
    prefix) and VS route matchers (exact / prefix / regex).

Every candidate is scored. The best one becomes THE next hop; the rest are
listed as alternatives — useful when several clusters serve the same host
and any of them could be the real target.

Usage:
    python api_trace_linker.py \
        --apigee orgA-2026-07-25.json --apigee orgB-2026-07-25.json \
        --istio prod-cluster-2026-07-25.json --istio dr-cluster-2026-07-25.json \
        -o api-trace.html

Options:
    --apigee-host-map ORG=host1,host2
        Extra hostnames for an org whose JSON has no environment-group data
        (older JSON, or restricted API permissions). May be repeated.
    --max-depth N
        Apigee→Apigee recursion cap (default 4).

Outputs:
    api-trace-<date>.html  (override with -o)  +  .json sidecar of the chains.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

MAX_DEPTH_DEFAULT = 4


# ============================================================================
# Input loading
# ============================================================================

def _load_json(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _segs(path: str) -> list[str]:
    return [s for s in (path or "").split("/") if s]


def _dedupe(seq: list[str]) -> list[str]:
    out: list[str] = []
    for s in seq:
        if s and s not in out:
            out.append(s)
    return out


def deployment_targets(dep: dict[str, Any]) -> list[str]:
    """Every backend URL a deployment can send traffic to: explicit target
    URLs, resolved target-server URLs (enabled only), and RouteRule URLs."""
    urls: list[str] = []
    bundle = dep.get("bundle") or {}
    resolved = dep.get("resolved_targets") or {}
    for te in bundle.get("target_endpoints") or []:
        if te.get("url"):
            urls.append(te["url"])
        for srv in resolved.get(te.get("name", "")) or []:
            if srv.get("url") and srv.get("enabled", True) and not srv.get("error"):
                urls.append(srv["url"])
    for pe in bundle.get("proxy_endpoints") or []:
        for rr in pe.get("route_rules") or []:
            if rr.get("url"):
                urls.append(rr["url"])
    return _dedupe(urls)


class ApigeeOrg:
    """One org's data, indexed for tracing.

    endpoints: deduped by (proxy, env) — the same proxy appears under many
    apps/products in the source JSON; here it is one entry that remembers
    every app/product that exposes it."""

    def __init__(self, data: dict[str, Any], extra_hosts: list[str] | None = None):
        self.org: str = data.get("org") or "(unknown-org)"
        self.env_hostnames: dict[str, list[str]] = {
            env: [h.strip().lower() for h in (hosts or []) if h and h.strip()]
            for env, hosts in (data.get("env_hostnames") or {}).items()
        }
        self.extra_hosts: list[str] = [
            h.strip().lower() for h in (extra_hosts or []) if h.strip()
        ]
        self.endpoints: list[dict[str, Any]] = []
        self._by_key: dict[tuple[str, str], dict[str, Any]] = {}

        for app in data.get("apps") or []:
            app_name = app.get("name") or ""
            for prod in app.get("products") or []:
                prod_name = prod.get("name") or ""
                for pb in prod.get("proxies") or []:
                    self._add_proxy_block(pb, app_name, prod_name, orphan=False)
        for pb in data.get("orphan_proxies") or []:
            self._add_proxy_block(pb, "", "", orphan=True)

    def _add_proxy_block(self, pb: dict[str, Any], app: str, product: str,
                         orphan: bool) -> None:
        proxy = pb.get("proxy") or ""
        for dep in pb.get("deployments") or []:
            env = dep.get("environment") or ""
            key = (proxy, env)
            entry = self._by_key.get(key)
            if entry is None:
                bundle = dep.get("bundle") or {}
                base_paths = _dedupe([
                    pe.get("base_path") or "/"
                    for pe in bundle.get("proxy_endpoints") or []
                ]) or ["/"]
                flows = []
                for pe in bundle.get("proxy_endpoints") or []:
                    for f in pe.get("flows") or []:
                        if f.get("verbs") or f.get("paths"):
                            flows.append({
                                "name": f.get("name") or "",
                                "verbs": f.get("verbs") or [],
                                "paths": f.get("paths") or [],
                                "base": pe.get("base_path") or "/",
                            })
                entry = {
                    "org": self.org,
                    "proxy": proxy,
                    "env": env,
                    "revision": str(dep.get("revision") or ""),
                    "base_paths": base_paths,
                    "flows": flows,
                    "targets": deployment_targets(dep),
                    "apps": [],
                    "products": [],
                    "orphan": orphan,
                }
                self._by_key[key] = entry
                self.endpoints.append(entry)
            if app and app not in entry["apps"]:
                entry["apps"].append(app)
            if product and product not in entry["products"]:
                entry["products"].append(product)
            if not orphan:
                entry["orphan"] = False

    def hosts_for_env(self, env: str) -> list[str]:
        return _dedupe(list(self.env_hostnames.get(env) or []) + self.extra_hosts)

    @property
    def has_any_hostnames(self) -> bool:
        return bool(self.extra_hosts) or any(self.env_hostnames.values())


class IstioCluster:
    def __init__(self, data: dict[str, Any]):
        self.context: str = data.get("context") or data.get("cluster") or "(cluster)"
        self.gateways: list[dict[str, Any]] = data.get("gateways") or []


def parse_host_map(items: list[str]) -> dict[str, list[str]]:
    """--apigee-host-map ORG=h1,h2  →  {org: [h1, h2]}"""
    out: dict[str, list[str]] = {}
    for item in items or []:
        if "=" not in item:
            raise ValueError(f"--apigee-host-map expects ORG=host1,host2 — got {item!r}")
        org, hosts = item.split("=", 1)
        out.setdefault(org.strip(), []).extend(
            h.strip() for h in hosts.split(",") if h.strip()
        )
    return out


# ============================================================================
# Matching primitives
# ============================================================================

def host_match_score(pattern: str, host: str) -> int:
    """3 exact · 2 wildcard '*.dom' · 1 catch-all '*' · 0 no match.
    Istio Gateway hosts may carry a 'namespace/host' prefix — stripped."""
    p = (pattern or "").strip().lower()
    if "/" in p:
        p = p.split("/", 1)[1]
    h = (host or "").strip().lower().rstrip(".")
    if not p or not h:
        return 0
    if p == h:
        return 3
    if p == "*":
        return 1
    if p.startswith("*.") and h.endswith(p[1:]):
        return 2
    return 0


def prefix_common_segs(base: str, target: str) -> int:
    """Leading path segments `base` and `target` share, walking `base`;
    -1 the moment they diverge. base='/a/b', target='/a/b/c' → 2;
    base='/a/x', target='/a/b' → -1; base='/', anything → 0."""
    b, t = _segs(base), _segs(target)
    for i, seg in enumerate(b):
        if i >= len(t):
            return i  # base extends beyond target — partial (weaker)
        if seg != t[i]:
            return -1
    return len(b)


def vs_path_score(kind: str, value: str, path: str) -> tuple[int, str]:
    """Score one VirtualService URI matcher against the target URL's path.
    Returns (score, note). 0 = no path evidence (still a host-level match)."""
    p = path or "/"
    v = (value or "").strip()
    if not v:
        return 0, ""
    if kind == "exact":
        if v == p:
            return 30 + len(_segs(v)) * 10, "exact"
        if v.startswith(p.rstrip("/") + "/"):
            return len(_segs(p)) * 10, "exact matcher under target path"
        return -1, ""
    if kind == "prefix":
        common = prefix_common_segs(v, p)
        if common < 0:
            return -1, ""
        if common == len(_segs(v)):
            return 8 + common * 10, "prefix"      # matcher is prefix of path
        return common * 10, "prefix extends target path"
    if kind == "regex":
        try:
            if re.match(v, p):
                return 15, "regex matches"
        except re.error:
            return 1, "regex (unparseable)"
        return 1, "regex (may match with suffix)"
    return 0, ""


def parse_target_url(url: str) -> tuple[str, int | None, str, str]:
    """→ (host, port, path, scheme). Unparseable → ('', None, '/', '')."""
    try:
        u = urlparse(url if "://" in url else "https://" + url)
    except Exception:
        return "", None, "/", ""
    host = (u.hostname or "").lower()
    port = u.port
    if port is None:
        port = 443 if u.scheme == "https" else 80 if u.scheme == "http" else None
    return host, port, (u.path or "/"), (u.scheme or "")


# ============================================================================
# Candidate resolution
# ============================================================================

def apigee_candidates(
    orgs: list[ApigeeOrg], host: str, path: str
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for org in orgs:
        for ep in org.endpoints:
            hosts = org.hosts_for_env(ep["env"])
            if not hosts:
                continue
            hs = max((host_match_score(p, host) for p in hosts), default=0)
            if hs == 0:
                continue
            best_bp, best_m = None, -1
            for bp in ep["base_paths"]:
                m = prefix_common_segs(bp, path)
                if m > best_m:
                    best_bp, best_m = bp, m
            if best_m < 0:
                continue
            exact_bonus = 5 if _segs(best_bp or "") == _segs(path) else 0
            out.append({
                "type": "apigee",
                "score": hs * 40 + best_m * 10 + exact_bonus,
                "org": org.org,
                "endpoint": ep,
                "base_path": best_bp,
                "host_score": hs,
                "matched_segs": best_m,
            })
    out.sort(key=lambda c: -c["score"])
    return out


def istio_candidates(
    clusters: list[IstioCluster], host: str, port: int | None, path: str
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for cl in clusters:
        for gw in cl.gateways:
            gw_host_score, port_ok, matched_server = 0, False, None
            for srv in gw.get("servers") or []:
                for hp in srv.get("hosts") or []:
                    s = host_match_score(hp, host)
                    if s == 0:
                        continue
                    p_ok = port is not None and srv.get("port_number") == port
                    # Prefer better host score; on ties prefer a port match.
                    if s > gw_host_score or (s == gw_host_score and p_ok and not port_ok):
                        gw_host_score, port_ok = s, p_ok
                        matched_server = {
                            "host": hp,
                            "port": srv.get("port_number"),
                            "protocol": srv.get("port_protocol"),
                            "tls_mode": srv.get("tls_mode"),
                        }
            entry_hit = any(
                (ep.get("value") or "").strip().lower() == host
                for ep in gw.get("entry_points") or []
            )
            if gw_host_score == 0 and entry_hit:
                gw_host_score = 2
                matched_server = {"host": "(LB entry point)", "port": None,
                                  "protocol": None, "tls_mode": None}
            if gw_host_score == 0:
                continue

            # Best route across the gateway's attached VirtualServices.
            best = None
            for vs in gw.get("virtualservices") or []:
                vs_hosts = vs.get("hosts") or []
                vs_host_score = max(
                    (host_match_score(p, host) for p in vs_hosts), default=0
                )
                if vs_hosts and vs_host_score == 0:
                    continue  # VS explicitly scoped to other hosts
                for route in vs.get("http_routes") or []:
                    specs = route.get("match_specs") or [["prefix", "/"]]
                    for spec in specs:
                        kind, value = (spec + ["", ""])[:2] if isinstance(spec, list) \
                            else (spec[0], spec[1])
                        ps, note = vs_path_score(kind, value, path)
                        if ps < 0:
                            continue
                        cand = {
                            "vs": vs, "route": route, "vs_host_score": vs_host_score,
                            "path_score": ps, "kind": kind, "value": value,
                            "note": note,
                        }
                        if best is None or (
                            (ps, vs_host_score) > (best["path_score"], best["vs_host_score"])
                        ):
                            best = cand

            score = gw_host_score * 40 + (20 if port_ok else 0) \
                + (best["path_score"] if best else 0) \
                + (best["vs_host_score"] * 2 if best else 0)
            out.append({
                "type": "istio",
                "score": score,
                "cluster": cl.context,
                "gateway": gw,
                "server": matched_server,
                "port_ok": port_ok,
                "host_score": gw_host_score,
                "best_route": best,
            })
    out.sort(key=lambda c: -c["score"])
    return out


def resolve_url(
    url: str,
    orgs: list[ApigeeOrg],
    clusters: list[IstioCluster],
    max_depth: int,
    _visited: frozenset = frozenset(),
    _depth: int = 0,
) -> dict[str, Any]:
    """Resolve one target URL to its best next hop (recursing through Apigee)."""
    host, port, path, scheme = parse_target_url(url)
    if not host:
        return {"type": "external", "url": url, "note": "URL could not be parsed"}

    ap = apigee_candidates(orgs, host, path)
    ist = istio_candidates(clusters, host, port, path)
    pool = ap + ist
    pool.sort(key=lambda c: -c["score"])
    # Never hop back into a deployment already on this chain.
    pool = [
        c for c in pool
        if not (c["type"] == "apigee"
                and (c["org"], c["endpoint"]["proxy"], c["endpoint"]["env"]) in _visited)
    ]
    if not pool:
        return {"type": "external", "url": url}

    best, alts = pool[0], pool[1:4]
    alt_out = [_summarize_candidate(c) for c in alts]

    if best["type"] == "istio":
        hop = _summarize_candidate(best)
        hop["alternatives"] = alt_out
        return hop

    # Apigee hop → recurse into that deployment's own targets.
    ep = best["endpoint"]
    key = (best["org"], ep["proxy"], ep["env"])
    hop = _summarize_candidate(best)
    hop["alternatives"] = alt_out
    if _depth + 1 >= max_depth:
        hop["targets"] = [
            {"url": t, "next": {"type": "depth-capped",
                                "note": f"max depth {max_depth} reached"}}
            for t in ep["targets"]
        ]
        return hop
    nxt_visited = _visited | {key}
    hop["targets"] = [
        {"url": t, "next": resolve_url(t, orgs, clusters, max_depth,
                                       nxt_visited, _depth + 1)}
        for t in ep["targets"]
    ]
    if not ep["targets"]:
        hop["targets"] = []
    return hop


def _summarize_candidate(c: dict[str, Any]) -> dict[str, Any]:
    """Strip a candidate down to what the report and JSON sidecar need."""
    if c["type"] == "apigee":
        ep = c["endpoint"]
        return {
            "type": "apigee",
            "score": c["score"],
            "org": c["org"],
            "proxy": ep["proxy"],
            "env": ep["env"],
            "revision": ep["revision"],
            "base_path": c["base_path"],
            "apps": ep["apps"],
            "products": ep["products"],
            "orphan": ep["orphan"],
        }
    gw = c["gateway"]
    best = c.get("best_route")
    route_out = None
    if best:
        vs, route = best["vs"], best["route"]
        dests = []
        for d in route.get("destinations") or []:
            svc = d.get("service") or {}
            wls = []
            for wb in d.get("workloads") or []:
                wl = wb.get("workload") or {}
                images = [
                    it.get("image")
                    for it in (wl.get("images") or {}).get("app") or []
                    if it.get("image")
                ]
                wls.append({
                    "kind": wl.get("kind"), "name": wl.get("name"),
                    "namespace": wl.get("namespace"), "images": images,
                })
            dests.append({
                "host": d.get("host"), "subset": d.get("subset"),
                "port": d.get("port"), "weight": d.get("weight"),
                "service": (f'{svc.get("namespace")}/{svc.get("name")}'
                            if svc else None),
                "workloads": wls,
            })
        route_out = {
            "vs": f'{vs.get("namespace")}/{vs.get("name")}',
            "vs_hosts": vs.get("hosts") or [],
            "route": route.get("name"),
            "matcher": f'{best["kind"]} {best["value"]}',
            "match_note": best.get("note") or "",
            "destinations": dests,
        }
    return {
        "type": "istio",
        "score": c["score"],
        "cluster": c["cluster"],
        "gateway": f'{gw.get("namespace")}/{gw.get("name")}',
        "server": c.get("server"),
        "port_ok": c.get("port_ok", False),
        "route": route_out,
    }


# ============================================================================
# HTML rendering
# ============================================================================

def esc(x: Any) -> str:
    return html.escape("" if x is None else str(x))


def render_verbs(verbs: list[str]) -> str:
    if not verbs:
        return '<span class="method m-any">ANY</span>'
    return " ".join(
        f'<span class="method m-{esc(v.lower())}">{esc(v)}</span>' for v in verbs
    )


def join_base_and_suffix(base: str, suffix: str) -> str:
    base = (base or "").strip()
    suffix = (suffix or "").strip()
    if not suffix or suffix == "/":
        return base or "/"
    if not base or base == "/":
        return suffix if suffix.startswith("/") else "/" + suffix
    return base.rstrip("/") + "/" + suffix.lstrip("/")


def _chip(text: str, cls: str) -> str:
    return f'<span class="chip {cls}">{esc(text)}</span>'


def render_hop(hop: dict[str, Any]) -> str:
    """One resolved hop as a card; Apigee hops nest their own target traces."""
    t = hop.get("type")
    if t == "external":
        note = hop.get("note") or (
            "No match in the provided Apigee orgs or Istio clusters — "
            "external system, or a cluster/org not inspected."
        )
        return (f'<div class="hop hop-ext">{_chip("EXTERNAL", "c-ext")} '
                f'<span class="muted">{esc(note)}</span></div>')
    if t in ("cycle", "depth-capped"):
        return (f'<div class="hop hop-ext">{_chip(t.upper(), "c-ext")} '
                f'<span class="muted">{esc(hop.get("note") or "")}</span></div>')

    alts = hop.get("alternatives") or []
    alts_html = ""
    if alts:
        rows = []
        for a in alts:
            if a["type"] == "apigee":
                what = (f'Apigee <code>{esc(a["org"])}</code> · proxy '
                        f'<code>{esc(a["proxy"])}</code> · env '
                        f'<span class="env-tag">{esc(a["env"])}</span> · base '
                        f'<code>{esc(a["base_path"])}</code>')
            else:
                r = a.get("route") or {}
                what = (f'Istio <code>{esc(a["cluster"])}</code> · gateway '
                        f'<code>{esc(a["gateway"])}</code>'
                        + (f' · VS <code>{esc(r["vs"])}</code>' if r else ""))
            rows.append(f'<div class="alt-row">score {a["score"]} — {what}</div>')
        alts_html = (
            f'<details class="alts"><summary>{len(alts)} other candidate(s) '
            f'matched this URL</summary>{"".join(rows)}</details>'
        )

    if t == "apigee":
        ctx_bits = []
        if hop.get("apps"):
            ctx_bits.append("apps: " + ", ".join(hop["apps"][:4])
                            + ("…" if len(hop["apps"]) > 4 else ""))
        if hop.get("orphan"):
            ctx_bits.append("not associated with any app")
        ctx = (f' <span class="muted">({esc("; ".join(ctx_bits))})</span>'
               if ctx_bits else "")
        head = (
            f'{_chip("APIGEE", "c-apigee")} '
            f'org <code>{esc(hop["org"])}</code> · proxy '
            f'<code>{esc(hop["proxy"])}</code> · '
            f'<span class="env-tag">{esc(hop["env"])}</span>'
            f'rev <code>{esc(hop["revision"])}</code> · base path '
            f'<code>{esc(hop["base_path"])}</code>'
            f'<span class="score-chip" title="match score">{hop["score"]}</span>'
            f'{ctx}'
        )
        inner = [f'<div class="hop hop-apigee">{head}{alts_html}']
        targets = hop.get("targets")
        if targets is not None and not targets:
            inner.append('<div class="muted" style="margin:6px 0 0 10px">'
                         'This proxy has no outbound target URLs '
                         '(mock/loopback proxy?)</div>')
        for tgt in targets or []:
            inner.append(render_target(tgt))
        inner.append("</div>")
        return "".join(inner)

    # istio
    r = hop.get("route")
    srv = hop.get("server") or {}
    port_note = "" if hop.get("port_ok") else \
        ' <span class="muted" title="No gateway server listens on the target port — an LB may remap ports">(port differs)</span>'
    head = (
        f'{_chip("ISTIO", "c-istio")} '
        f'cluster <code>{esc(hop["cluster"])}</code> · gateway '
        f'<code>{esc(hop["gateway"])}</code> · host '
        f'<code>{esc(srv.get("host"))}</code>'
        + (f':<code>{esc(srv.get("port"))}</code>' if srv.get("port") else "")
        + port_note
        + f'<span class="score-chip" title="match score">{hop["score"]}</span>'
    )
    body = []
    if r:
        body.append(
            f'<div class="hop-line">VirtualService <code>{esc(r["vs"])}</code> · '
            f'route <code>{esc(r["route"])}</code> · matcher '
            f'<code>{esc(r["matcher"])}</code>'
            + (f' <span class="muted">({esc(r["match_note"])})</span>'
               if r.get("match_note") else "")
            + '</div>'
        )
        for d in r.get("destinations") or []:
            wl_bits = []
            for w in d.get("workloads") or []:
                imgs = ", ".join(w.get("images") or []) or "no app image found"
                wl_bits.append(
                    f'<code>{esc(w.get("kind"))}/{esc(w.get("namespace"))}/'
                    f'{esc(w.get("name"))}</code> '
                    f'<span class="muted">[{esc(imgs)}]</span>'
                )
            weight = (f' <span class="muted">weight {esc(d["weight"])}</span>'
                      if d.get("weight") is not None else "")
            body.append(
                '<div class="hop-line">→ service '
                f'<code>{esc(d.get("service") or d.get("host"))}</code>'
                + (f' subset <code>{esc(d["subset"])}</code>' if d.get("subset") else "")
                + weight
                + (": " + "; ".join(wl_bits) if wl_bits else
                   ' <span class="muted">(no matching pods found)</span>')
                + "</div>"
            )
    else:
        body.append('<div class="hop-line muted">Gateway host matched, but no '
                    'attached VirtualService routes this path.</div>')
    return f'<div class="hop hop-istio">{head}{"".join(body)}{alts_html}</div>'


def render_target(tgt: dict[str, Any]) -> str:
    return (
        '<div class="trace">'
        f'<div class="t-url">↳ target <code>{esc(tgt["url"])}</code></div>'
        + render_hop(tgt.get("next") or {"type": "external", "url": tgt["url"]})
        + "</div>"
    )


CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
     margin:0;padding:24px;background:#f5f7fa;color:#1f2937;line-height:1.5}
h1{margin:0 0 4px;font-size:22px}
.meta{color:#6b7280;font-size:13px;margin-bottom:14px}
.controls{margin:0 0 14px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;
          position:sticky;top:0;z-index:60;background:rgba(245,247,250,.97);
          padding:10px 0;border-bottom:1px solid #e5e7eb}
.controls button{font-size:12px;padding:6px 12px;border:1px solid #d1d5db;
                 background:#fff;border-radius:6px;cursor:pointer;color:#374151}
.controls button:hover{background:#f3f4f6}
.controls .sep{width:1px;height:22px;background:#d1d5db;margin:0 4px}
#search-input{font-size:13px;padding:6px 10px;border:1px solid #d1d5db;
              border-radius:6px;min-width:300px;flex:1;max-width:520px}
#search-status{font-size:12px;white-space:nowrap}
details{margin:6px 0;scroll-margin-top:70px}
details > summary{cursor:pointer;list-style:none;user-select:none;
                  padding:6px 10px;border-radius:5px}
details > summary::-webkit-details-marker{display:none}
details > summary::before{content:'\\25B8';display:inline-block;width:14px;
                          color:#9ca3af;font-size:11px}
details[open] > summary::before{content:'\\25BE'}
details > summary > h2,details > summary > h3,details > summary > h4
  {display:inline;margin:0;font-weight:600}
details > summary > h2{font-size:16px;color:#111827}
details > summary > h3{font-size:14px;color:#374151}
details > summary > h4{font-size:13px;color:#374151}
.section-body{padding:6px 10px 6px 24px}
.app{background:#fff;border:1px solid #e5e7eb;border-radius:8px;
     margin-bottom:14px;overflow:hidden}
.app > summary{padding:12px 16px;background:#f9fafb;font-weight:600}
.app-body{padding:14px 16px}
.endpoint > .section-body{border-left:3px solid #10b981;padding-left:14px}
table.kv{border-collapse:collapse;width:100%;margin-top:6px;font-size:13px}
table.kv th{text-align:left;font-weight:600;padding:5px 10px 5px 0;color:#374151;
            vertical-align:top;white-space:nowrap;width:150px}
table.kv td{padding:5px 0;vertical-align:top;word-break:break-word}
table.flows{border-collapse:collapse;width:100%;margin-top:8px;font-size:13px}
table.flows th,table.flows td{padding:6px 8px;border-bottom:1px solid #f1f5f9;
                              text-align:left;vertical-align:top}
table.flows th{background:#f9fafb;font-weight:600;font-size:12px}
code{background:#f3f4f6;border-radius:3px;padding:1px 5px;font-size:12px;
     font-family:ui-monospace,'SF Mono',Menlo,Consolas,monospace;word-break:break-word}
.muted{color:#9ca3af;font-style:italic;font-size:12px}
.env-tag{display:inline-block;background:#fef3c7;color:#92400e;font-size:11px;
         padding:2px 7px;border-radius:3px;margin:0 6px;font-weight:600}
.method{display:inline-block;font-size:10px;font-weight:700;padding:2px 7px;
        border-radius:4px;font-family:ui-monospace,Menlo,Consolas,monospace;
        background:#e5e7eb;color:#374151}
.m-get{background:#dbeafe;color:#1d4ed8}
.m-post{background:#dcfce7;color:#15803d}
.m-put{background:#fef3c7;color:#b45309}
.m-patch{background:#ccfbf1;color:#0f766e}
.m-delete{background:#fee2e2;color:#b91c1c}
.m-head,.m-options{background:#ede9fe;color:#6d28d9}
.m-any{background:#e5e7eb;color:#4b5563}
.chip{display:inline-block;font-size:10px;font-weight:700;letter-spacing:.05em;
      padding:2px 8px;border-radius:4px;margin-right:8px}
.c-apigee{background:#ede9fe;color:#5b21b6}
.c-istio{background:#dcfce7;color:#166534}
.c-ext{background:#f3f4f6;color:#6b7280}
.score-chip{display:inline-block;background:#eef2ff;color:#3730a3;font-size:10px;
            font-weight:700;padding:1px 7px;border-radius:9px;margin-left:8px;
            font-family:ui-monospace,Menlo,Consolas,monospace}
.trace{margin:8px 0 8px 14px;padding-left:12px;border-left:2px dashed #d1d5db}
.t-url{font-size:13px;margin:4px 0}
.hop{border:1px solid #e5e7eb;border-radius:8px;background:#fff;
     padding:9px 12px;margin:6px 0;font-size:13px}
.hop-apigee{border-left:4px solid #8b5cf6}
.hop-istio{border-left:4px solid #10b981}
.hop-ext{border-left:4px solid #9ca3af;background:#fafafa}
.hop-line{margin:4px 0 0 6px}
.alts{margin:6px 0 0}
.alts > summary{font-size:12px;color:#6b7280;padding:2px 6px}
.alt-row{font-size:12px;color:#4b5563;margin:2px 0 2px 20px}
mark.hl{background:#fde047;padding:0;border-radius:2px;scroll-margin:90px}
mark.hl.active{background:#f97316;color:#fff}
details.flash > summary{animation:flashbg 1.6s}
@keyframes flashbg{0%{background:#fef08a}100%{background:transparent}}
#api-results{background:#fff;border:1px solid #e5e7eb;border-radius:8px;
             padding:12px 16px;margin-bottom:14px;font-size:13px}
.api-res-head{font-weight:600;margin-bottom:6px}
.score{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;font-weight:700}
.toc{background:#fff;border:1px solid #e5e7eb;border-radius:8px;
     padding:14px 18px;margin-bottom:18px;font-size:13px}
.toc a{color:#4f46e5;text-decoration:none;margin-right:14px;display:inline-block}
.toc a:hover{text-decoration:underline}
"""

TOOLBAR_HTML = """
<script>
function _setAllDetails(open){
  document.querySelectorAll('details').forEach(function(d){ d.open = open; });
}
</script>
<div class="controls" id="toolbar">
  <button onclick="_setAllDetails(true)">Expand all</button>
  <button onclick="_setAllDetails(false)">Collapse all</button>
  <span class="sep"></span>
  <input id="search-input" type="search"
         placeholder="Search text — or paste a full API URL for its end-to-end trace"
         title="Enter runs the text search; URL/path-like input runs the best-match trace search. Ctrl+Enter forces trace search.">
  <button onclick="doTextSearch()">Find text</button>
  <button onclick="doApiMatch()">Find trace</button>
  <button onclick="clearSearch()">Clear</button>
  <button id="hl-prev" onclick="hlNav(-1)" hidden>&#9664; Prev</button>
  <button id="hl-next" onclick="hlNav(1)" hidden>Next &#9654;</button>
  <span id="search-status" class="muted"></span>
</div>
<div id="api-results" hidden></div>
"""

APP_JS = r"""
<script>
var API_INDEX = [];
(function(){
  var ai = document.getElementById('api-index');
  try { API_INDEX = JSON.parse(ai ? ai.textContent : '[]') || []; } catch(e) {}
})();

/* ---------- fast text search ---------- */
var _marks = [], _hlPos = -1, HL_CAP = 500;
function clearSearch(){
  var panel = document.getElementById('api-results');
  panel.hidden = true; panel.innerHTML = '';
  document.getElementById('search-status').textContent = '';
  document.getElementById('hl-prev').hidden = true;
  document.getElementById('hl-next').hidden = true;
  var marks = Array.prototype.slice.call(document.querySelectorAll('mark.hl'));
  for(var i = 0; i < marks.length; i++){
    var m = marks[i], p = m.parentNode;
    p.replaceChild(document.createTextNode(m.textContent), m);
    p.normalize();
  }
  _marks = []; _hlPos = -1;
}
function doTextSearch(){
  var q = document.getElementById('search-input').value.trim();
  clearSearch();
  if(!q) return;
  var ql = q.toLowerCase();
  var tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
  var hits = [], n;
  while((n = tw.nextNode())){
    var pe = n.parentElement;
    if(!pe) continue;
    var tag = pe.tagName;
    if(tag === 'SCRIPT' || tag === 'STYLE' || tag === 'MARK') continue;
    if(pe.closest('#toolbar, #api-results')) continue;
    if(n.nodeValue.toLowerCase().indexOf(ql) !== -1) hits.push(n);
  }
  var made = 0;
  for(var i = 0; i < hits.length && made < HL_CAP; i++){
    made += markNode(hits[i], ql, HL_CAP - made);
  }
  _marks = Array.prototype.slice.call(document.querySelectorAll('mark.hl'));
  var st = document.getElementById('search-status');
  if(!_marks.length){ st.textContent = 'No matches.'; return; }
  for(var j = 0; j < _marks.length; j++) openAncestors(_marks[j]);
  document.getElementById('hl-prev').hidden = false;
  document.getElementById('hl-next').hidden = false;
  hlNav(1);
}
function markNode(node, ql, budget){
  var text = node.nodeValue, lower = text.toLowerCase();
  var idx = lower.indexOf(ql);
  if(idx === -1 || budget <= 0) return 0;
  var frag = document.createDocumentFragment(), last = 0, count = 0;
  while(idx !== -1 && count < budget){
    if(idx > last) frag.appendChild(document.createTextNode(text.slice(last, idx)));
    var mk = document.createElement('mark');
    mk.className = 'hl';
    mk.textContent = text.slice(idx, idx + ql.length);
    frag.appendChild(mk);
    count++;
    last = idx + ql.length;
    idx = lower.indexOf(ql, last);
  }
  if(last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
  node.parentNode.replaceChild(frag, node);
  return count;
}
function openAncestors(el){
  var d = el.parentElement;
  while(d){
    if(d.tagName === 'DETAILS' && !d.open) d.open = true;
    d = d.parentElement;
  }
}
function hlNav(dir){
  if(!_marks.length) return;
  if(_hlPos >= 0) _marks[_hlPos].classList.remove('active');
  _hlPos = (_hlPos + dir + _marks.length) % _marks.length;
  var m = _marks[_hlPos];
  m.classList.add('active');
  m.scrollIntoView({block: 'center'});
  document.getElementById('search-status').textContent =
    (_hlPos + 1) + ' / ' + _marks.length + ' matches';
}

/* ---------- best-match trace search (host-aware) ---------- */
function splitInput(raw){
  var q = (raw || '').trim();
  q = q.replace(/^[a-zA-Z][a-zA-Z0-9+.\-]*:\/\//, '');
  q = q.split('?')[0].split('#')[0];
  var host = '', path = q;
  var slash = q.indexOf('/');
  if(slash > 0){
    var head = q.slice(0, slash);
    if(head.indexOf('.') !== -1 || head.indexOf(':') !== -1){
      host = head.split(':')[0].toLowerCase();
      path = q.slice(slash);
    }
  } else if(slash === -1){
    if(q.indexOf('.') !== -1 || q.indexOf(':') !== -1){
      host = q.split(':')[0].toLowerCase(); path = '/';
    }
  }
  if(path.charAt(0) !== '/') path = '/' + path;
  return {host: host, path: path};
}
function pathSegs(p){ return p.split('/').filter(function(s){return s.length>0;}); }
function hostScore(pattern, host){
  var p = (pattern || '').toLowerCase(), h = (host || '').toLowerCase();
  if(!p || !h) return 0;
  if(p === h) return 3;
  if(p === '*') return 1;
  if(p.slice(0,2) === '*.' && h.slice(-(p.length-1)) === p.slice(1)) return 2;
  return 0;
}
function matchScore(patSegs, qSegs){
  var i = 0;
  for(var pi = 0; pi < patSegs.length; pi++){
    var p = patSegs[pi];
    if(p === '**'){ return {m: qSegs.length, full: true}; }
    if(i >= qSegs.length){ return {m: i, full: false, longer: true}; }
    if(p === '*' || p.toLowerCase() === qSegs[i].toLowerCase()){ i++; continue; }
    return {m: i, full: false};
  }
  return {m: i, full: true};
}
function looksLikeApiPath(v){
  if(/^[a-zA-Z][a-zA-Z0-9+.\-]*:\/\//.test(v)) return true;
  var sp = splitInput(v);
  return sp.host !== '' || (v.indexOf('/') !== -1 && pathSegs(sp.path).length >= 2);
}
function doApiMatch(){
  var raw = document.getElementById('search-input').value;
  clearSearch();
  var sp = splitInput(raw);
  var qSegs = pathSegs(sp.path);
  var panel = document.getElementById('api-results');
  panel.hidden = false;
  if(!qSegs.length && !sp.host){
    panel.innerHTML = '<div class="muted">Paste an API URL, e.g. ' +
      '<code>https://api.example.com/api/payments/transfer</code></div>';
    return;
  }
  var results = [];
  for(var i = 0; i < API_INDEX.length; i++){
    var e = API_INDEX[i];
    var hs = 0;
    if(sp.host){
      for(var hi = 0; hi < (e.hosts || []).length; hi++){
        var s = hostScore(e.hosts[hi], sp.host);
        if(s > hs) hs = s;
      }
    }
    var r = matchScore(pathSegs(e.path), qSegs);
    if(r.m <= 0 && !(sp.host && hs > 0)) continue;
    if(sp.host && hs === 0 && (e.hosts || []).length) continue;
    results.push({e: e, m: r.m, hs: hs, score: hs * 100 + r.m * 10});
  }
  if(!results.length){
    panel.innerHTML = '<div class="muted">Nothing matched <code>' +
      escHtml(raw) + '</code></div>';
    return;
  }
  results.sort(function(a, b){ return b.score - a.score; });
  var shown = results.slice(0, 25);
  var h = ['<div class="api-res-head">Best entry points for <code>' +
           escHtml((sp.host ? sp.host : '') + sp.path) + '</code></div>'];
  h.push('<table class="flows"><tr><th>Match</th><th>Methods</th><th>Path</th>' +
         '<th>Org</th><th>Proxy</th><th>Env</th><th></th></tr>');
  for(var k = 0; k < shown.length; k++){
    var r2 = shown[k], e2 = r2.e;
    var verbs = (e2.verbs && e2.verbs.length)
      ? e2.verbs.map(function(v){
          return '<span class="method m-' + v.toLowerCase() + '">' +
                 escHtml(v) + '</span>'; }).join(' ')
      : '<span class="method m-any">ANY</span>';
    h.push('<tr>' +
      '<td><span class="score">' + r2.m + '/' + qSegs.length + '</span>' +
      (sp.host ? ' <span class="muted">host:' +
        (r2.hs === 3 ? 'exact' : r2.hs === 2 ? 'wildcard' : r2.hs === 1 ? 'any' : 'no') +
        '</span>' : '') + '</td>' +
      '<td>' + verbs + '</td>' +
      '<td><code>' + escHtml(e2.path) + '</code></td>' +
      '<td><code>' + escHtml(e2.org) + '</code></td>' +
      '<td><code>' + escHtml(e2.proxy) + '</code></td>' +
      '<td><span class="env-tag">' + escHtml(e2.env) + '</span></td>' +
      '<td><a href="#" onclick="return revealDep(\'' + e2.id + '\')">trace &darr;</a></td>' +
      '</tr>');
  }
  h.push('</table>');
  panel.innerHTML = h.join('');
}
function escHtml(s){
  var d = document.createElement('div');
  d.textContent = s == null ? '' : String(s);
  return d.innerHTML;
}
function revealDep(id){
  var el = document.getElementById(id);
  if(!el) return false;
  openAncestors(el);
  if(el.tagName === 'DETAILS') el.open = true;
  el.scrollIntoView({block: 'start'});
  el.classList.add('flash');
  setTimeout(function(){ el.classList.remove('flash'); }, 1600);
  return false;
}
document.getElementById('search-input').addEventListener('keydown', function(e){
  if(e.key !== 'Enter') return;
  e.preventDefault();
  var v = this.value.trim();
  if(!v) return;
  if(e.ctrlKey || e.metaKey || e.shiftKey){ doApiMatch(); return; }
  if(looksLikeApiPath(v)) doApiMatch(); else doTextSearch();
});
</script>
"""


def _json_script(obj: Any, el_id: str) -> str:
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    payload = payload.replace("</", "<\\/")
    return (f'<script type="application/json" id="{esc(el_id)}">'
            f'{payload}</script>')


def section(level: int, title_html: str, body_html: str, css_class: str = "",
            el_id: str = "") -> str:
    cls = f' class="{css_class}"' if css_class else ""
    eid = f' id="{esc(el_id)}"' if el_id else ""
    return (f'<details{cls}{eid}>'
            f'<summary><h{level}>{title_html}</h{level}></summary>'
            f'<div class="section-body">{body_html}</div></details>')


def _chain_end_kinds(hop: dict[str, Any]) -> list[str]:
    """Leaf types reachable from a hop ('istio' / 'external' / …)."""
    t = hop.get("type")
    if t == "apigee":
        out: list[str] = []
        for tgt in hop.get("targets") or []:
            out.extend(_chain_end_kinds(tgt.get("next") or {}))
        return out or ["dead-end"]
    return [t or "external"]


def render_report(
    orgs: list[ApigeeOrg],
    clusters: list[IstioCluster],
    traces: dict[tuple[str, str, str], list[dict[str, Any]]],
    generated_at: str,
) -> tuple[str, list[dict[str, Any]]]:
    """Returns (html, api_index)."""
    api_index: list[dict[str, Any]] = []
    ep_counter = 0

    # Summary numbers + external host inventory.
    total_eps = sum(len(o.endpoints) for o in orgs)
    end_counts: dict[str, int] = {}
    external_hosts: dict[str, int] = {}
    for chain_list in traces.values():
        for tgt in chain_list:
            for kind in _chain_end_kinds(tgt.get("next") or {}):
                end_counts[kind] = end_counts.get(kind, 0) + 1
                if kind == "external":
                    h, _, _, _ = parse_target_url(_leaf_external_url(tgt) or "")
                    if h:
                        external_hosts[h] = external_hosts.get(h, 0) + 1

    parts: list[str] = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        "<title>API End-to-End Trace — Apigee × Istio</title>",
        f"<style>{CSS}</style></head><body>",
        "<h1>API End-to-End Trace</h1>",
        (f"<div class='meta'>Apigee orgs: "
         + ", ".join(f"<code>{esc(o.org)}</code>" for o in orgs)
         + " · Istio clusters: "
         + (", ".join(f"<code>{esc(c.context)}</code>" for c in clusters) or "—")
         + f" · Proxy deployments traced: {total_eps}"
         + f" · Generated: {generated_at}</div>"),
        TOOLBAR_HTML,
    ]

    # Summary card
    sm = ['<div class="toc"><strong>Where do the chains end?</strong><br>']
    label = {"istio": "reach an Istio workload", "external": "leave for an external system",
             "cycle": "hit a routing cycle", "depth-capped": "hit the depth cap",
             "dead-end": "end at a proxy with no targets"}
    sm.append(" · ".join(
        f"{v} target(s) {label.get(k, k)}" for k, v in sorted(end_counts.items())
    ) or "No targets found.")
    if external_hosts:
        rows = "".join(
            f"<tr><td><code>{esc(h)}</code></td><td>{n}</td></tr>"
            for h, n in sorted(external_hosts.items(), key=lambda x: -x[1])
        )
        sm.append("<br><br><strong>External hosts referenced "
                  "(not found in any provided input):</strong>"
                  '<table class="flows"><tr><th>Host</th><th>References</th></tr>'
                  + rows + "</table>")
    sm.append("</div>")
    parts.append("".join(sm))

    for org in orgs:
        org_body: list[str] = []
        if org.env_hostnames or org.extra_hosts:
            rows = "".join(
                f"<tr><th>{esc(env)}</th><td>"
                + " ".join(f"<code>{esc(h)}</code>" for h in hosts)
                + "</td></tr>"
                for env, hosts in sorted(org.env_hostnames.items())
            )
            if org.extra_hosts:
                rows += ("<tr><th>(host-map)</th><td>"
                         + " ".join(f"<code>{esc(h)}</code>" for h in org.extra_hosts)
                         + "</td></tr>")
            org_body.append(
                '<div class="toc" style="margin-bottom:10px">'
                "<strong>Environment hostnames</strong>"
                f'<table class="kv">{rows}</table></div>'
            )
        else:
            org_body.append(
                '<div class="muted" style="margin-bottom:8px">No environment-group '
                "hostnames in this org's JSON — Apigee→Apigee hops INTO this org "
                "can't be detected. Re-run apigee_inspector with the updated "
                "script, or pass --apigee-host-map.</div>"
            )

        for ep in sorted(org.endpoints, key=lambda e: (e["proxy"], e["env"])):
            ep_counter += 1
            dom_id = f"ep-{ep_counter}"
            hosts = org.hosts_for_env(ep["env"])

            for bp in ep["base_paths"]:
                api_index.append({
                    "path": bp, "verbs": [], "hosts": hosts, "org": org.org,
                    "proxy": ep["proxy"], "env": ep["env"], "id": dom_id,
                })
            for fl in ep["flows"]:
                for p in fl["paths"] or [""]:
                    api_index.append({
                        "path": join_base_and_suffix(fl["base"], p) if p else fl["base"],
                        "verbs": fl["verbs"], "hosts": hosts, "org": org.org,
                        "proxy": ep["proxy"], "env": ep["env"], "id": dom_id,
                    })

            body: list[str] = ['<table class="kv">']
            if ep["apps"]:
                body.append(f"<tr><th>Apps</th><td>{esc(', '.join(ep['apps']))}</td></tr>")
            if ep["products"]:
                body.append(f"<tr><th>Products</th><td>{esc(', '.join(ep['products']))}</td></tr>")
            if ep["orphan"]:
                body.append("<tr><th>Association</th>"
                            "<td class='muted'>not associated with any app</td></tr>")
            body.append(
                "<tr><th>Base paths</th><td>"
                + " ".join(f"<code>{esc(b)}</code>" for b in ep["base_paths"])
                + "</td></tr>"
            )
            if hosts:
                body.append(
                    "<tr><th>Reachable at</th><td>"
                    + " ".join(f"<code>{esc(h)}</code>" for h in hosts)
                    + "</td></tr>"
                )
            body.append("</table>")

            if ep["flows"]:
                chips = " ".join(
                    render_verbs(fl["verbs"]) + " <code>"
                    + esc(join_base_and_suffix(fl["base"], p) if p else fl["base"])
                    + "</code>"
                    for fl in ep["flows"] for p in (fl["paths"] or [""])
                )
                body.append(f'<div style="margin:6px 0">{chips}</div>')

            chain_list = traces.get((org.org, ep["proxy"], ep["env"])) or []
            if not chain_list:
                body.append('<div class="muted">No outbound target URLs found '
                            "in this deployment's bundle.</div>")
            for tgt in chain_list:
                body.append(render_target(tgt))

            title = (
                f'Proxy: <code>{esc(ep["proxy"])}</code>'
                f'<span class="env-tag">{esc(ep["env"])}</span>'
                + ('<span class="muted">· no app</span>' if ep["orphan"] else "")
                + f' <span class="muted">· {len(chain_list)} target(s)</span>'
            )
            org_body.append(section(3, title, "".join(body),
                                    css_class="endpoint", el_id=dom_id))

        parts.append(
            f"<details class='app' open><summary><h2>Apigee org: "
            f"{esc(org.org)} <span class='muted'>· "
            f"{len(org.endpoints)} proxy deployment(s)</span></h2></summary>"
            f"<div class='app-body'>{''.join(org_body)}</div></details>"
        )

    parts.append(_json_script(api_index, "api-index"))
    parts.append(APP_JS)
    parts.append("</body></html>")
    return "\n".join(parts), api_index


def _leaf_external_url(tgt: dict[str, Any]) -> str | None:
    """First external URL reachable from a target block (for the summary)."""
    nxt = tgt.get("next") or {}
    if nxt.get("type") == "external":
        return nxt.get("url") or tgt.get("url")
    if nxt.get("type") == "apigee":
        for sub in nxt.get("targets") or []:
            u = _leaf_external_url(sub)
            if u:
                return u
    return None


# ============================================================================
# main
# ============================================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--apigee", action="append", default=[], metavar="JSON",
                        help="Apigee inspector JSON (repeat for multiple orgs).")
    parser.add_argument("--istio", action="append", default=[], metavar="JSON",
                        help="Istio inspector JSON (repeat for multiple clusters).")
    parser.add_argument("--output", "-o", default=None,
                        help="Report path. Default: api-trace-<YYYY-MM-DD>.html")
    parser.add_argument("--apigee-host-map", action="append", default=[],
                        metavar="ORG=host1,host2",
                        help="Extra hostnames for an org whose JSON lacks "
                             "environment-group data. May be repeated.")
    parser.add_argument("--max-depth", type=int, default=MAX_DEPTH_DEFAULT,
                        help=f"Apigee→Apigee recursion cap (default {MAX_DEPTH_DEFAULT}).")
    args = parser.parse_args()

    if not args.apigee:
        print("ERROR: at least one --apigee JSON file is required.", file=sys.stderr)
        return 2

    try:
        host_map = parse_host_map(args.apigee_host_map)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    orgs: list[ApigeeOrg] = []
    for path in args.apigee:
        data = _load_json(path)
        if data.get("kind") != "apigee-inspector-data":
            print(f"ERROR: {path} is not an apigee_inspector JSON "
                  f"(kind={data.get('kind')!r}). Re-run the updated "
                  f"apigee_inspector to produce it.", file=sys.stderr)
            return 2
        org = ApigeeOrg(data, extra_hosts=host_map.get(data.get("org") or ""))
        orgs.append(org)
        print(f"[*] Apigee org '{org.org}': {len(org.endpoints)} proxy deployment(s), "
              f"hostnames known: {'yes' if org.has_any_hostnames else 'NO'}",
              file=sys.stderr)

    clusters: list[IstioCluster] = []
    for path in args.istio:
        data = _load_json(path)
        if data.get("kind") != "istio-inspector-data":
            print(f"ERROR: {path} is not an istio_inspector JSON "
                  f"(kind={data.get('kind')!r}). Re-run the updated "
                  f"istio_inspector to produce it.", file=sys.stderr)
            return 2
        cl = IstioCluster(data)
        clusters.append(cl)
        print(f"[*] Istio cluster '{cl.context}': {len(cl.gateways)} gateway(s)",
              file=sys.stderr)

    if not clusters:
        print("[!] No --istio inputs: traces will stop at Apigee/external hops.",
              file=sys.stderr)
    if len(orgs) > 1 and not all(o.has_any_hostnames for o in orgs):
        missing = ", ".join(o.org for o in orgs if not o.has_any_hostnames)
        print(f"[!] Org(s) without hostnames: {missing} — Apigee→Apigee hops "
              f"into them cannot be detected (use --apigee-host-map).",
              file=sys.stderr)

    # Trace every deployment's targets.
    print("[*] Resolving target URLs…", file=sys.stderr)
    traces: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for org in orgs:
        for ep in org.endpoints:
            key = (org.org, ep["proxy"], ep["env"])
            visited = frozenset({key})
            traces[key] = [
                {"url": t, "next": resolve_url(t, orgs, clusters,
                                               args.max_depth, visited, 0)}
                for t in ep["targets"]
            ]

    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    output_path = args.output or f"api-trace-{datetime.now().strftime('%Y-%m-%d')}.html"
    html_out, _ = render_report(orgs, clusters, traces, generated_at)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_out)
    print(f"[*] Wrote {output_path} ({len(html_out):,} bytes).", file=sys.stderr)

    json_path = os.path.splitext(output_path)[0] + ".json"
    payload = {
        "kind": "api-trace-data",
        "schema": 1,
        "generated_at": generated_at,
        "apigee_orgs": [o.org for o in orgs],
        "istio_clusters": [c.context for c in clusters],
        "traces": [
            {"org": k[0], "proxy": k[1], "env": k[2], "targets": v}
            for k, v in traces.items()
        ],
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=1, default=str)
    print(f"[*] Wrote {json_path}.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
