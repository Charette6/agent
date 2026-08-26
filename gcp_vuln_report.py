python gcp_vuln_report.py --project my-proj --location europe-west1 --repository apps --name-contains vision --use-gcloud -o vision-report.html

#!/usr/bin/env python3
"""
gcp_vuln_report.py

Download container vulnerability findings for a GCP Artifact Registry (or GCR)
repository using the Artifact Registry + Artifact Analysis (Container Analysis)
REST APIs, and render a self-contained HTML report listing the UNFIXABLE
vulnerabilities of each image, grouped by severity (CRITICAL/HIGH/MEDIUM/LOW).

Authentication is a plain OAuth2 access token (Bearer), supplied by the caller:
    --token <token> | --token-file <path> | env GCP_ACCESS_TOKEN | --use-gcloud

Required IAM (on the project holding the registry / the occurrences):
    roles/artifactregistry.reader
    roles/containeranalysis.occurrences.viewer   (or roles/containeranalysis.viewer)

Stdlib only - no pip installs needed.
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
import datetime as _dt
import html
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AR_HOST = "https://artifactregistry.googleapis.com/v1"
CA_HOST = "https://containeranalysis.googleapis.com/v1"

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
UNKNOWN_SEV = "UNSPECIFIED"

# Debug tracing (set from --trace* flags in main). When on, the tool prints the
# HTTP calls it makes and, per package, whether the fixAvailable key is literally
# present in the JSON the API returned.
TRACE = {"on": False, "cve": None, "raw": False, "http": False}


def _tr(msg):
    print(msg, file=sys.stderr, flush=True)


def trace_occurrence(occ: dict):
    """Print exactly what the vulnerabilities call returned for one occurrence,
    focused on the fixAvailable question."""
    note = occ.get("noteName", "")
    cve = note.split("/")[-1] if note else "(no noteName)"
    if TRACE["cve"] and TRACE["cve"].upper() not in cve.upper():
        return
    vuln = occ.get("vulnerability") or {}
    issues = vuln.get("packageIssue") or []
    _tr("")
    _tr(f"[TRACE] ===== occurrence {occ.get('name','').split('/')[-1]}  ({cve}) =====")
    _tr(f"[TRACE]   updateTime={occ.get('updateTime','')}  resourceUrl={occ.get('resourceUri') or (occ.get('resource') or {}).get('uri','')}")
    _tr(f"[TRACE]   vulnerability keys present: {sorted(vuln.keys())}")
    _tr(f"[TRACE]   'fixAvailable' in vulnerability (occurrence-level)? "
        f"{'fixAvailable' in vuln}"
        + (f"  value={vuln['fixAvailable']!r}" if 'fixAvailable' in vuln else ""))
    _tr(f"[TRACE]   packageIssue count: {len(issues)}")
    for i, pi in enumerate(issues):
        present = "fixAvailable" in pi
        fixed = pi.get("fixedVersion") or {}
        affected = pi.get("affectedVersion") or {}
        _tr(f"[TRACE]   --- packageIssue[{i}] package={pi.get('affectedPackage','')!r}")
        _tr(f"[TRACE]       keys present in this packageIssue: {sorted(pi.keys())}")
        _tr(f"[TRACE]       'fixAvailable' present? {present}"
            + (f"   value={pi['fixAvailable']!r}   type={type(pi['fixAvailable']).__name__}"
               if present else "   <-- KEY ABSENT (proto3 omits false), so treated as NOT fixable"))
        _tr(f"[TRACE]       installed (affectedVersion): kind={affected.get('kind')!r} "
            f"fullName={affected.get('fullName')!r}  affectedCpeUri={pi.get('affectedCpeUri','')!r}")
        _tr(f"[TRACE]       fixedVersion: kind={fixed.get('kind')!r} fullName={fixed.get('fullName')!r}  "
            f"fixedCpeUri={pi.get('fixedCpeUri','')!r}")
        fix, fixed_ver, basis = issue_fix_state(pi, vuln)
        _tr(f"[TRACE]       => tool classifies fix_available={fix}  basis={basis}")
    if TRACE["raw"]:
        _tr("[TRACE]   raw JSON of this occurrence:")
        for line in json.dumps(occ, indent=2).splitlines():
            _tr("[TRACE]     " + line)


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class ApiError(RuntimeError):
    pass


def http_get_json(url: str, token: str, timeout: int = 60, retries: int = 4) -> dict:
    """GET a JSON document with a Bearer token, retrying transient failures."""
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "User-Agent": "gcp-vuln-report/1.0",
        },
        method="GET",
    )
    if TRACE["http"]:
        _tr(f"[TRACE][HTTP] GET {url}")
    delay = 1.5
    last_err = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8") or "{}")
                if TRACE["http"]:
                    n = len(data.get("occurrences", []) or [])
                    _tr(f"[TRACE][HTTP]   -> {len(json.dumps(data))} bytes"
                        + (f", {n} occurrence(s)" if "occurrences" in data else ""))
                return data
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:600]
            if exc.code in (401, 403):
                raise ApiError(
                    f"HTTP {exc.code} for {url}\n{body}\n"
                    "-> token is missing/expired or the caller lacks IAM permission."
                ) from exc
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                last_err = ApiError(f"HTTP {exc.code}: {body}")
                time.sleep(delay)
                delay *= 2
                continue
            raise ApiError(f"HTTP {exc.code} for {url}\n{body}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            if attempt < retries:
                last_err = ApiError(str(exc))
                time.sleep(delay)
                delay *= 2
                continue
            raise ApiError(f"Network error for {url}: {exc}") from exc
    raise last_err or ApiError("unreachable")


def paged(url_base: str, token: str, params: dict, item_key: str, page_size: int = 1000):
    """Yield every item across all pages of a Google API list endpoint."""
    page_token = None
    while True:
        q = dict(params)
        q["pageSize"] = page_size
        if page_token:
            q["pageToken"] = page_token
        url = url_base + "?" + urllib.parse.urlencode(q)
        data = http_get_json(url, token)
        for item in data.get(item_key, []) or []:
            yield item
        page_token = data.get("nextPageToken")
        if not page_token:
            return


# --------------------------------------------------------------------------- #
# Token
# --------------------------------------------------------------------------- #
def resolve_token(args) -> str:
    if args.token:
        return args.token.strip()
    if args.token_file:
        with open(args.token_file, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    env = os.environ.get("GCP_ACCESS_TOKEN") or os.environ.get("CLOUDSDK_AUTH_ACCESS_TOKEN")
    if env:
        return env.strip()
    if args.use_gcloud:
        try:
            out = subprocess.run(
                ["gcloud", "auth", "print-access-token"],
                capture_output=True, text=True, check=True, shell=(os.name == "nt"),
            )
            return out.stdout.strip()
        except Exception as exc:  # noqa: BLE001
            raise SystemExit(f"could not obtain a token from gcloud: {exc}")
    raise SystemExit(
        "No access token. Use --token / --token-file, set GCP_ACCESS_TOKEN, "
        "or pass --use-gcloud."
    )


# --------------------------------------------------------------------------- #
# Image URIs and Cloud Console links
# --------------------------------------------------------------------------- #
# gcr.io hosts are backed by Artifact Registry; map them to their AR coordinates.
GCR_HOSTS = {
    "gcr.io": ("us", "gcr.io"),
    "us.gcr.io": ("us", "us.gcr.io"),
    "eu.gcr.io": ("europe", "eu.gcr.io"),
    "asia.gcr.io": ("asia", "asia.gcr.io"),
}


def parse_image_uri(uri: str) -> dict:
    """Split HOST/PROJECT/REPO/IMAGE/PATH@sha256:... into its parts.

    `image` keeps any nested path (e.g. "team/api"), which is what both the
    display name and the Cloud Console link need.
    """
    clean = uri[len("https://"):] if uri.startswith("https://") else uri
    path, _, digest = clean.partition("@")
    parts = [p for p in path.split("/") if p]
    host = parts[0] if parts else ""
    if host in GCR_HOSTS:
        location, repository = GCR_HOSTS[host]
        project = parts[1] if len(parts) > 1 else ""
        image = "/".join(parts[2:])
    elif host.endswith("-docker.pkg.dev"):
        location = host[: -len("-docker.pkg.dev")]
        project = parts[1] if len(parts) > 1 else ""
        repository = parts[2] if len(parts) > 2 else ""
        image = "/".join(parts[3:])
    else:  # unknown host - degrade gracefully rather than crash
        location = repository = project = ""
        image = "/".join(parts[1:]) or path
    return {
        "host": host, "project": project, "location": location,
        "repository": repository, "image": image, "digest": digest,
    }


def console_url(uri: str) -> str:
    """Cloud Console deep link to this exact image digest (empty if unknown)."""
    p = parse_image_uri(uri)
    if not (p["project"] and p["location"] and p["repository"] and p["image"]):
        return ""
    image = urllib.parse.quote(p["image"], safe="")
    base = (f"https://console.cloud.google.com/artifacts/docker/"
            f"{p['project']}/{p['location']}/{p['repository']}/{image}")
    if p["digest"]:
        base += "/" + urllib.parse.quote(p["digest"], safe=":")
    return base + "?project=" + urllib.parse.quote(p["project"], safe="")


def image_record(uri: str, tags=None, upload_time: str = "", size_bytes: int = 0) -> dict:
    p = parse_image_uri(uri)
    return {
        "uri": uri,
        "name": p["image"] or uri,
        "digest": p["digest"],
        "tags": list(tags or []),
        "upload_time": upload_time,
        "size_bytes": size_bytes,
        "console_url": console_url(uri),
    }


# --------------------------------------------------------------------------- #
# Image discovery
# --------------------------------------------------------------------------- #
def list_images(project: str, location: str, repository: str, token: str) -> list:
    """List every docker image (digest) in an Artifact Registry repository."""
    url = (f"{AR_HOST}/projects/{project}/locations/{location}"
           f"/repositories/{repository}/dockerImages")
    images = []
    for img in paged(url, token, {}, "dockerImages"):
        images.append(image_record(
            img.get("uri", ""),
            tags=img.get("tags") or [],
            upload_time=img.get("uploadTime") or img.get("buildTime") or "",
            size_bytes=int(img.get("imageSizeBytes") or 0),
        ))
    return images


def dedupe_latest(images: list, prefer_tag: str = "") -> list:
    """Keep exactly one digest per image name: the current/latest version.

    Selection order: a digest carrying --prefer-tag wins; otherwise the most
    recent uploadTime; ties break on the digest string so runs are stable.
    """
    def rank(img):
        return (1 if prefer_tag and prefer_tag in img["tags"] else 0,
                img["upload_time"] or "",
                img["digest"])

    best = {}
    for img in images:
        cur = best.get(img["name"])
        if cur is None or rank(img) > rank(cur):
            best[img["name"]] = img
    return sorted(best.values(), key=lambda i: i["name"])


# --------------------------------------------------------------------------- #
# Vulnerability retrieval
# --------------------------------------------------------------------------- #
def issue_fix_state(pi: dict, vuln: dict):
    """Fix state of ONE affected package. Returns (fix_available, fixed_version, basis).

    `packageIssue.fixAvailable == true` is the SOLE authority, confirmed against
    real Artifact Analysis data:

    * GCP always populates fixedVersion / fixedCpeUri / fixedPackage - even for
      findings with NO fix - so the presence of a fixedVersion (any kind, including
      NORMAL with a real version string) is NOT evidence that a fix applies. Only
      fixAvailable distinguishes the two, and the console shows "Fix available"
      exactly when it is true.
    * proto3 JSON omits default values, so `fixAvailable: false` is not serialised
      at all - the key is simply absent. `is True` treats both absent and false as
      "no fix", which is what we want.
    * The occurrence-level vulnerability.fixAvailable is an OR across every package
      in the occurrence, so it is never consulted here per package.
    """
    fixed = pi.get("fixedVersion") or {}
    name = fixed.get("fullName") or fixed.get("name") or ""
    if pi.get("fixAvailable") is True:
        return True, name, "fixAvailable=true"
    return False, "", "fixAvailable!=true"


def norm_sev(value) -> str:
    v = (value or "").upper()
    return v if v in SEV_RANK else UNKNOWN_SEV


def parse_occurrence(occ: dict) -> list:
    """Flatten one occurrence into ONE ROW PER AFFECTED PACKAGE.

    An occurrence's packageIssue[] can hold several packages with different fix
    states. Collapsing them to a single row (and OR-ing the fix flag across them)
    both loses packages and mislabels unfixable ones as fixable - the console
    lists each affected package separately, so the report must too.
    """
    vuln = occ.get("vulnerability") or {}
    issues = vuln.get("packageIssue") or []
    note = occ.get("noteName", "")
    cve = note.split("/")[-1] if note else (vuln.get("shortDescription") or "UNKNOWN")
    urls = [u.get("url") for u in (vuln.get("relatedUrls") or []) if u.get("url")]
    base = {
        "cve": cve,
        "cvss": vuln.get("cvssScore"),
        "description": (vuln.get("shortDescription") or "").strip(),
        "urls": urls[:3],
        "occurrence": occ.get("name", ""),
        "update_time": occ.get("updateTime") or occ.get("createTime") or "",
    }
    vuln_sev = vuln.get("effectiveSeverity") or vuln.get("severity")

    if not issues:
        fix = vuln.get("fixAvailable") is True
        return [dict(base, severity=norm_sev(vuln_sev), raw_severity=norm_sev(vuln.get("severity")),
                     package="", package_type="", installed_version="", fixed_version="",
                     fix_available=fix, fix_basis="fixAvailable=true" if fix else "fixAvailable!=true",
                     affected_cpe="", fixed_cpe="")]

    rows = []
    for pi in issues:
        fix, fixed_version, basis = issue_fix_state(pi, vuln)
        affected = pi.get("affectedVersion") or {}
        affected_cpe = pi.get("affectedCpeUri", "")
        fixed_cpe = pi.get("fixedCpeUri", "")
        rows.append(dict(
            base,
            severity=norm_sev(pi.get("effectiveSeverity") or vuln_sev),
            raw_severity=norm_sev(vuln.get("severity")),
            package=pi.get("affectedPackage", ""),
            package_type=pi.get("packageType", ""),
            installed_version=affected.get("fullName") or affected.get("name", ""),
            fixed_version=fixed_version,
            fix_available=fix,
            fix_basis=basis,
            affected_cpe=affected_cpe,
            fixed_cpe=fixed_cpe,
        ))
    return rows


def parse_ts(value: str):
    """RFC3339 -> aware datetime, or None. Tolerates 'Z' and long fractions."""
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    if "." in v:  # fromisoformat pre-3.11 only accepts 3 or 6 fractional digits
        head, _, tail = v.partition(".")
        digits = "".join(c for c in tail if c.isdigit())[:6]
        offset = tail[len(digits):] if len(tail) > len(digits) else ""
        if not offset.startswith(("+", "-")):
            offset = "+00:00"
        v = f"{head}.{digits.ljust(6, '0')}{offset}"
    try:
        return _dt.datetime.fromisoformat(v)
    except ValueError:
        return None


def age_days(value: str):
    ts = parse_ts(value)
    if ts is None:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=_dt.timezone.utc)
    return (_dt.datetime.now(_dt.timezone.utc) - ts).days


def fetch_discovery_for_image(scan_project: str, image_uri: str, token: str,
                              stale_days: int = 30) -> dict:
    """Scan freshness for one image, from its DISCOVERY occurrence.

    This is what the console's "stale" indicator reflects. Artifact Analysis only
    keeps re-evaluating an image against new CVE data while continuous analysis is
    ACTIVE; once it goes INACTIVE the VULNERABILITY occurrences stop being updated
    and freeze at the last scan. Findings read back after that point are a snapshot,
    not the current state of the world.
    """
    resource_url = image_uri if image_uri.startswith("https://") else "https://" + image_uri
    flt = 'kind="DISCOVERY" AND resourceUrl="' + resource_url + '"'
    url = f"{CA_HOST}/projects/{scan_project}/occurrences"
    best = None
    for occ in paged(url, token, {"filter": flt}, "occurrences", page_size=100):
        if best is None or (occ.get("updateTime") or "") > (best.get("updateTime") or ""):
            best = occ
    if best is None:
        return {"found": False, "status": "", "continuous_analysis": "",
                "last_scan_time": "", "occurrence_update": "", "stale": None,
                "scan_age_days": None, "note": "no DISCOVERY occurrence for this digest"}

    d = best.get("discovery") or {}
    last_scan = d.get("lastScanTime") or best.get("updateTime") or ""
    continuous = (d.get("continuousAnalysis") or "").upper()
    age = age_days(last_scan)
    stale = (continuous == "INACTIVE") or (age is not None and age > stale_days)
    err = (d.get("analysisStatusError") or {}).get("message", "")
    return {
        "found": True,
        "status": (d.get("analysisStatus") or "").upper(),
        "continuous_analysis": continuous,
        "last_scan_time": last_scan,
        "occurrence_update": best.get("updateTime", ""),
        "scan_age_days": age,
        "stale": bool(stale),
        "note": err,
    }


def fetch_note_for_occurrence(occurrence_name: str, token: str) -> dict:
    """The VULNERABILITY note behind an occurrence.

    The occurrence is a per-image snapshot written at scan time; the note is
    Google's current record for the CVE. When an image is stale these two drift
    apart, and note.vulnerability.details[] is the authority on whether a fixed
    package actually exists for a given CPE.
    """
    if not occurrence_name:
        return {}
    try:
        return http_get_json(f"{CA_HOST}/{occurrence_name}/notes", token)
    except ApiError as exc:
        return {"error": str(exc).splitlines()[0]}


def fetch_vulns_for_image(scan_project: str, image_uri: str, token: str,
                          raw_sink: list = None) -> list:
    """All VULNERABILITY occurrences attached to one image digest."""
    resource_url = image_uri if image_uri.startswith("https://") else "https://" + image_uri
    flt = 'kind="VULNERABILITY" AND resourceUrl="' + resource_url + '"'
    url = f"{CA_HOST}/projects/{scan_project}/occurrences"
    if TRACE["on"]:
        _tr(f"\n[TRACE] fetch_vulns_for_image: project={scan_project}")
        _tr(f"[TRACE]   endpoint: GET {url}")
        _tr(f"[TRACE]   filter:   {flt}")
    seen = {}
    n_occ = 0
    for occ in paged(url, token, {"filter": flt}, "occurrences", page_size=1000):
        n_occ += 1
        if raw_sink is not None:
            raw_sink.append({"image": image_uri, "occurrence": occ})
        if TRACE["on"]:
            trace_occurrence(occ)
        for rec in parse_occurrence(occ):
            key = rec["cve"] + "|" + rec["package"] + "|" + rec["installed_version"]
            prev = seen.get(key)
            # Duplicate occurrences for the same CVE+package do occur (rescans,
            # note migrations). Keep the most recently updated one; if they carry
            # the same timestamp, keep the unfixable one so nothing is hidden.
            if (prev is None
                    or rec["update_time"] > prev["update_time"]
                    or (rec["update_time"] == prev["update_time"]
                        and prev["fix_available"] and not rec["fix_available"])):
                seen[key] = rec
    if TRACE["on"]:
        fx = sum(1 for r in seen.values() if r["fix_available"])
        _tr(f"\n[TRACE] image summary: {n_occ} occurrence(s) -> {len(seen)} unique package finding(s); "
            f"{fx} fixable, {len(seen) - fx} unfixable")
    return sorted(
        seen.values(),
        key=lambda r: (SEV_RANK.get(r["severity"], 99), -(r["cvss"] or 0),
                       r["cve"], r["package"]),
    )


def collect(images: list, scan_project: str, token: str, workers: int, quiet: bool,
            raw_sink: list = None, scan_status: bool = True, stale_days: int = 30) -> list:
    results = []
    total = len(images)
    done = 0

    def work(img):
        rec = dict(img)
        try:
            rec["vulns"] = fetch_vulns_for_image(scan_project, img["uri"], token, raw_sink)
            rec["scan"] = (fetch_discovery_for_image(scan_project, img["uri"], token, stale_days)
                           if scan_status else {})
            # when the findings themselves were last touched
            rec["findings_updated"] = max((v.get("update_time") or "" for v in rec["vulns"]),
                                          default="")
            rec["error"] = None
        except ApiError as exc:
            rec["vulns"] = []
            rec["scan"] = {}
            rec["findings_updated"] = ""
            rec["error"] = str(exc).splitlines()[0]
        return rec

    with futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for rec in pool.map(work, images):
            done += 1
            if not quiet:
                fixable = sum(1 for v in rec["vulns"] if v["fix_available"])
                scan = rec.get("scan") or {}
                mark = ""
                if scan.get("stale"):
                    mark = (f"  STALE (last scan {scan.get('last_scan_time', '')[:10]}, "
                            f"continuous analysis {scan.get('continuous_analysis') or 'unknown'})")
                flag = ("  ERROR: " + rec["error"]) if rec["error"] else ""
                print(f"[{done}/{total}] {rec['uri'][:90]}  "
                      f"vulns={len(rec['vulns'])} fixable={fixable} "
                      f"unfixable={len(rec['vulns']) - fixable}{mark}{flag}", file=sys.stderr)
            results.append(rec)
    results.sort(key=lambda r: (r["name"], r["uri"]))
    return results


# --------------------------------------------------------------------------- #
# HTML report
# --------------------------------------------------------------------------- #
CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--muted:#5c6672;--line:#e3e7ec;
--crit:#8b1a1a;--high:#c1440e;--med:#b8860b;--low:#3b6ea5;--unk:#6b7280;}
*{box-sizing:border-box}
body{margin:0;padding:28px;background:var(--bg);color:var(--ink);
font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
h1{margin:0 0 4px;font-size:22px}
.sub{color:var(--muted);margin-bottom:22px;font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:16px 18px;margin-bottom:18px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);
vertical-align:top;font-size:13px}
th{background:#f0f2f5;font-weight:600;white-space:nowrap}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.pill{display:inline-block;min-width:34px;text-align:center;padding:1px 8px;
border-radius:10px;color:#fff;font-size:12px;font-weight:600}
.CRITICAL{background:var(--crit)} .HIGH{background:var(--high)}
.MEDIUM{background:var(--med)} .LOW{background:var(--low)}
.MINIMAL{background:var(--unk)} .UNSPECIFIED{background:var(--unk)}
.zero{background:#dfe3e8;color:#7b838d}
.kpis{display:flex;gap:12px;flex-wrap:wrap;margin:6px 0 2px}
.kpi{flex:1 1 130px;border:1px solid var(--line);border-radius:8px;padding:10px 14px;
background:#fbfcfd}
.kpi b{display:block;font-size:24px;line-height:1.2}
.kpi span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
details{margin-top:10px}
summary{cursor:pointer;font-weight:600;padding:8px 0;outline:none}
summary::marker{color:var(--muted)}
code{background:#f1f3f6;padding:1px 5px;border-radius:4px;font-size:12px;
font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
tr.imgrow td:first-child{min-width:170px}
.tags{color:var(--muted);font-size:12px}
td.uri{max-width:430px}
.uri code{background:none;padding:0;font-size:11.5px;color:#2159a5;
word-break:break-all}
.uri a{text-decoration:none}
.uri a:hover code{text-decoration:underline}
.err{color:#8b1a1a;font-size:12.5px}
.filterbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:14px}
input[type=search]{padding:7px 10px;border:1px solid var(--line);border-radius:6px;
min-width:280px;font-size:13px}
label.chk{font-size:13px;color:var(--muted);cursor:pointer;user-select:none}
.clean{color:#2b7a3f;font-weight:600}
.warn{color:#8a5a00}
.stalebox{border-left:4px solid #8b1a1a;font-size:13px;color:#4a4a4a}
.stale{background:#8b1a1a}.fresh{background:#2b7a3f}.unknownscan{background:#6b7280}
.hidden{display:none}
a{color:#2159a5}
footer{color:var(--muted);font-size:12px;margin-top:24px}
@media print{body{background:#fff;padding:0} details{page-break-inside:avoid}}
"""

JS = """
function applyFilter(){
  var q=(document.getElementById('q').value||'').toLowerCase();
  var only=document.getElementById('onlyvuln').checked;
  document.querySelectorAll('details.image').forEach(function(d){
    var n=parseInt(d.dataset.count,10)||0;
    var ok=(!q||d.dataset.search.indexOf(q)>=0)&&(!only||n>0);
    d.classList.toggle('hidden',!ok);
  });
  document.querySelectorAll('tr.imgrow').forEach(function(tr){
    var n=parseInt(tr.dataset.count,10)||0;
    var ok=(!q||tr.dataset.search.indexOf(q)>=0)&&(!only||n>0);
    tr.classList.toggle('hidden',!ok);
  });
}
function toggleAll(open){
  document.querySelectorAll('details.image').forEach(function(d){d.open=open;});
}
"""


def sev_counts(vulns: list) -> dict:
    counts = {s: 0 for s in SEVERITIES + [UNKNOWN_SEV]}
    for v in vulns:
        counts[v["severity"]] = counts.get(v["severity"], 0) + 1
    return counts


def pill(sev: str, n: int) -> str:
    cls = sev if n else "zero"
    return f'<span class="pill {cls}">{n}</span>'


def in_scope(vuln: dict, scope: str) -> bool:
    """Does this finding belong in a report of the given scope?"""
    if scope == "all":
        return True
    if scope == "unfixable":
        return not vuln["fix_available"]
    return vuln["fix_available"]          # "fixable" (default)


def render_html(meta: dict, images: list, scope: str = "fixable") -> str:
    e = html.escape
    show_fix_col = scope != "unfixable"   # a "Fixed in" column only helps when fixes are shown
    rows, blocks = [], []
    totals = {s: 0 for s in SEVERITIES + [UNKNOWN_SEV]}
    grand = 0

    for img in images:
        vulns = [v for v in img["vulns"] if in_scope(v, scope)]
        counts = sev_counts(vulns)
        for s, n in counts.items():
            totals[s] = totals.get(s, 0) + n
        grand += len(vulns)
        tags = e(", ".join(img["tags"])) or "&lt;untagged&gt;"
        hay = e((img["uri"] + " " + " ".join(img["tags"]) + " " +
                 " ".join(v["cve"] + " " + v["package"] for v in vulns)).lower())
        img_link = img.get("console_url") or console_url(img["uri"])
        uri_cell = f'<code>{e(img["uri"])}</code>'
        if img_link:
            uri_cell = (f'<a href="{e(img_link)}" target="_blank" rel="noopener" '
                        f'title="Open in Google Cloud console">{uri_cell}</a>')
        uploaded = (f'<div class="tags">uploaded {e(img["upload_time"][:19].replace("T", " "))}'
                    f' UTC</div>') if img.get("upload_time") else ""

        scan = img.get("scan") or {}
        bits = []
        if img.get("error"):
            bits.append(f'<div class="err">{e(img["error"])}</div>')
        if scan.get("stale"):
            age = scan.get("scan_age_days")
            bits.append('<span class="pill stale">STALE</span>')
            bits.append('<div class="tags">last scan %s%s<br>continuous analysis: %s</div>'
                        % (e((scan.get("last_scan_time") or "?")[:10]),
                           f" ({age}d ago)" if age is not None else "",
                           e(scan.get("continuous_analysis") or "unknown")))
        elif scan.get("found"):
            bits.append('<span class="pill fresh">CURRENT</span>')
            bits.append('<div class="tags">last scan %s</div>'
                        % e((scan.get("last_scan_time") or "?")[:10]))
        elif scan and not scan.get("found"):
            bits.append('<span class="pill unknownscan">NO SCAN</span>')
            bits.append(f'<div class="tags">{e(scan.get("note", ""))}</div>')
        if img.get("findings_updated"):
            bits.append('<div class="tags">findings updated %s</div>'
                        % e(img["findings_updated"][:10]))
        scan_cell = "".join(bits)

        rows.append(
            f'<tr class="imgrow" data-count="{len(vulns)}" data-search="{hay}">'
            f'<td><code>{e(img["name"])}</code><div class="tags">{tags}</div></td>'
            f'<td class="uri">{uri_cell}{uploaded}</td>'
            + "".join(f'<td class="num">{pill(s, counts.get(s, 0))}</td>' for s in SEVERITIES)
            + f'<td class="num"><b>{len(vulns)}</b></td>'
            + f'<td>{scan_cell}</td></tr>'
        )

        if vulns:
            detail = ['<table><tr><th>Severity</th><th>CVE</th><th class="num">CVSS</th>'
                      '<th>Package</th><th>Installed version</th><th>Type</th>'
                      + ('<th>Fixed in</th>' if show_fix_col else '')
                      + '<th>Summary</th></tr>']
            for v in vulns:
                link = (f'<a href="{e(v["urls"][0])}" target="_blank" '
                        f'rel="noopener">{e(v["cve"])}</a>') if v["urls"] else e(v["cve"])
                fixcell = ""
                if show_fix_col:
                    if not v["fix_available"]:
                        fixcell = f'<td>no fix<div class="tags">{e(v.get("fix_basis", ""))}</div></td>'
                    else:
                        fixcell = (f'<td><b>{e(v["fixed_version"]) or "yes"}</b></td>')
                detail.append(
                    f'<tr><td><span class="pill {v["severity"]}">{v["severity"]}</span></td>'
                    f'<td>{link}</td>'
                    f'<td class="num">{"" if v["cvss"] is None else v["cvss"]}</td>'
                    f'<td><code>{e(v["package"])}</code></td>'
                    f'<td><code>{e(v["installed_version"])}</code></td>'
                    f'<td>{e(v["package_type"])}</td>{fixcell}'
                    f'<td>{e(v["description"][:180])}</td></tr>'
                )
            detail.append("</table>")
            body = "".join(detail)
        elif img.get("error"):
            body = f'<p class="err">{e(img["error"])}</p>'
        else:
            label = {"fixable": "fixable", "unfixable": "unfixable", "all": ""}[scope]
            body = f'<p class="clean">No {label} vulnerabilities.</p>'.replace("  ", " ")

        badge = " ".join(f'<span class="pill {s}">{s[0]}:{counts.get(s, 0)}</span>'
                         for s in SEVERITIES if counts.get(s, 0))
        blocks.append(
            f'<details class="image card" data-count="{len(vulns)}" data-search="{hay}">'
            f'<summary>{e(img["name"])} <span class="tags">({tags})</span> - '
            f'{len(vulns)} finding(s) {badge}</summary>'
            f'<div class="tags uri">{uri_cell}{uploaded}</div>{body}</details>'
        )

    stale_imgs = [i for i in images if (i.get("scan") or {}).get("stale")]
    advisory = ""
    if stale_imgs:
        advisory += (
            '<div class="card stalebox"><b>%d of %d image(s) have stale scan results.</b> '
            'Artifact Analysis stops re-evaluating an image against new CVE data once '
            'continuous analysis goes INACTIVE (typically ~30 days after the last push), '
            'so their findings below are frozen at the last scan date shown and may not '
            'reflect fixes published since. Re-push the image to restart analysis.<div '
            'class="tags" style="margin-top:6px">%s</div></div>'
            % (len(stale_imgs), len(images),
               "<br>".join(html.escape(i["name"]) + " - last scan " +
                           html.escape((i["scan"].get("last_scan_time") or "?")[:10])
                           for i in stale_imgs[:12])))

    kpis = "".join(
        f'<div class="kpi"><span>{s}</span><b class="pill {s}" '
        f'style="font-size:20px;padding:2px 12px">{totals.get(s, 0)}</b></div>'
        for s in SEVERITIES
    )
    scope_label = {
        "fixable": "FIXABLE vulnerabilities only (a fixed version is available)",
        "unfixable": "unfixable vulnerabilities only (no fix available)",
        "all": "all vulnerabilities, fixable and unfixable",
    }[scope]
    repo_line = (f"{meta['location']}-docker.pkg.dev/{meta['project']}/{meta['repository']}"
                 if meta.get("location") not in (None, "", "-") else meta.get("repository", ""))
    if meta.get("latest_only", True):
        versions = ("latest version of each image"
                    + (f' (preferring the "{e(meta["prefer_tag"])}" tag)'
                       if meta.get("prefer_tag") else " (most recently uploaded digest)"))
    else:
        versions = "every digest in the repository"
    basis_counts = {}
    for img in images:
        for v in img["vulns"]:
            k = (v["fix_available"], v.get("fix_basis", "?"))
            basis_counts[k] = basis_counts.get(k, 0) + 1
    basis_rows = "".join(
        '<tr><td>%s</td><td><code>%s</code></td><td class="num">%d</td></tr>'
        % ("fix available" if k[0] else "<b>no fix</b>", e(k[1]), n)
        for k, n in sorted(basis_counts.items(), key=lambda kv: -kv[1])
    ) or '<tr><td colspan="3">no findings</td></tr>'

    head_cells = "".join(f'<th class="num">{s.title()}</th>' for s in SEVERITIES)
    total_cells = "".join(f'<th class="num">{totals.get(s, 0)}</th>' for s in SEVERITIES)

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Container vulnerability report - {e(meta.get('repository', ''))}</title>
<style>{CSS}</style></head><body>
<h1>Container vulnerability report</h1>
<div class="sub">
  Repository <code>{e(repo_line)}</code>
  &nbsp;&middot;&nbsp; scope: <b>{scope_label}</b>
  &nbsp;&middot;&nbsp; versions: <b>{versions}</b>
  &nbsp;&middot;&nbsp; images: <b>{len(images)}</b>
  &nbsp;&middot;&nbsp; findings: <b>{grand}</b>
  &nbsp;&middot;&nbsp; generated {e(meta.get('generated_at', ''))}
</div>

<div class="card"><div class="kpis">{kpis}
  <div class="kpi"><span>Total</span><b>{grand}</b></div>
  <div class="kpi"><span>Images</span><b>{len(images)}</b></div>
</div></div>
{advisory}

<div class="card">
  <div class="filterbar">
    <input id="q" type="search" placeholder="Filter by image, tag, CVE or package..."
           oninput="applyFilter()">
    <label class="chk"><input id="onlyvuln" type="checkbox" onchange="applyFilter()">
      only images with findings</label>
    <label class="chk"><a href="#" onclick="toggleAll(true);return false">expand all</a> &middot;
      <a href="#" onclick="toggleAll(false);return false">collapse all</a></label>
  </div>
  <table>
    <tr><th>Image</th><th>GCP image URL</th>{head_cells}
      <th class="num">Total</th><th>Scan status</th></tr>
    {''.join(rows)}
    <tr><th>All images</th><th></th>{total_cells}<th class="num">{grand}</th><th></th></tr>
  </table>
</div>

<h2 style="font-size:17px;margin:22px 0 10px">Per-image detail</h2>
{''.join(blocks)}

<div class="card"><b style="font-size:13px">Classification basis</b>
<div class="tags" style="margin:4px 0 8px">A finding is fixable only when
<code>packageIssue.fixAvailable == true</code> - the same rule the Cloud Console
uses. <code>fixedVersion</code>, <code>fixedCpeUri</code> and
<code>fixedPackage</code> are populated by GCP even for unfixable findings, so
they are ignored for classification.</div>
<table><tr><th>Fix state</th><th>Deciding field</th><th class="num">Findings</th></tr>
{basis_rows}</table></div>

<footer>Source: GCP Artifact Analysis (Container Analysis API) occurrences of kind
VULNERABILITY. A finding counts as <b>fixable</b> when
<code>packageIssue.fixAvailable == true</code> - the same rule the Cloud Console
uses. Severity shown is the effective severity reported by GCP. Each image URL
links to that exact digest in the Google Cloud console.</footer>
<script>{JS}</script>
</body></html>"""


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Download GCP Artifact Registry vulnerabilities and build an HTML report.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--project", help="GCP project that owns the repository")
    p.add_argument("--location", help="Repository location, e.g. us-central1, europe, me-central2")
    p.add_argument("--repository", help="Artifact Registry repository name")
    p.add_argument("--scan-project", help="Project holding the scan occurrences "
                                          "(defaults to --project)")

    p.add_argument("--token", help="OAuth2 access token")
    p.add_argument("--token-file", help="File containing the access token")
    p.add_argument("--use-gcloud", action="store_true",
                   help="Fall back to `gcloud auth print-access-token`")

    p.add_argument("--image", action="append", default=[],
                   help="Only these EXACT image names (repeatable). Default: the whole repo")
    p.add_argument("--name-contains", action="append", default=[], metavar="TEXT",
                   help="Only images whose name contains TEXT anywhere (start, middle or end), "
                        "case-insensitive. Repeatable - an image matches if it contains ANY of "
                        "them. e.g. --name-contains vision")
    p.add_argument("--image-uri", action="append", default=[],
                   help="Skip discovery and scan these exact digest URIs (repeatable)")
    p.add_argument("--tagged-only", action="store_true", help="Skip untagged digests")
    p.add_argument("--all-digests", action="store_true",
                   help="Report every digest. Default: only the latest version of each image")
    p.add_argument("--prefer-tag", default="",
                   help="When picking the latest version, prefer the digest carrying this "
                        "tag (e.g. latest, prod) over the most recently uploaded one")
    p.add_argument("--latest-only", action="store_true",
                   help=argparse.SUPPRESS)  # now the default; kept so old commands still run
    p.add_argument("--max-images", type=int, default=0, help="Cap image count (0 = no cap)")

    p.add_argument("--scope", choices=["fixable", "unfixable", "all"], default="fixable",
                   help="Which findings to report: only those WITH a fix available "
                        "(default), only those without, or everything")
    p.add_argument("--include-fixable", action="store_true",
                   help=argparse.SUPPRESS)  # legacy alias for --scope all
    p.add_argument("--min-severity", choices=SEVERITIES, help="Drop findings below this severity")

    p.add_argument("-o", "--output", default="vulnerability-report.html", help="HTML output path")
    p.add_argument("--json-out", help="Also dump the raw collected data to this JSON file")
    p.add_argument("--explain", metavar="CVE",
                   help="Print the untouched occurrence JSON for this CVE (repeat the run with "
                        "--image to narrow it down) so it can be compared against the console")
    p.add_argument("--raw-out", help="Dump every raw occurrence exactly as the API returned it")
    p.add_argument("--trace", action="store_true",
                   help="Print, per package, whether the fixAvailable key is present in the API "
                        "response and how the tool classifies it (to stderr)")
    p.add_argument("--trace-cve", metavar="CVE",
                   help="With --trace, limit the per-package trace to occurrences matching this CVE")
    p.add_argument("--trace-raw", action="store_true",
                   help="With --trace, also print the full raw JSON of each traced occurrence")
    p.add_argument("--trace-http", action="store_true",
                   help="Print every HTTP GET the tool makes and the response size")
    p.add_argument("--no-scan-status", action="store_true",
                   help="Skip the DISCOVERY lookup that reports scan freshness")
    p.add_argument("--stale-days", type=int, default=30,
                   help="Flag an image as stale when its last scan is older than this")
    p.add_argument("--fail-on-stale", action="store_true",
                   help="Exit non-zero if any reported image has stale scan results")
    p.add_argument("--from-json", help="Render from a previous --json-out dump (no API calls)")
    p.add_argument("--workers", type=int, default=8, help="Parallel image queries")
    p.add_argument("-q", "--quiet", action="store_true", help="Suppress progress output")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    TRACE["on"] = bool(args.trace or args.trace_raw or args.trace_cve)
    TRACE["cve"] = args.trace_cve
    TRACE["raw"] = bool(args.trace_raw)
    TRACE["http"] = bool(args.trace_http)
    if TRACE["on"] or TRACE["http"]:
        args.workers = 1  # serialise so the trace for each image stays together

    if args.from_json:
        with open(args.from_json, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        meta, images = payload["meta"], payload["images"]
    else:
        if not (args.project and args.location and args.repository) and not args.image_uri:
            parser.error("--project, --location and --repository are required "
                         "(or use --image-uri / --from-json)")
        token = resolve_token(args)
        scan_project = args.scan_project or args.project
        if not scan_project:
            parser.error("--scan-project (or --project) is required to query occurrences")

        explicit = bool(args.image_uri)
        if explicit:
            images = [image_record(u) for u in args.image_uri]
        else:
            if not args.quiet:
                print(f"Listing images in {args.location}/{args.repository} ...", file=sys.stderr)
            images = list_images(args.project, args.location, args.repository, token)

        if args.image:
            wanted = set(args.image)
            images = [i for i in images
                      if i["name"] in wanted or i["name"].split("/")[-1] in wanted]
        if args.name_contains:
            # substring match anywhere in the image name, case-insensitive;
            # several needles are OR'd together
            needles = [n.lower() for n in args.name_contains]
            before = len(images)
            images = [i for i in images
                      if any(n in i["name"].lower() for n in needles)]
            if not args.quiet:
                print(f"Name filter {needles}: {before} -> {len(images)} image(s).",
                      file=sys.stderr)
        if args.tagged_only:
            images = [i for i in images if i["tags"]]

        latest_only = not (args.all_digests or explicit)
        if latest_only:
            before = len(images)
            images = dedupe_latest(images, args.prefer_tag)
            if not args.quiet and before != len(images):
                print(f"Latest version only: {before} digests -> {len(images)} images.",
                      file=sys.stderr)
        images.sort(key=lambda i: (i["name"], i["upload_time"]))
        if args.max_images:
            images = images[:args.max_images]

        if not images:
            print("No images matched.", file=sys.stderr)
            return 2
        if not args.quiet:
            print(f"{len(images)} image digest(s) to query.", file=sys.stderr)

        raw_sink = [] if (args.explain or args.raw_out) else None
        images = collect(images, scan_project, token, args.workers, args.quiet,
                         raw_sink, not args.no_scan_status, args.stale_days)

        if raw_sink is not None:
            if args.raw_out:
                with open(args.raw_out, "w", encoding="utf-8") as fh:
                    json.dump(raw_sink, fh, indent=2)
                print(f"{len(raw_sink)} raw occurrence(s) written to {args.raw_out}",
                      file=sys.stderr)
            if args.explain:
                needle = args.explain.upper()
                hits = [r for r in raw_sink
                        if needle in json.dumps(r.get("occurrence", {})).upper()]
                print(f"\n=== {len(hits)} raw occurrence(s) matching {args.explain} ===")
                for hit in hits:
                    print("\n--- " + hit["image"])
                    print(json.dumps(hit["occurrence"], indent=2))
                    for row in parse_occurrence(hit["occurrence"]):
                        if needle in row["cve"].upper():
                            print(f'    -> package={row["package"]!r} '
                                  f'fix_available={row["fix_available"]} '
                                  f'basis={row["fix_basis"]} '
                                  f'installed={row["installed_version"]!r} '
                                  f'fixed={row["fixed_version"]!r} '
                                  f'affected_cpe={row["affected_cpe"]} '
                                  f'fixed_cpe={row["fixed_cpe"]} '
                                  f'occurrence_updated={row["update_time"]}')

                    note = fetch_note_for_occurrence(hit["occurrence"].get("name", ""), token)
                    details = ((note.get("vulnerability") or {}).get("details") or [])
                    pkgs = {r["package"] for r in parse_occurrence(hit["occurrence"])}
                    print(f'    note updated: {note.get("updateTime", "?")}  '
                          f'({len(details)} detail entries)')
                    for d in details:
                        if d.get("affectedPackage") in pkgs:
                            fv = d.get("fixedVersion") or {}
                            print(f'      note says: package={d.get("affectedPackage")!r} '
                                  f'cpe={d.get("affectedCpeUri")} '
                                  f'fixedVersion={fv.get("fullName") or fv.get("kind")} '
                                  f'obsolete={d.get("isObsolete", False)}')
                print()
        meta = {
            "project": args.project or "(explicit URIs)",
            "location": args.location or "-",
            "repository": args.repository or "(explicit URIs)",
            "scan_project": scan_project,
            "latest_only": latest_only,
            "scope": "all" if args.include_fixable else args.scope,
            "stale_days": args.stale_days,
            "prefer_tag": args.prefer_tag,
            "generated_at": _dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        }
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump({"meta": meta, "images": images}, fh, indent=2)
            if not args.quiet:
                print(f"Raw data written to {args.json_out}", file=sys.stderr)

    if args.min_severity:
        limit = SEV_RANK[args.min_severity]
        for img in images:
            img["vulns"] = [v for v in img["vulns"]
                            if SEV_RANK.get(v["severity"], 99) <= limit]

    scope = "all" if args.include_fixable else args.scope
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render_html(meta, images, scope))

    reported = sum(1 for i in images for v in i["vulns"] if in_scope(v, scope))
    errs = sum(1 for i in images if i.get("error"))
    basis = {}
    for i in images:
        for v in i["vulns"]:
            key = ("fixable   " if v["fix_available"] else "unfixable ") + v.get("fix_basis", "?")
            basis[key] = basis.get(key, 0) + 1
    if basis and not args.quiet:
        print("", file=sys.stderr)
        print("Classification basis (why each finding landed where it did):",
              file=sys.stderr)
        for key in sorted(basis, key=lambda k: -basis[k]):
            print(f"  {basis[key]:6d}  {key}", file=sys.stderr)
        print(file=sys.stderr)

    stale = [i for i in images if (i.get("scan") or {}).get("stale")]
    print(f"Report written to {os.path.abspath(args.output)} "
          f"({len(images)} images, {reported} {scope} findings reported"
          + (f", {errs} image(s) failed" if errs else "") + ")", file=sys.stderr)
    if stale:
        print(f"WARNING: {len(stale)} of {len(images)} image(s) have STALE scan results - "
              "their findings are frozen at the last scan and may not reflect fixes "
              "published since. Re-push to restart continuous analysis.", file=sys.stderr)
        for i in stale[:10]:
            sc = i["scan"]
            print(f"  {i['name']}  last scan {(sc.get('last_scan_time') or '?')[:10]} "
                  f"({sc.get('scan_age_days')}d ago), "
                  f"continuous analysis {sc.get('continuous_analysis') or 'unknown'}",
                  file=sys.stderr)
        if args.fail_on_stale:
            return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except ApiError as exc:
        print(f"API error: {exc}", file=sys.stderr)
        sys.exit(1)
