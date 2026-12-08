#!/usr/bin/env python3
"""
Build a CBOM (Cryptographic Bill of Materials) for every project in GitLab.

Pipeline per project:  list via GitLab API -> shallow clone -> CBOMkit scan (Docker)
                       -> save CycloneDX CBOM -> delete clone.
Then:                  summarize all CBOMs into CSVs that flag quantum-vulnerable
                       and weak classical crypto, and optionally merge them.

Requirements: Python 3.9+, git >= 2.31, Docker (stdlib only, no pip installs).
Optional:     cyclonedx CLI on PATH (for --merge).

Auth: set GITLAB_TOKEN (read_api + read_repository scopes). It is passed to git
via environment config, never on the command line.
"""
import argparse
import base64
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

DEFAULT_IMAGE = "ghcr.io/cbomkit/cbomkit-action:edge"

# ---------------------------------------------------------------- GitLab


def gitlab_projects(base_url, token, group=None):
    """Yield every non-archived project (in a group incl. subgroups, or all the token can see)."""
    if group:
        g = urllib.parse.quote(group, safe="")
        path = f"/api/v4/groups/{g}/projects?include_subgroups=true&archived=false&per_page=100"
    else:
        path = "/api/v4/projects?membership=true&archived=false&per_page=100"
    page = "1"
    while page:
        req = urllib.request.Request(
            f"{base_url.rstrip('/')}{path}&page={page}", headers={"PRIVATE-TOKEN": token}
        )
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
            page = r.headers.get("X-Next-Page", "")
        yield from data


def git_env(token):
    """Inject the token as an HTTP header through env config (keeps it out of `ps` and URLs)."""
    auth = base64.b64encode(f"oauth2:{token}".encode()).decode()
    env = dict(os.environ)
    env.update(
        GIT_TERMINAL_PROMPT="0",
        GIT_CONFIG_COUNT="1",
        GIT_CONFIG_KEY_0="http.extraHeader",
        GIT_CONFIG_VALUE_0=f"Authorization: Basic {auth}",
    )
    return env


# ---------------------------------------------------------------- scanning


def scan_project(p, args, token):
    name = p["path_with_namespace"]
    out_file = args.out / "cboms" / f"{name.replace('/', '__')}.cbom.json"
    if out_file.exists() and not args.force:
        return name, "cached", ""
    if p.get("empty_repo"):
        return name, "skipped-empty", ""

    work = Path(tempfile.mkdtemp(prefix="cbom-", dir=args.work_dir))
    repo = work / "repo"
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", "--quiet", p["http_url_to_repo"], str(repo)],
            env=git_env(token), check=True, capture_output=True, text=True, timeout=900,
        )
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{repo.resolve()}:/workspace",
            "-e", "GITHUB_WORKSPACE=/workspace",
            "-e", "GITHUB_OUTPUT=/workspace/.cbomkit-output.txt",
            "-e", "CBOMKIT_OUTPUT_DIR=/workspace/.cbom-out",
            "-e", f"CBOMKIT_LANGUAGES={args.languages}",
            "-e", f"CBOMKIT_JAVA_REQUIRE_BUILD={'true' if args.java_require_build else 'false'}",
            "-e", "CBOMKIT_GENERATE_MODULE_CBOMS=false",
            # metadata so each CBOM records where it came from
            "-e", f"GITHUB_SERVER_URL={args.gitlab_url.rstrip('/')}",
            "-e", f"GITHUB_REPOSITORY={name}",
            "-e", f"GITHUB_REF_NAME={p.get('default_branch') or ''}",
            args.image,
        ]
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=args.scan_timeout)

        found = next(
            (f for pat in (".cbom-out/cbom.json", "cbom/cbom.json", "**/cbom.json") for f in repo.glob(pat)),
            None,
        )
        if not found:
            return name, "error", "scanner finished but no cbom.json was found"
        shutil.move(str(found), out_file)
        return name, "ok", ""
    except subprocess.CalledProcessError as e:
        tail = ((e.stderr or "") + (e.stdout or "")).strip()[-400:]
        return name, "error", f"{Path(e.cmd[0]).name} failed: {tail}"
    except subprocess.TimeoutExpired as e:
        return name, "error", f"timeout in {Path(e.cmd[0]).name}"
    finally:
        if not args.keep_clones:
            # Docker runs as root, so some files may need docker to delete on Linux
            shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------- classification

QUANTUM_VULNERABLE = {
    "RSA", "RSAES", "RSASSA", "ECDSA", "ECDH", "ECDHE", "ECIES", "ECMQV", "EC", "ECC",
    "DSA", "DH", "DHE", "DIFFIEHELLMAN", "ED25519", "ED448", "EDDSA", "X25519", "X448",
    "XDH", "P256", "P384", "P521", "PRIME256V1", "ELGAMAL",
}
QV_PREFIXES = ("SECP", "BRAINPOOL", "SECT", "CURVE25519")
PQC = {"MLKEM", "MLDSA", "SLHDSA", "KYBER", "DILITHIUM", "FALCON", "SPHINCS", "FNDSA", "HQC", "XMSS", "LMS"}
WEAK = {"MD5", "MD4", "MD2", "SHA1", "DES", "DESEDE", "3DES", "TRIPLEDES", "TDEA", "RC4", "RC2", "ARCFOUR", "BLOWFISH"}
ASYMMETRIC_PRIMITIVES = {"pke", "signature", "key-agree", "kem"}


def classify(name, primitive=""):
    n = name.upper()
    for a, b in (("SHA-1", "SHA1"), ("P-256", "P256"), ("P-384", "P384"), ("P-521", "P521"),
                 ("ML-KEM", "MLKEM"), ("ML-DSA", "MLDSA"), ("SLH-DSA", "SLHDSA"), ("FN-DSA", "FNDSA")):
        n = n.replace(a, b)
    tokens = {t for t in re.split(r"[^A-Z0-9]+|WITH", n) if t}
    stripped = {re.sub(r"\d+$", "", t) for t in tokens}  # KYBER768 -> KYBER, LMS etc.
    if tokens & PQC or stripped & PQC:
        return "pqc"
    if tokens & QUANTUM_VULNERABLE or any(t.startswith(QV_PREFIXES) for t in tokens):
        return "quantum-vulnerable"
    if tokens & WEAK:
        return "weak-classical"
    if primitive in ASYMMETRIC_PRIMITIVES:
        return "review"  # asymmetric but unrecognized name: check by hand
    return "ok"


def iter_assets(cbom):
    """Yield crypto assets from a CycloneDX 1.6 CBOM (top-level and nested components)."""
    stack = list(cbom.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        if c.get("type") == "cryptographic-asset":
            yield c


def summarize(args):
    status = {}
    status_file = args.out / "scan_status.csv"
    if status_file.exists():
        with status_file.open() as f:
            status = {r["repo"]: r for r in csv.DictReader(f)}

    findings, per_repo = [], {}
    for f in sorted((args.out / "cboms").glob("*.cbom.json")):
        repo = f.name[: -len(".cbom.json")].replace("__", "/")
        counts = per_repo.setdefault(repo, {"assets": 0, "quantum-vulnerable": 0, "weak-classical": 0,
                                            "pqc": 0, "review": 0, "ok": 0})
        try:
            cbom = json.loads(f.read_text())
        except json.JSONDecodeError:
            counts["error"] = "unreadable CBOM"
            continue
        for c in iter_assets(cbom):
            props = c.get("cryptoProperties", {})
            prim = props.get("algorithmProperties", {}).get("primitive", "")
            cls = classify(c.get("name", ""), prim)
            counts["assets"] += 1
            counts[cls] += 1
            locs = [
                f"{o.get('location', '')}:{o.get('line', '')}".rstrip(":")
                for o in c.get("evidence", {}).get("occurrences", [])
            ]
            findings.append({
                "repo": repo, "name": c.get("name", ""), "asset_type": props.get("assetType", ""),
                "primitive": prim, "classification": cls, "occurrences": len(locs),
                "locations": "; ".join(locs[:10]) + (" ..." if len(locs) > 10 else ""),
            })

    order = {"quantum-vulnerable": 0, "weak-classical": 1, "review": 2, "pqc": 3, "ok": 4}
    findings.sort(key=lambda r: (order[r["classification"]], r["repo"], r["name"]))
    write_csv(args.out / "findings.csv", findings,
              ["repo", "classification", "name", "asset_type", "primitive", "occurrences", "locations"])

    rows = []
    for repo in sorted(set(per_repo) | set(status)):
        c = per_repo.get(repo, {})
        s = status.get(repo, {})
        rows.append({"repo": repo, "scan_status": s.get("status", "ok" if c else "missing"),
                     "assets": c.get("assets", 0), "quantum_vulnerable": c.get("quantum-vulnerable", 0),
                     "weak_classical": c.get("weak-classical", 0), "review": c.get("review", 0),
                     "pqc": c.get("pqc", 0), "detail": s.get("detail", "") or c.get("error", "")})
    rows.sort(key=lambda r: (-r["quantum_vulnerable"], -r["weak_classical"], r["repo"]))
    write_csv(args.out / "repo_summary.csv", rows, list(rows[0].keys()) if rows else ["repo"])

    qv_repos = sum(1 for r in rows if r["quantum_vulnerable"])
    print(f"\nRepos with CBOMs: {len(per_repo)} | with quantum-vulnerable crypto: {qv_repos} "
          f"| total assets: {len(findings)}")
    print(f"Wrote {args.out / 'findings.csv'} and {args.out / 'repo_summary.csv'}")


def write_csv(path, rows, fields):
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def merge(args):
    if not shutil.which("cyclonedx"):
        print("cyclonedx CLI not found; skipping merge (brew install cyclonedx/cyclonedx/cyclonedx-cli)")
        return
    files = [str(f) for f in sorted((args.out / "cboms").glob("*.cbom.json"))]
    if not files:
        return
    target = args.out / "organization.cbom.json"
    subprocess.run(["cyclonedx", "merge", "--input-files", *files, "--output-file", str(target)], check=True)
    print(f"Merged CBOM: {target}")


# ---------------------------------------------------------------- main


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gitlab-url", default=os.environ.get("GITLAB_URL", "https://gitlab.com"))
    ap.add_argument("--group", help="Group path (e.g. 'acme' or 'acme/payments'); default: all your projects")
    ap.add_argument("--out", type=Path, default=Path("cbom-output"))
    ap.add_argument("--workers", type=int, default=2,
                    help="Parallel scans. The scanner may use up to 16 GB RAM each, so keep this low.")
    ap.add_argument("--languages", default="java,python")
    ap.add_argument("--java-require-build", action="store_true",
                    help="Fail Java scans on unbuilt repos (default: scan source only, lower accuracy)")
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--scan-timeout", type=int, default=3600, help="Seconds per repo scan")
    ap.add_argument("--limit", type=int, help="Only scan the first N projects (for a pilot run)")
    ap.add_argument("--only", help="Regex on project path to select projects")
    ap.add_argument("--force", action="store_true", help="Rescan projects that already have a CBOM")
    ap.add_argument("--keep-clones", action="store_true")
    ap.add_argument("--summarize-only", action="store_true", help="Skip scanning; rebuild CSVs from existing CBOMs")
    ap.add_argument("--merge", action="store_true", help="Also merge all CBOMs with cyclonedx CLI")
    args = ap.parse_args()

    (args.out / "cboms").mkdir(parents=True, exist_ok=True)
    args.work_dir = args.out / "_work"  # under the output dir so Docker Desktop can mount it
    args.work_dir.mkdir(exist_ok=True)

    if not args.summarize_only:
        token = os.environ.get("GITLAB_TOKEN")
        if not token:
            sys.exit("Set GITLAB_TOKEN (scopes: read_api, read_repository).")
        projects = list(gitlab_projects(args.gitlab_url, token, args.group))
        if args.only:
            projects = [p for p in projects if re.search(args.only, p["path_with_namespace"])]
        if args.limit:
            projects = projects[: args.limit]
        print(f"Scanning {len(projects)} projects with {args.workers} workers...")

        results = []
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(scan_project, p, args, token) for p in projects]
            for i, fut in enumerate(as_completed(futs), 1):
                name, st, detail = fut.result()
                results.append({"repo": name, "status": st, "detail": detail})
                print(f"[{i}/{len(projects)}] {st:14} {name}" + (f"  ({detail[:120]})" if detail else ""))
        write_csv(args.out / "scan_status.csv", sorted(results, key=lambda r: r["repo"]),
                  ["repo", "status", "detail"])
        errors = sum(r["status"] == "error" for r in results)
        print(f"Done: {len(results) - errors} ok/cached/skipped, {errors} errors (see scan_status.csv)")

    summarize(args)
    if args.merge:
        merge(args)


if __name__ == "__main__":
    main()
