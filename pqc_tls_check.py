#!/usr/bin/env python3
"""
Check whether a website / domain / IP supports post-quantum (PQC) TLS key exchange,
and whether older (quantum-vulnerable or legacy) methods are still enabled.

Each check is a real TLS handshake made with `openssl s_client` offering exactly one
option, so the result shows what the server accepts, not only what it prefers.

Requires OpenSSL 3.5+ (macOS: brew install openssl@3). Python stdlib only.

Examples:
  python3 pqc_tls_check.py cloudflare.com
  python3 pqc_tls_check.py https://example.com/login 10.0.0.5:8443 [2001:db8::1]
  python3 pqc_tls_check.py --json bank.example.com > result.json

Exit code: 0 = every target supports PQC, 1 = at least one does not, 2 = error/unreachable.
"""
import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

# (OpenSSL group name, friendly description)
PQC_GROUPS = [
    ("X25519MLKEM768", "hybrid X25519 + ML-KEM-768 (what browsers use)"),
    ("SecP256r1MLKEM768", "hybrid P-256 + ML-KEM-768"),
    ("SecP384r1MLKEM1024", "hybrid P-384 + ML-KEM-1024"),
    ("MLKEM768", "pure ML-KEM-768"),
    ("MLKEM1024", "pure ML-KEM-1024"),
    ("MLKEM512", "pure ML-KEM-512"),
]
CLASSICAL_GROUPS = [
    ("x25519", "X25519 (ECDH)"),
    ("secp256r1", "P-256 (ECDH)"),
    ("secp384r1", "P-384 (ECDH)"),
    ("secp521r1", "P-521 (ECDH)"),
    ("x448", "X448 (ECDH)"),
    ("ffdhe2048", "finite-field DH 2048"),
]
PROTOCOLS = [("tls1_3", "TLS 1.3"), ("tls1_2", "TLS 1.2"), ("tls1_1", "TLS 1.1"), ("tls1", "TLS 1.0")]
BROWSER_LIKE_OFFER = "X25519MLKEM768:x25519:secp256r1:secp384r1"

UNREACHABLE = re.compile(
    r"connect:errno|Connection refused|getaddrinfo|nodename nor servname|Name or service not known|"
    r"No route to host|timed out|BIO_connect|BIO_lookup|"
    # Windows (Winsock) wording / error codes: 10060 timeout, 10061 refused, 10065 no route, 11001 no host
    r"No such host is known|actively refused|connection attempt failed|errno=1006[015]|11001",
    re.I)

# ---------------------------------------------------------------- openssl helpers


def find_openssl(explicit=None):
    candidates = [explicit, os.environ.get("OPENSSL"), shutil.which("openssl")]
    if os.name == "nt":
        pf = [os.environ.get(v) for v in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")]
        for base in filter(None, pf):
            candidates += [
                os.path.join(base, "OpenSSL-Win64", "bin", "openssl.exe"),   # Shining Light installer
                os.path.join(base, "OpenSSL", "bin", "openssl.exe"),
                os.path.join(base, "Git", "usr", "bin", "openssl.exe"),      # Git for Windows
                os.path.join(base, "Git", "mingw64", "bin", "openssl.exe"),
            ]
        candidates += [r"C:\msys64\ucrt64\bin\openssl.exe", r"C:\msys64\mingw64\bin\openssl.exe"]
    else:
        candidates += ["/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"]
    found_old = []
    for c in dict.fromkeys(filter(None, candidates)):  # dedupe, keep order
        if not os.path.isfile(c):
            continue
        try:
            v = subprocess.run([c, "version"], capture_output=True, text=True, timeout=10).stdout
        except OSError:
            continue
        m = re.match(r"OpenSSL (\d+)\.(\d+)", v)
        if m and (int(m[1]), int(m[2])) >= (3, 5):
            return c, v.strip()
        found_old.append(f"{c} ({v.strip() or 'unknown version'})")
    hint = ("Windows: winget install ShiningLight.OpenSSL.Light  (or download Win64 OpenSSL 3.5+ "
            "from slproweb.com), then reopen the terminal or pass --openssl "
            r'"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"'
            if os.name == "nt" else "macOS: brew install openssl@3; Linux: use a distro with OpenSSL 3.5+")
    old = ("\nFound but too old (LibreSSL or OpenSSL < 3.5): " + "; ".join(found_old)) if found_old else ""
    sys.exit(f"Need OpenSSL 3.5+ with ML-KEM support.{old}\n{hint}")


def handshake(openssl, target, extra, timeout):
    """Run one handshake. Returns dict(ok, protocol, group, cipher, sig, verify, error)."""
    cmd = [openssl, "s_client", "-connect", target["connect"], "-brief"]
    if target["sni"]:
        cmd += ["-servername", target["sni"]]
    cmd += extra
    try:
        p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout"}

    def field(pattern):
        m = re.search(pattern, out)
        return m.group(1).strip() if m else None

    protocol = field(r"Protocol version:\s*(\S+)")
    ok = p.returncode == 0 and protocol is not None
    res = {"ok": ok}
    if ok:
        res.update(
            protocol=protocol,
            cipher=field(r"Ciphersuite:\s*(\S+)"),
            group=field(r"Negotiated TLS1\.3 group:\s*(\S+)") or field(r"(?:Peer|Server) Temp Key:\s*([^,\n]+)"),
            sig=field(r"Signature type:\s*(\S+)"),
            verify=field(r"Verification(?: error)?:\s*(.+)"),
        )
    else:
        res["error"] = "unreachable" if UNREACHABLE.search(out) else "rejected"
    return res


# ---------------------------------------------------------------- target parsing


def parse_target(raw, default_port, sni_override=None):
    s = raw.strip()
    if "://" not in s:
        s = "tls://" + s
    u = urllib.parse.urlsplit(s)
    host = u.hostname
    if not host:
        raise ValueError(f"cannot parse target: {raw}")
    port = u.port or default_port or 443
    try:
        ip = ipaddress.ip_address(host)
        connect = f"[{host}]:{port}" if ip.version == 6 else f"{host}:{port}"
        sni = sni_override  # no SNI for bare IPs unless given
    except ValueError:
        connect = f"{host}:{port}"
        sni = sni_override or host
    return {"input": raw, "host": host, "port": port, "connect": connect, "sni": sni}


# ---------------------------------------------------------------- checks


def check_target(openssl, target, timeout, workers):
    jobs = {}
    for g, _ in PQC_GROUPS + CLASSICAL_GROUPS:
        jobs[("group", g)] = ["-tls1_3", "-groups", g]
    for flag, _ in PROTOCOLS:
        # SECLEVEL=0 so our client does not refuse old protocols/ciphers itself
        jobs[("proto", flag)] = [f"-{flag}"] + ([] if flag == "tls1_3" else ["-cipher", "ALL:@SECLEVEL=0"])
    jobs[("static_rsa", "tls1_2")] = ["-tls1_2", "-cipher", "kRSA:@SECLEVEL=0"]
    jobs[("default", "browser")] = ["-groups", BROWSER_LIKE_OFFER]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {k: pool.submit(handshake, openssl, target, v, timeout) for k, v in jobs.items()}
        r = {k: f.result() for k, f in futs.items()}

    reachable = any(v["ok"] for v in r.values()) or not all(v.get("error") == "unreachable" for v in r.values())
    pqc = [g for g, _ in PQC_GROUPS if r[("group", g)]["ok"]]
    classical = [g for g, _ in CLASSICAL_GROUPS if r[("group", g)]["ok"]]
    protos = {name: r[("proto", flag)]["ok"] for flag, name in PROTOCOLS}
    default = r[("default", "browser")]
    sig = next((v.get("sig") for v in r.values() if v.get("sig")), None)
    verify = next((v.get("verify") for v in r.values() if v.get("verify")), None)

    return {
        "target": target["input"],
        "connect": target["connect"],
        "sni": target["sni"],
        "reachable": reachable,
        "pqc_supported": bool(pqc),
        "pqc_groups_accepted": pqc,
        "default_negotiation": {k: default.get(k) for k in ("protocol", "group", "cipher")} if default["ok"] else None,
        "classical_groups_accepted": classical,
        "protocols": protos,
        "static_rsa_key_exchange": r[("static_rsa", "tls1_2")]["ok"],
        "certificate_signature": sig,
        "certificate_verification": verify,
    }


# ---------------------------------------------------------------- reporting

def _enable_windows_ansi():
    """Turn on ANSI colour handling in the classic Windows console (Windows Terminal has it already)."""
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        return bool(k32.SetConsoleMode(h, mode.value | 0x0004))  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        return False


def _can_print(s):
    try:
        s.encode(sys.stdout.encoding or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if USE_COLOR and os.name == "nt":
    USE_COLOR = _enable_windows_ansi()
# Fall back to ASCII marks when output goes to a cp1252 file/pipe (common on Windows)
UNICODE = _can_print("✔✘·")


def c(text, color):
    codes = {"green": "32", "red": "31", "yellow": "33", "bold": "1", "dim": "2"}
    return f"\033[{codes[color]}m{text}\033[0m" if USE_COLOR else text


if UNICODE:
    OK, BAD, WARN, INFO = c("✔", "green"), c("✘", "red"), c("!", "yellow"), c("·", "dim")
else:
    OK, BAD, WARN, INFO = c("[OK]", "green"), c("[X] ", "red"), c("[!] ", "yellow"), c("[-] ", "dim")


def print_report(res):
    print(c(f"\n=== {res['target']}  ({res['connect']}" + (f", SNI {res['sni']})" if res["sni"] else ", no SNI)"), "bold"))
    if not res["reachable"]:
        print(f"  {BAD} Could not connect (DNS, firewall, or no TLS on this port)")
        return

    # Headline verdict
    if res["pqc_supported"]:
        print(f"  {c('PQC: SUPPORTED', 'green')}")
    else:
        print(f"  {c('PQC: NOT SUPPORTED', 'red')}  (traffic is exposed to harvest-now-decrypt-later)")

    d = res["default_negotiation"]
    if d:
        pq_default = d["group"] in dict(PQC_GROUPS)
        mark = OK if pq_default else BAD
        print(f"  {mark} Browser-like client gets: {d['protocol']}, key exchange {d['group']}"
              + ("" if pq_default else "  (classical)"))

    print(c("\n  Post-quantum key exchange (TLS 1.3)", "bold"))
    for g, desc in PQC_GROUPS:
        acc = g in res["pqc_groups_accepted"]
        print(f"    {OK if acc else INFO} {g:<20} {desc:<48} {'accepted' if acc else 'not offered'}")

    print(c("\n  Classical key exchange (quantum-vulnerable)", "bold"))
    for g, desc in CLASSICAL_GROUPS:
        acc = g in res["classical_groups_accepted"]
        print(f"    {WARN if acc else OK} {g:<20} {desc:<48} {'ENABLED' if acc else 'disabled'}")

    print(c("\n  Protocol versions", "bold"))
    p = res["protocols"]
    for name in ("TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"):
        on = p[name]
        if name == "TLS 1.3":
            mark, note = (OK, "enabled") if on else (BAD, "DISABLED: PQC requires TLS 1.3")
        elif name == "TLS 1.2":
            mark, note = (WARN, "ENABLED (classical key exchange only, no PQC possible)") if on else (OK, "disabled")
        else:
            mark, note = (BAD, "ENABLED (deprecated, insecure)") if on else (OK, "disabled")
        print(f"    {mark} {name:<9} {note}")
    rsa = res["static_rsa_key_exchange"]
    print(f"    {BAD if rsa else OK} Static RSA key exchange (no forward secrecy): {'ENABLED' if rsa else 'disabled'}")

    print(c("\n  Certificate", "bold"))
    if res["certificate_signature"]:
        print(f"    {WARN} Signature: {res['certificate_signature']} (quantum-vulnerable; expected: "
              "PQC certificates are not yet supported by browsers/CAs)")
    if res["certificate_verification"]:
        v = res["certificate_verification"]
        print(f"    {OK if v == 'OK' else WARN} Chain verification: {v}")

    # Summary
    print(c("\n  Summary", "bold"))
    older = []
    if res["classical_groups_accepted"]:
        older.append("classical key exchange (" + ", ".join(res["classical_groups_accepted"]) + ")")
    for name in ("TLS 1.2", "TLS 1.1", "TLS 1.0"):
        if p[name]:
            older.append(name)
    if rsa:
        older.append("static RSA")
    if older:
        print(f"    Older methods still enabled: {', '.join(older)}")
        if res["pqc_supported"]:
            print("    This is normal during migration (older clients need a fallback). The risk is clients "
                  "that cannot do PQC, plus downgrade if TLS 1.0/1.1 or static RSA are on.")
    else:
        print("    Only PQC key exchange is accepted: older methods are disabled.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+", help="domain, URL, IP, host:port or [IPv6]:port")
    ap.add_argument("--port", type=int, help="Port when the target has none (default 443)")
    ap.add_argument("--sni", help="Override the SNI name (useful when scanning an IP behind a vhost)")
    ap.add_argument("--timeout", type=int, default=10, help="Seconds per handshake (default 10)")
    ap.add_argument("--workers", type=int, default=6, help="Parallel handshakes per target (default 6)")
    ap.add_argument("--openssl", help="Path to an OpenSSL 3.5+ binary")
    ap.add_argument("--json", action="store_true", help="Print JSON instead of a report")
    args = ap.parse_args()

    openssl, version = find_openssl(args.openssl)
    results = []
    for raw in args.targets:
        try:
            t = parse_target(raw, args.port, args.sni)
        except ValueError as e:
            results.append({"target": raw, "reachable": False, "error": str(e), "pqc_supported": False})
            continue
        res = check_target(openssl, t, args.timeout, args.workers)
        results.append(res)
        if not args.json:
            print_report(res)

    if args.json:
        print(json.dumps({"openssl": version, "results": results}, indent=2))
    else:
        print(c(f"\n(using {version})", "dim"))

    if any(not r.get("reachable") for r in results):
        sys.exit(2)
    sys.exit(0 if all(r["pqc_supported"] for r in results) else 1)


if __name__ == "__main__":
    main()
