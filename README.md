# GitLab CBOM scanner

Builds a CBOM for every GitLab project with [CBOMkit](https://github.com/cbomkit/cbomkit-action) (Java, Python), then flags quantum-vulnerable crypto.

## Requirements
Python 3.9+, git 2.31+, Docker. Optional: `cyclonedx` CLI for `--merge`.

A GitLab token with `read_api` + `read_repository` scopes.

## Run
```bash
export GITLAB_URL=https://gitlab.yourcompany.com
export GITLAB_TOKEN=...            # never pass it as a flag
docker pull ghcr.io/cbomkit/cbomkit-action:edge

# 1. Pilot on 5 repos first
python3 cbom_scan.py --group yourgroup --limit 5

# 2. Full run (resumable: repos with a CBOM are skipped unless --force)
python3 cbom_scan.py --group yourgroup --workers 2 --merge
```

## Output (`cbom-output/`)
| File | What |
|---|---|
| `cboms/<group>__<repo>.cbom.json` | CycloneDX 1.6 CBOM per repo |
| `repo_summary.csv` | One row per repo, sorted by quantum-vulnerable count |
| `findings.csv` | Every crypto asset with classification and file:line |
| `scan_status.csv` | ok / cached / skipped-empty / error per repo |
| `organization.cbom.json` | Merged CBOM (with `--merge`) |

Classifications: `quantum-vulnerable` (RSA, ECC, DH, Ed25519...), `weak-classical` (MD5, SHA-1, DES, RC4...), `pqc` (ML-KEM, ML-DSA...), `review` (unrecognized asymmetric), `ok` (symmetric/hash).

## Notes
- **Java accuracy:** by default repos are scanned from source only (`CBOMKIT_JAVA_REQUIRE_BUILD=false`). For critical repos, build them first (`mvn -B package -DskipTests`) and scan with `--java-require-build --keep-clones` for better precision.
- **Memory:** the scanner JVM can use up to 16 GB. Keep `--workers` low and give Docker enough RAM.
- **Coverage (CBOM):** CBOMkit sees code using JCA, BouncyCastle and pyca/cryptography. It does not cover config files, committed keys/certs, or crypto inside third-party binaries. Add secret detection and an SBOM for those.

---

# PQC TLS checker (`pqc_tls_check.py`)

Checks whether a website, domain or IP supports post-quantum TLS key exchange, and which older methods are still enabled. It makes real handshakes with `openssl s_client`, offering one option at a time.

Requires **OpenSSL 3.5+** and Python 3.9+ (stdlib only). Works on Windows, macOS and Linux.

**Windows setup**
1. Install Python from python.org or the Microsoft Store.
2. Install OpenSSL 3.5+: `winget install ShiningLight.OpenSSL.Light`, or the "Win64 OpenSSL Light" installer from slproweb.com.
3. Run with `python` (or `py`) instead of `python3`:
   `python pqc_tls_check.py yourbank.com`

The script finds OpenSSL in `C:\Program Files\OpenSSL-Win64`, Git for Windows or MSYS2 automatically. Otherwise pass `--openssl "C:\path\to\openssl.exe"` or set the `OPENSSL` environment variable. If the only OpenSSL it finds is older than 3.5 (some Git for Windows versions), it tells you so.

**macOS:** `brew install openssl@3`. **Linux:** a distro shipping OpenSSL 3.5+.

```bash
python3 pqc_tls_check.py cloudflare.com
python3 pqc_tls_check.py https://example.com/login 10.0.0.5:8443 "[2001:db8::1]"
python3 pqc_tls_check.py 10.0.0.5 --sni www.yourbank.com      # IP behind a virtual host
python3 pqc_tls_check.py --json host1 host2 > pqc.json
```

It reports:
- **PQC support:** each ML-KEM group (hybrid and pure), plus what a browser-like client actually negotiates.
- **Classical key exchange:** X25519, P-256/384/521, X448 and FFDHE, each marked enabled or disabled.
- **Protocols:** TLS 1.3/1.2/1.1/1.0, plus static RSA key exchange (no forward secrecy).
- **Certificate:** signature algorithm and chain verification.

Exit codes: `0` all targets support PQC, `1` at least one does not, `2` unreachable. This makes it usable in CI or cron jobs.

Note: only the TLS **key exchange** can be PQC today. Certificates are still RSA/ECDSA everywhere.
