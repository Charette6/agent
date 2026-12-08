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
- **Coverage:** CBOMkit sees code using JCA, BouncyCastle and pyca/cryptography. It does not cover config files, committed keys/certs, or crypto inside third-party binaries. Add secret detection and an SBOM for those.
