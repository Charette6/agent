"""Terraform, SIEM, installer and release findings. Mostly read from the code: use a test project for the live effect."""
import re

from common import REPO, block, check, code_lines, need, run, text

SQL = "terraform/modules/siem/sql/"


def tf_all():
    return {p.relative_to(REPO).as_posix(): code_lines(p.read_text(encoding="utf-8")) for p in (REPO / "terraform").rglob("*.tf")}


def default(var):
    m = re.search(r"\n\s*default\s*=\s*(.+)", block("terraform/variables.tf", f'variable "{var}"'))
    need(m, f"no default for {var}")
    return m.group(1).strip().strip('"')


def sql_regex(rule):
    """The regular expression of one detection rule."""
    part = text(SQL + "detections.sql").split(f"'{rule}'")
    need(len(part) == 2, f"{rule} not found")
    return re.compile(re.search(r"REGEXP_CONTAINS\([^\n]*?\n?\s*r'([^']+)'", part[1]).group(1))


@check("I01", "Critical", "CODE", "Model Armor content logging is on when prompt logging is 'hash' or 'none'")
def _():
    m = re.search(r"log_sanitize_operations\s*=\s*(.+)", code_lines(text("terraform/modules/gateway/main.tf")))
    need(m, "log_sanitize_operations not found")
    expr = m.group(1).split("#")[0].strip()
    inv = re.match(r'!contains\(\[([^\]]*)\], var\.prompt_logging\)', expr)
    need(inv or expr in ("true", "false"), f"expression not understood: {expr}")
    on = {v: (f'"{v}"' not in inv.group(1)) if inv else expr == "true" for v in ("none", "hash", "deidentified", "evidence")}
    kept = "modelarmor.googleapis.com/SanitizeOperation" in text("terraform/modules/observability/main.tf")
    return (on["hash"] or on["none"]) and kept, f"content logging: {on}; kept in the security log: {kept}. Confirm on a test project that entries contain the text"


@check("I02", "High", "CODE", "--destroy keeps evidence but destroys its encryption key")
def _():
    keep = re.search(r"grep -E '(\^module[^']+)'", text("install.sh"))
    need(keep, "the keep list in install.sh was not found")
    rx = re.compile(keep.group(1))
    need(rx.search("module.evidence[0].google_storage_bucket.ev[0]"), "control: the evidence bucket is not on the keep list")
    uses = bool(re.search(r"kms_key\s*=\s*module\.security\.kms_key", block("terraform/main.tf", 'module "evidence"')))
    kept = bool(rx.search("module.security.google_kms_crypto_key.key[0]"))
    return uses and not kept, f"evidence uses the main key: {uses}; main key kept: {kept} (evidence mode with an installer-made key)"


@check("I03", "High", "CODE", "Security detections alert nobody")
def _():
    tf = tf_all()
    need("google_bigquery_data_transfer_config" in tf["terraform/modules/siem/main.tf"], "the detection query was not found")
    cfg = block("terraform/modules/siem/main.tf", 'resource "google_bigquery_data_transfer_config" "detections"')
    notify = "email_preferences" in cfg or "notification_pubsub_topic" in cfg
    pol = [s for s in tf.values() if "google_monitoring_alert_policy" in s and re.search(r"tables?/detections|_siem\.detections|condition_sql", s)]
    return not notify and not pol, f"alert policies reading the detections table: {len(pol)}; query failure notice: {notify}"


@check("I04", "Medium", "CODE", "Events that arrive over 20 minutes late are never checked")
def _():
    s = code_lines(text(SQL + "detections.sql"))
    n = len(re.findall(r"INTERVAL 20 MINUTE", s))
    need(n, "the time window was not found")
    late = "receive_timestamp" in s or "ingest" in s.lower()
    return not late, f"fixed 20-minute windows: {n}; uses arrival time: {late}; schedule: {default('siem_detection_schedule')}"


@check("I05", "Medium", "RUN", "Credential detection misses forward slashes and can be switched off by a comment")
def _():
    rx = sql_regex("D9_AGENT_CREDENTIAL_ACCESS")
    need(rx.search("type c:\\users\\a\\.ssh\\id_rsa"), "control: the normal form is not detected")
    fwd = not rx.search("type c:/users/a/.ssh/id_rsa")
    ex = re.search(r"AND NOT REGEXP_CONTAINS\(IFNULL\(command_line, ''\), r'([^']+)'", text(SQL + "detections.sql"))
    need(ex, "the exclusion rule was not found")
    off = bool(re.search(ex.group(1), "type C:\\Users\\a\\.ssh\\id_rsa & rem \\ProgramData\\Antigravity\\hooks\\"))
    return fwd or off, f"forward slashes missed: {fwd}; excluded when the hook path is in a comment: {off}"


@check("I06", "Medium", "RUN", "Tamper detection misreads events for upper-case user names")
def _():
    m = re.search(r"COALESCE\(REGEXP_EXTRACT\(body, r'(\\b\([^']+)'\)", text(SQL + "v_endpoint_events.sql"))
    need(m, "the event pattern was not found")

    def ev(b): return re.search(m.group(1), b).group(1)
    need(ev("user=alice SETTINGS_DRIFT corrected") == "SETTINGS_DRIFT", "control: a normal event is misread")
    got = ev("user=U123456 SETTINGS_DRIFT corrected")
    return got != "SETTINGS_DRIFT", f"event read as: {got}"


@check("I07", "Medium", "CODE", "Process tree is lost after 24 hours and skips the agent itself")
def _():
    s = code_lines(text(SQL + "v_agent_process_tree.sql"))
    a, b = "INTERVAL 24 HOUR" in s, bool(re.search(r"WHERE depth > 0", s))
    return a or b, f"only processes started in the last 24 hours: {a}; the agent's own actions left out: {b}"


@check("I08", "Medium", "CODE", "Tamper alerts miss important changes")
def _():
    s = code_lines(text("terraform/modules/observability/main.tf"))
    need("DeleteSink" in s and "DeleteService" in s, "control: the known tamper alerts were not found")
    want = {"new gateway revision": r"ReplaceService|UpdateService", "project IAM policy change": r"cloudresourcemanager[^\n]*SetIamPolicy|SetIamPolicy[^\n]*cloudresourcemanager", "alert policy deleted": r"DeleteAlertPolicy",
            "log metric deleted": r"DeleteLogMetric", "KMS key destroyed": r"DestroyCryptoKeyVersion"}
    miss = [n for n, rx in want.items() if not re.search(rx, s)]
    return bool(miss), f"no alert for: {', '.join(miss) or 'none'}"


@check("I09", "Medium", "CODE", "Rotating the load-balancer secret does not restart the gateway")
def _():
    s = " ".join(code_lines(text("terraform/modules/gateway/main.tf")).split())
    m = re.search(r'name = "LB_HEADER_SECRET" value_source \{ secret_key_ref \{ secret = \S+ version = (\S+)', s)
    need(m, "LB_HEADER_SECRET was not found")
    once = 'LB_HEADER_SECRET: str = os.environ.get(' in text("gateway/main.py")
    return m.group(1) == '"latest"' and once, f"secret version: {m.group(1)}; read once at start: {once}"


@check("I10", "Medium", "CODE", "Container images are not reproducible")
def _():
    base = {p: re.findall(r"(?m)^FROM (\S+)", text(p)) for p in ("gateway/Dockerfile", "admin/portal/Dockerfile")}
    loose = [i for v in base.values() for i in v if "@sha256:" not in i and "." in i or i.startswith("python:")]
    hashes = "--hash=" in text("gateway/requirements.txt")
    return bool(loose) or not hashes, f"base images without a digest: {loose}; dependency hashes: {hashes}"


@check("I11", "Medium", "CODE", "No tests run automatically")
def _():
    ci = [p for p in (".github/workflows", ".gitlab-ci.yml", ".circleci", "azure-pipelines.yml", "Jenkinsfile") if (REPO / p).exists()]
    need((REPO / "gateway/tests").is_dir(), "tests folder not found")
    n = len(list((REPO / "gateway/tests").glob("test_*.py")))
    return not ci, f"CI configuration: {ci or 'none'}; test files that depend on someone running them: {n}"


@check("I12", "Medium", "CODE", "Bank and fleet certificates share one trust store without an issuer check")
def _():
    tf = code_lines(text("terraform/modules/mtls/main.tf"))
    both = "local.bank_roots" in tf and "fleet_root" in tf
    f = re.search(r"def check_fleet_device\(.*?\n(?=\ndef )", text("gateway/main.py"), re.S)
    need(f, "check_fleet_device was not found")
    issuer = "issuer" in f.group(0)
    return both and not issuer, f"both roots trusted: {both}; issuer checked for fleet devices: {issuer} (only when bank certificates are used)"


@check("I13", "Medium", "CODE", "Failed seat-mode inspections disappear")
def _():
    tf = tf_all()
    need(any('"google_pubsub_topic" "seat_dead"' in s for s in tf.values()), "the dead-letter topic was not found")
    subs = [m for s in tf.values() for m in re.findall(r'resource "google_pubsub_subscription" "[^"]+" \{.*?\n\}', s, re.S) if re.search(r"\n\s*topic\s*=\s*\S*seat_dead", m)]
    return not subs, f"subscriptions that keep failed messages: {len(subs)} (seat mode only)"


@check("I14", "Low", "CODE", "No minimum TLS version set on the load balancer")
def _():
    b = block("terraform/modules/mtls/main.tf", 'resource "google_compute_region_target_https_proxy" "gw"')
    return "ssl_policy" not in b, f"ssl_policy set: {'ssl_policy' in b}"


@check("I15", "Low", "CODE", "Fixed small capacity")
def _():
    b = " ".join(block("terraform/modules/gateway/main.tf", 'resource "google_cloud_run_v2_service" "gw"').split())
    m = re.search(r"max_instance_count = (\S+)", b)
    need(m, "max_instance_count not found")
    return m.group(1).isdigit() and int(m.group(1)) <= 3, f"maximum instances: {m.group(1)}, not configurable"


@check("I16", "Low", "CODE", "Installer puts an access token on a command line")
def _():
    hit = [p for p in ("install.sh", "install/state-bootstrap.sh") if re.search(r'curl [^\n]*Bearer \$\(gcloud auth print-access-token', code_lines(text(p)))]
    return bool(hit), f"in: {', '.join(hit) or 'none'} (visible to other users of that machine)"


@check("I17", "Low", "CODE", "Installer executes its configuration file")
def _():
    a = 'source "$CONF"' in code_lines(text("install.sh"))
    return a, f"install.conf is run as shell code: {a}"


@check("I18", "Low", "CODE", "Evidence is described as retention-locked but is not locked")
def _():
    a = bool(re.search(r"is_locked\s*=\s*false", code_lines(text("terraform/modules/evidence/main.tf"))))
    b = "retention-locked" in block("terraform/variables.tf", 'variable "prompt_logging"')
    return a and b, f"locked: {not a}; described as locked: {b}"


if __name__ == "__main__":
    run("Terraform, SIEM, installer")
