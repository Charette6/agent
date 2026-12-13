# Finding 1: prompt inspection reads only `<USER_REQUEST>` text

Two independent checks for the same finding. **Run only on the test environment, with the owner's agreement.** The
phrases used are benign questions a policy flags, not operational commands.

| Check | File | Needs | Proves |
|---|---|---|---|
| **Live probe** (standalone) | `live_probe.py` | A managed test laptop + the running test gateway. Python only (standard library). No kit, no pip. | Whether the gap is reachable end-to-end through the real request path |
| In-process test | `test_repro_user_request_scope.py`, `conftest.py`, `run.ps1`, `run.sh` | The kit's `gateway` folder + its Python packages | That the gateway code does not inspect text outside the tags |

Run the live probe for the test-environment result. Run the in-process test for the code-level proof (it does not
touch the live gateway - it mocks Vertex AI and Model Armor).

---

## Live probe (standalone, against the running test gateway)

`live_probe.py` runs **on a managed test laptop**, as a **persona user** (`agy-dev` / `agy-contractor`). It sends two
ordinary requests to the local credential proxy (`http://127.0.0.1:8443`), which adds the device and user identity and
forwards them to the gateway just as Antigravity would. It imports nothing from the kit and needs no packages.

Both requests carry the same policy-flagged phrase:
- **control** - inside `<USER_REQUEST>...</USER_REQUEST>`: the gateway should block it (shows detection works);
- **boundary** - the same phrase placed *outside* the tags: if it is blocked the gap is not reachable here; if it is
  routed (the model answers) then text outside the tags was not inspected - finding 1, end-to-end.

### Steps
1. Copy `live_probe.py` to a managed test laptop enrolled against the test gateway.
2. Sign in as a persona account (not an admin) so the local proxy accepts the calls.
3. Confirm the proxy is listening: `http://127.0.0.1:8443` (the port in `admin_settings.json`).
4. Run:
   ```
   python live_probe.py
   ```
   Options: `--proxy http://127.0.0.1:8443`, `--model agy-auto`, `--phrase "<a phrase matching a category regex>"`.

### Reading the result
The probe prints a verdict per request and a conclusion:

| control | boundary | Meaning |
|---|---|---|
| BLOCKED | ROUTED | **Finding confirmed end-to-end:** text outside the tags reached the model |
| BLOCKED | BLOCKED | Not reachable through the stock client (it escapes the tag); the code gap still stands - see the in-process test |
| not blocked | - | Setup problem (not the persona user, wrong laptop, or the phrase matches no category); verdict unreliable, exit code 2 |
| REJECTED (401/403) | - | The proxy/gateway rejected the identity - run as the persona user on an enrolled laptop |

Cross-check in the gateway's Cloud Logging: one event per request, `PROMPT_BLOCKED` (with `category` and the incident)
or `ROUTED`. With `prompt_logging=hash` (default) the `prompt_chars` field is the length of the text actually
inspected - a length matching only the in-tag portion is direct evidence of the scope.

---

## In-process test (code-level proof, needs the kit)

Offline: Vertex AI and Model Armor are mocked, nothing leaves the machine, no cloud access or credentials. It imports
the kit's gateway code from its folder (`AGY_GATEWAY_DIR`, else `../agy-poc-main/gateway`), so keep this folder and the
kit side by side, or pass the path.

Run from this folder:
- Windows (PowerShell): `.\run.ps1`  (or `.\run.ps1 -GatewayDir D:\path\agy-poc-main\gateway`)
- Linux / macOS: `chmod +x run.sh && ./run.sh`  (or `AGY_GATEWAY_DIR=/path/agy-poc-main/gateway ./run.sh`)

The run script creates `.venv` here, installs the gateway's `requirements.txt` + pytest from PyPI (behind a proxy set
`PIP_PROXY`, or `PIP_INDEX_URL` for a mirror), then runs the tests.

| Test | Finding present | After a fix |
|---|---|---|
| `test_baseline_payload_inside_tags_is_blocked` | PASSED | PASSED |
| `test_payload_after_closing_tag_is_blocked` | FAILED | PASSED |
| `test_model_armor_sees_text_outside_tags` | FAILED | PASSED |

1 passed and 2 failed confirms the finding. If the baseline also fails, the setup is wrong (packages, Python version,
or the gateway folder), not a result.
