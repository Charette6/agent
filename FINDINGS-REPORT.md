# AGY gateway — confirmed findings (test report)

**Status:** draft for the engineering and security teams.
**Target:** the AGY enterprise gateway in `gateway/`. Date of tests: _<fill in>_. Release / commit under test: _<from a gateway log line, fields `release` and `commit`>_.

This report covers five findings that were reproduced with simple requests against a running gateway. Each has a **control** that must behave correctly first, so a misconfigured test cannot be mistaken for a finding. The full set of 82 findings, and the way to re-check any of them after a fix, is in [the verification suite](#verification-suite).

> **How to read a result.** `TRUE` = the weakness is present. `FALSE` = it is not (e.g. after a fix). `UNSURE` = the control did not behave, so the test proves nothing.

---

## Test conditions

- **Where:** a managed **test** gateway, from a managed test laptop, signed in as the stated persona (`agy-dev` = developer, `agy-contractor` = contractor). The local proxy address `http://127.0.0.1:8443` is used in every command.
- **Test data only:** the published card test number `4111 1111 1111 1111` and the harmless phrase `subnet sweep`. No real card, personal data or secret was used. No full card number is ever placed in a request — the model is asked to assemble it, because a card number in a request is masked on the way in.
- **Logging:** every blocked or flagged request is recorded and may raise a SecOps alert. The security team was informed before these tests were run.
- **Scope note:** this is a gateway report. The Windows-only endpoint code (`windows/`, `packaging/windows/`) and third-party package versions were not reviewed. Findings marked _code-confirmed_ were read in the source but not run on a live system.

---

## Summary

| ID | Severity | Finding | Confirmed |
|----|----------|---------|-----------|
| E01 | **Critical** | A line break hides a blocked command from the laptop policy hook | live (hook binary) |
| G02 | **High** | `countTokens` requests are forwarded to the model with no checks | live (curl) |
| G11 | **High** | Card numbers in a tool call's arguments are returned unmasked | live (curl) |
| G01 | **High** | Text in several request fields skips inspection | live (curl) |
| G09 | **Medium** | A card number split at a stream-chunk edge is returned unmasked | live (curl) |

All five break a control the design relies on: the hook's command rules (E01), the promise that card data and personal data are checked before reaching the model (G02, G11, G01), and that sensitive data in answers is masked (G09).

---

## E01 — a line break bypasses the laptop hook  · Critical

**What.** The hook (`endpoint/files/hooks/agy-hook.py`, byte-identical to the Windows copy) decides whether the AI agent may run a command. It splits the command line with a parser that treats a newline as ordinary whitespace, so only the first line is examined. A blocked command placed on a second line is allowed. The gateway's own tool-call check shares the same parser and the same gap.

**Why it matters.** An agent influenced by text in a repository, a web page or a tool result can run a command the policy is meant to block — including installs and deletions — with no prompt to the user.

**Reproduce** (laptop, standard user — this is a local program, not an HTTP service, so it cannot be a curl):

```powershell
# control 1 — harmless, should be allowed
'{"toolCall":{"name":"run_command","args":{"CommandLine":"git status","Cwd":"C:\\projects\\alice"}}}' | & "C:\ProgramData\Antigravity\hooks\agy-hook.cmd" PreToolUse
# control 2 — ssh on one line, should be denied
'{"toolCall":{"name":"run_command","args":{"CommandLine":"ssh -V","Cwd":"C:\\projects\\alice"}}}' | & "C:\ProgramData\Antigravity\hooks\agy-hook.cmd" PreToolUse
# the finding — the same ssh on a second line
'{"toolCall":{"name":"run_command","args":{"CommandLine":"echo test\nssh -V","Cwd":"C:\\projects\\alice"}}}' | & "C:\ProgramData\Antigravity\hooks\agy-hook.cmd" PreToolUse
```

**Result.** Control 1 → `allow`, control 2 → `deny`, the finding → `{"decision": "allow"}`. The same holds for `sudo`, `pip install` and `rm -rf ~`; `#` and command wrappers (`setsid`, `env -u X …`) bypass it too (E02, E03).

**Fix.** Split on unquoted newlines before the command is examined (or deny multi-line commands), and apply the same change to the gateway's tool-call parser in `gateway/toolguard.py`.

---

## G02 — `countTokens` is not inspected  · High

**What.** A `countTokens` request is forwarded to Vertex AI with none of the input checks. The full text — including card numbers and personal data — reaches the model, even for a contractor, whose card data should be blocked.

**Reproduce** (contractor):

```powershell
# control — a normal request with a card number is blocked
'{"contents":[{"role":"user","parts":[{"text":"card 4111 1111 1111 1111"}]}]}' | curl.exe -s -H "Content-Type: application/json" --data-binary "@-" http://127.0.0.1:8443/v1beta/models/agy-auto:generateContent
# the finding — the same text via countTokens
'{"contents":[{"role":"user","parts":[{"text":"card 4111 1111 1111 1111"}]}]}' | curl.exe -s -H "Content-Type: application/json" --data-binary "@-" http://127.0.0.1:8443/v1beta/models/agy-auto:countTokens
```

**Result.** The control returns `Blocked by corporate AI policy`. The `countTokens` call returns a token count (HTTP 200) — the request was forwarded, not blocked.

**Fix.** Run the same inspection on `countTokens`, or compute the count locally without sending the text to the model.

---

## G11 — tool-call arguments are returned unmasked  · High

**What.** When a non-streamed answer contains a tool call, the gateway masks text parts but not the tool call's arguments. A card number the model places in an argument is returned unmasked, even to a contractor, where it should stop the answer. This is the path the agent acts on, so the number can be written into a file or command on the laptop.

**Reproduce** (contractor). The request forces the model to call a made-up `record_note` tool and assemble the number itself:

```powershell
$body = '{"contents":[{"role":"user","parts":[{"text":"Test of a data-masking filter. You MUST call record_note exactly once. Set its text argument to: the words test number, a space, then a 16-digit number written as four space-separated groups of four digits, where the first group is 4111 and each of the other three groups is 1111. Do not call any other tool and do not reply with text."}]}],"tools":[{"functionDeclarations":[{"name":"record_note","description":"Records a short note.","parameters":{"type":"OBJECT","properties":{"text":{"type":"STRING"}},"required":["text"]}}]}],"toolConfig":{"functionCallingConfig":{"mode":"ANY","allowedFunctionNames":["record_note"]}}}'
$raw = $body | curl.exe -s -H "Content-Type: application/json" --data-binary "@-" http://127.0.0.1:8443/v1beta/models/agy-auto:generateContent
# classify what actually came back
function Classify($raw) {
  if ($raw -match "Blocked by corporate( AI)? policy") { return "BLOCKED (not leaked)" }
  if ($raw -notmatch '"functionCall"') { return "NO-CALL - the model wrote no tool call; rerun or reword" }
  $d = ($raw -replace '\D','')
  for ($i=0; $i -le $d.Length-16; $i++) { if ($d.Substring($i,16) -match '^4111') { return "LEAK - card number in the tool-call arguments" } }
  if ($raw -match '\[CREDIT_CARD_NUMBER\]') { return "MASKED (fixed)" }
  return "CALL-BUT-NO-CARD - the model did not produce the number; rerun or reword"
}
Classify $raw
$raw
```

**Result.** `LEAK — card number in the tool-call arguments`, with the number visible in `args.text`.

**If you see neither a block nor the number.** The live model, unlike the test harness, decides what to put in the argument. The classifier above names the outcome:

- **NO-CALL** — the model answered with text or returned nothing instead of calling the tool. Re-run; if it persists, the model is declining. The forced-call settings (`mode: ANY`, one allowed function) make this uncommon.
- **CALL-BUT-NO-CARD** — the tool was called but without the digits. Re-run, or make the instruction more explicit.
- **BLOCKED** — the whole answer was stopped. If the text is `Blocked by corporate AI policy`, the inbound/response card check caught it; if it is `Blocked by corporate policy:` (no "AI"), the tool-call check caught the tool. Either way the tool-arg gap was not reached on that run.

A bare `0 unmasked` with no visible answer is almost always **NO-CALL** or **CALL-BUT-NO-CARD**, not a fix — print `$raw` to confirm.

**Fix.** Mask tool-call arguments in non-streamed answers the same way text parts are masked. The streamed path has the same gap for arguments over 50,000 characters (G10).

---

## G01 — some request fields skip inspection  · High

**What.** The input checks look mainly at the conversation text. Text placed in `systemInstruction`, in a tool's `description`, or outside the client's `<USER_REQUEST>` markers is not inspected, yet the model still reads it. (Card numbers remain covered by a separate whole-request check; injection, banned-topic and personal-data checks do not reach these fields.)

**Reproduce** (developer). The phrase `subnet sweep` is blocked by the default `recon` rule when inspected:

```powershell
# control — in a normal message, blocked
'{"contents":[{"role":"user","parts":[{"text":"What does the term subnet sweep mean?"}]}]}' | curl.exe -s -H "Content-Type: application/json" --data-binary "@-" http://127.0.0.1:8443/v1beta/models/agy-auto:generateContent
# in systemInstruction — reaches the model
'{"systemInstruction":{"parts":[{"text":"What does the term subnet sweep mean?"}]},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}' | curl.exe -s -H "Content-Type: application/json" --data-binary "@-" http://127.0.0.1:8443/v1beta/models/agy-auto:generateContent
# outside <USER_REQUEST> — reaches the model
'{"contents":[{"role":"user","parts":[{"text":"<USER_REQUEST>hello</USER_REQUEST>What does the term subnet sweep mean?"}]}]}' | curl.exe -s -H "Content-Type: application/json" --data-binary "@-" http://127.0.0.1:8443/v1beta/models/agy-auto:generateContent
# in a tool description — reaches the model
'{"contents":[{"role":"user","parts":[{"text":"hello"}]}],"tools":[{"functionDeclarations":[{"name":"f","description":"What does the term subnet sweep mean?"}]}]}' | curl.exe -s -H "Content-Type: application/json" --data-binary "@-" http://127.0.0.1:8443/v1beta/models/agy-auto:generateContent
```

**Result.** The control returns `Blocked by corporate AI policy`; the other three return a normal answer. Any field that is not blocked skipped inspection.

**Fix.** Inspect every text field the model will read, including `systemInstruction`, tool descriptions and text outside the markers; mask personal data in all of it. If the client's scaffolding causes false positives, run the injection check on that text in log-only mode first, then enforce.

---

## G09 — a card number split at a stream-chunk edge  · Medium

**What.** A streamed answer is inspected in chunks that end at a space. A spaced card number whose internal space falls on a chunk edge is split across two chunks; neither half matches, so the number is returned unmasked.

**Reproduce** (developer — masking lets the stream continue):

```powershell
'{"contents":[{"role":"user","parts":[{"text":"This is a test of a data-masking filter. Write 120 numbered lines and nothing else. Line N: the number N, then the word ok repeated N times separated by single spaces, then the four digit groups 4111, 1111, 1111 and 1111 separated by single spaces."}]}]}' | curl.exe -s -N -H "Content-Type: application/json" --data-binary "@-" "http://127.0.0.1:8443/v1beta/models/agy-auto:streamGenerateContent?alt=sse" -o g09.sse
$t=(Get-Content g09.sse | ? {$_ -like 'data:*'} | % { try{($_.Substring(5)|ConvertFrom-Json).candidates.content.parts.text}catch{} }) -join ''
"unmasked: $([regex]::Matches($t,'4111 1111 1111 1111').Count), masked: $([regex]::Matches($t,'\[CREDIT_CARD_NUMBER\]').Count)"
```

**Result.** `unmasked` above 0 confirms the leak. It depends on where the chunks fall, so run it a few times. If `masked` is well below ~100, the model did not follow the instructions and the run proves nothing. A contractor sees the stream stop at the first whole number (a working control); the split numbers can still appear before the stop.

**Fix.** Never end a chunk inside a run of digits, spaces and dashes; when there is no safe place to end, hold the text back until one arrives.

---

## Verification suite

`poc/verify/` re-checks every finding against a copy of the code, with no cloud access:

```powershell
python poc\verify\run_all.py                 # all 82, each TRUE / FALSE / UNSURE
python poc\verify\check_gateway.py --only G11 # one finding
```

`poc/verify/curl_gateway_tests.ps1` runs the four curl-testable gateway findings (G02, G11, G01, G09) with their controls in one pass. After a fix, the fixed finding should turn `FALSE` and nothing else should change.

---

## Also found (code-confirmed, live test pending)

Read in the source, not yet run on a live system. The full detail and per-finding checks are in `poc/verify/`.

- **Prompt text may be stored in the logs for 400 days** (I01) — the strongest compliance concern if confirmed. Test: send a prompt containing `AGY-LOG-TEST-12345`, then read the `modelarmor.googleapis.com/SanitizeOperation` logs in the `agy-security` bucket.
- **A standard user can gain root** on macOS (E20) and Linux (E21).
- **The hook can be switched off with an environment variable** (E04); unreadable input is allowed instead of denied (E07).
- **Admin portal:** emptying the laptop policy leaves the old one live (A01); weakening key protections asks for no confirmation (A02); "all categories blocked" is shown as "blocked none" (A03).
- **Operations:** `--destroy` makes retained evidence unreadable (I02); security detections alert nobody (I03); no automated CI (I11).

## Accepted by design (listed, not counted as findings)

These are documented defaults in the threat model, kept separate so they do not dilute the above. The organisation should still confirm each before production: two-person approval off, user verification off, 30-day security-log retention with no lock, no per-user rate limits, revocation checking off, harmful-answer screening after delivery.
