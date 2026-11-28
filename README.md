# LazySeeker

**The security-lazy OWASP diff reviewer.** Think like the laziest senior dev:
the best code is the code you never wrote — but never cut the validation.

LazySeeker is an upgrade of the concept behind **ponytail** by
[DietrichGebert](https://github.com/DietrichGebert/ponytail) (MIT, 200,677 stars),
an agent skill that makes an AI think like the laziest senior developer using a
minimal-code ladder. ponytail has no security-first mode and no dedicated
security review. LazySeeker adds both: the same minimal-code ladder **plus a
security gate that never cuts validation**, and a Python CLI that reviews a
repository diff for OWASP Top 10 issues in plain English.

> AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

## Install

Just Python 3 — no third-party dependencies, standard library only.

```bash
git clone https://github.com/CyberBoy50/LazySeeker.git
cd LazySeeker
python3 lazyseeker.py --help
```

## Usage

### `ladder` — apply the minimal-code ladder to a file

```bash
python3 lazyseeker.py ladder myfile.py
```

Prints the first rung that holds:

1. Does it need to exist?
2. Already in the codebase?
3. Does the standard library do it?
4. Does an installed dependency do it?
5. Can it be one line?
6. Minimum that works

Then prints the **security gate** verdict: validation must never be cut.
If the file handles external input without validation, the gate warns.

### `review` — review a unified diff for OWASP Top 10 issues

```bash
python3 lazyseeker.py review changes.diff
cat changes.diff | python3 lazyseeker.py review -
python3 lazyseeker.py review changes.diff --tests
```

Each finding shows `file:line`, severity (High/Medium/Low), what is wrong in
plain English, and a fix hint. Exit code is `1` when findings are present,
`0` when the diff is clean, `2` on error.

With `--tests`, LazySeeker also checks the before/after test coverage: for
each changed logic file it reports whether a test file was also changed or
added, and warns when logic changed with no test change.

### `audit` — review a whole directory tree

```bash
python3 lazyseeker.py audit ./my-project
```

Scans every source file under the directory and prints a summary count by
severity.

## Detectors

| ID | Issue | OWASP | Severity |
|----|-------|-------|----------|
| SQLI | String-concatenated SQL queries | A03 Injection | High |
| XSS | Unescaped output into HTML | A03 Injection | High |
| SECRET | Hardcoded API keys / passwords / tokens | A07 Auth Failures | High |
| PATH | Path traversal from user input | A01 Broken Access Control | High |
| DESER | Insecure deserialization (pickle, unsafe yaml) | A08 Integrity Failures | High |
| CRYPTO | Weak crypto (MD5 / SHA-1 / DES) | A02 Cryptographic Failures | Medium |
| SSRF | Unvalidated URL fetch | A10 SSRF | High |
| CMDI | Command injection (shell=True, os.system) | A03 Injection | High |
| NOAUTH | New endpoint without an auth check | A01 Broken Access Control | High |

## Examples

Reviewing the included vulnerable sample:

```bash
$ python3 lazyseeker.py review samples/vulnerable.diff
LazySeeker review — samples/vulnerable.diff
Files changed: 1
Findings: 16

app.py:10 [High] Possible SQL injection (OWASP A03:2021 Injection)
  SQLI
  What is wrong: A database query is built by gluing user-controlled text
  straight into the SQL string. ...
  Fix: Use parameterised queries / placeholders ...

app.py:8 [High] Hardcoded secret (OWASP A07:2021 ...)
  ...
```

Reviewing the clean sample returns zero findings:

```bash
$ python3 lazyseeker.py review samples/clean.diff
Findings: 0 — no OWASP issues found in the added lines.
```

## Comparison with ponytail

| | ponytail | LazySeeker |
|---|---|---|
| Minimal-code ladder | Yes (agent skill) | Yes (built-in CLI) |
| Security-first mode | No | Yes — security gate on every ladder run |
| OWASP Top 10 diff review | No | Yes — 9 detectors, plain English |
| Test-change check | No | Yes (`review --tests`) |
| Whole-repo audit | No | Yes (`audit`) |
| Standalone Python CLI | No | Yes — stdlib only |

## What is new in LazySeeker

- A **security gate** on the minimal-code ladder: validation is never a
  candidate for removal, and unvalidated input is flagged, not skipped.
- A **Python CLI** (`ladder`, `review`, `audit`) that works without any AI
  agent or API key.
- **9 regex-based OWASP Top 10 detectors** with plain-English explanations a
  beginner can understand, plus a fix hint for every finding.
- A **before/after test check** (`review --tests`) that warns when logic
  changes with no test change.
- A whole-directory **audit** mode with severity summary counts.

## Samples

- `samples/vulnerable.diff` — several findings (SQLi, XSS, secrets, path
  traversal, pickle, MD5, SSRF, command injection, missing auth).
- `samples/clean.diff` — zero findings (parameterised queries, env-var
  secrets, safe YAML, SHA-256, auth decorators).
- `samples/no-tests.diff` — logic changed with no test change (test-check
  warning).

All sample secrets are clearly fake placeholders (e.g. `sk_test_FAKE_...`).

## Tests

```bash
python3 -m unittest discover -v
```

## Remaining limits

- **Regex-based detection has false positives and negatives.** It is a review
  aid, not proof of security. It reads code as text: it cannot follow data
  flow, so a value that is validated elsewhere may still be flagged, and a
  vulnerability hidden behind indirection may be missed.
- **Missing-auth detection only understands Flask/FastAPI-style route
  decorators** (`@app.route`, `@router.get`, …) with decorators such as
  `@login_required` / `@jwt_required`. Other frameworks and auth styles
  (middleware, route guards) are not recognised.
- **The ladder's stdlib/dependency rungs are heuristic pattern checks**,
  not a real dependency analysis — they catch common reimplementations, not
  every case.
- **The test check only looks at file paths** (test files changed in the
  same diff). It does not verify that the tests actually cover the new code.
- **Audit mode scans file contents as written**, so commented-out vulnerable
  code can still be flagged.

## Disclaimer

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

LazySeeker is a review aid. Passing a review does not mean code is secure —
always get a proper security review before shipping.

## License

MIT — see `LICENSE`. Copyright 2026 Jahanzaib Yousaf.

## Credit

Inspired by the concept behind **ponytail** by DietrichGebert
(https://github.com/DietrichGebert/ponytail, MIT license) — the "laziest
senior dev" minimal-code ladder. LazySeeker is 100% original code written
from that concept; no code or prompt text was copied from ponytail.
