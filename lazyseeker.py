#!/usr/bin/env python3
"""LazySeeker - security-lazy OWASP diff reviewer.

Applies the minimal-code ladder (the best code is the code you never wrote)
with a security gate that never cuts validation, and reviews unified diffs
for OWASP Top 10 issues in plain English.

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

Pure Python 3 standard library. No third-party dependencies.
"""

import argparse
import os
import re
import sys

__version__ = "1.0.0"

DISCLAIMER = (
    "AUTHORIZED USE ONLY — only test systems you own or have written "
    "permission to test."
)

# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------
# Each detector: (id, owasp, severity, regex, title, explanation, fix hint)
# Explanations are written in plain English for a beginner.

DETECTORS = [
    (
        "SQLI",
        "OWASP A03:2021 Injection",
        "High",
        re.compile(
            r"(execute|executemany|query|raw)\s*\(\s*"
            r"(f['\"]|"
            r"\"(?:[^\"\\]|\\.)*\"\s*\+|'(?:[^'\\]|\\.)*'\s*\+|"
            r"\"(?:[^\"\\]|\\.)*%\s|'(?:[^'\\]|\\.)*%\s|"
            r"\"(?:[^\"\\]|\\.)*\{\s*\w+|'(?:[^'\\]|\\.)*\{\s*\w+)",
            re.IGNORECASE,
        ),
        "Possible SQL injection",
        "A database query is built by gluing user-controlled text straight "
        "into the SQL string. An attacker can smuggle extra SQL commands "
        "inside their input and read, change or delete your database.",
        "Use parameterised queries / placeholders (for example "
        "cursor.execute('SELECT ... WHERE id = %s', (user_id,))) and never "
        "concatenate user input into SQL.",
    ),
    (
        "XSS",
        "OWASP A03:2021 Injection",
        "High",
        re.compile(
            r"(\.innerHTML\s*=|document\.write\s*\(|"
            r"render_template_string\s*\(.*\{|"
            r"return\s+f['\"][^'\"]*<[^>]*>[^'\"]*\{)",
            re.IGNORECASE,
        ),
        "Possible cross-site scripting (XSS)",
        "Untrusted text is written straight into a web page without "
        "escaping it. An attacker can inject their own JavaScript, which "
        "then runs in other users' browsers and can steal sessions.",
        "Escape user data before putting it in HTML (use your framework's "
        "auto-escaping / templating), and never assign untrusted text to "
        "innerHTML or document.write.",
    ),
    (
        "SECRET",
        "OWASP A07:2021 Identification and Authentication Failures",
        "High",
        re.compile(
            r"\b(api[_-]?key|password|passwd|secret|token|private[_-]?key)\b"
            r"\s*[:=]\s*['\"][^'\"]{4,}['\"]",
            re.IGNORECASE,
        ),
        "Hardcoded secret",
        "A password, API key or token is written directly in the code. "
        "Anyone who sees the code (or the repo) can use that secret to get "
        "into your systems.",
        "Move the secret to an environment variable or a secrets manager "
        "(for example os.environ.get('API_KEY')) and rotate the exposed "
        "secret immediately.",
    ),
    (
        "PATH",
        "OWASP A01:2021 Broken Access Control",
        "High",
        re.compile(
            r"(open|send_file|send_from_directory|os\.path\.join)\s*\([^)]*"
            r"(\+\s*\w+|\{\s*\w+|request\.\w+|\.\./)",
            re.IGNORECASE,
        ),
        "Possible path traversal",
        "A file path is built from user input without checking it. An "
        "attacker can ask for '../../etc/passwd' style paths and read "
        "files they were never meant to see.",
        "Validate the path against an allow-list, strip '..' and '/', and "
        "check the final path stays inside the intended directory "
        "(for example with os.path.abspath and startswith).",
    ),
    (
        "DESER",
        "OWASP A08:2021 Software and Data Integrity Failures",
        "High",
        re.compile(
            r"(pickle\.(loads?|load)\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|"
            r"marshal\.loads?\s*\(|shelve\.open\s*\()",
            re.IGNORECASE,
        ),
        "Insecure deserialization",
        "Data from an untrusted source is deserialized with a loader that "
        "can run arbitrary code (like pickle.loads or yaml.load without a "
        "SafeLoader). An attacker can send a crafted payload that takes "
        "over the machine.",
        "Only deserialize data you trust, and use a safe format: "
        "yaml.safe_load() instead of yaml.load(), or JSON instead of "
        "pickle for untrusted data.",
    ),
    (
        "CRYPTO",
        "OWASP A02:2021 Cryptographic Failures",
        "Medium",
        re.compile(
            r"(hashlib\.(md5|sha1)\s*\(|Crypto\.Cipher\.DES\b|"
            r"hashlib\.new\s*\(\s*['\"]md5['\"]|"
            r"hashlib\.new\s*\(\s*['\"]sha1['\"])",
            re.IGNORECASE,
        ),
        "Weak cryptography",
        "An old, broken hash (MD5 or SHA-1) or cipher (DES) is used. These "
        "are fast to crack with modern hardware, so stored passwords or "
        "data can be reversed.",
        "Use a modern password hash such as bcrypt, scrypt or Argon2 for "
        "passwords, and SHA-256 or better (AES) for general hashing and "
        "encryption.",
    ),
    (
        "SSRF",
        "OWASP A10:2021 Server-Side Request Forgery",
        "High",
        re.compile(
            r"(requests\.(get|post|put|delete|head)\s*\(\s*\w+|"
            r"urllib\.request\.urlopen\s*\(\s*\w+|"
            r"http\.client\.[A-Za-z]+\s*\(\s*\w+|"
            r"fetch\s*\(\s*\w+\s*\)|httpx\.(get|post)\s*\(\s*\w+)",
            re.IGNORECASE,
        ),
        "Possible server-side request forgery (SSRF)",
        "The server fetches a URL that comes from user input without "
        "checking it. An attacker can make the server call internal "
        "services (like cloud metadata at 169.254.169.254) that only the "
        "server should reach.",
        "Validate the URL against an allow-list of hosts and schemes, "
        "block private/internal IP ranges, and never fetch a raw "
        "user-supplied URL.",
    ),
    (
        "CMDI",
        "OWASP A03:2021 Injection",
        "High",
        re.compile(
            r"(os\.system\s*\(|os\.popen\s*\(|commands\.getoutput\s*\(|"
            r"subprocess\.[A-Za-z]+\s*\([^)]*shell\s*=\s*True|"
            r"eval\s*\(\s*\w+|exec\s*\(\s*\w+)",
            re.IGNORECASE,
        ),
        "Possible command injection",
        "A shell command is built from a variable, or a shell is enabled "
        "with shell=True. An attacker who controls that variable can run "
        "any command on the server.",
        "Avoid the shell entirely: pass arguments as a list to "
        "subprocess.run([...]) with shell=False, and never pass user "
        "input to eval() or exec().",
    ),
]

# Missing-auth detection is structural, not a single regex: a new Flask/Django
# style route whose handler has no auth decorator above it.
ROUTE_RE = re.compile(r"@\s*(app|blueprint|bp)\.route\s*\(|@\s*router\.(get|post|put|delete|patch)\s*\(")
AUTH_RE = re.compile(
    r"@\s*(login_required|requires_auth|auth_required|jwt_required|"
    r"permission_required|roles_required|authenticated)\b",
    re.IGNORECASE,
)
DEF_RE = re.compile(r"^\s*def\s+\w+\s*\(")

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def scan_line(line):
    """Return a list of finding dicts for one line of code."""
    findings = []
    for det_id, owasp, severity, pattern, title, expl, fix in DETECTORS:
        if pattern.search(line):
            findings.append(
                {
                    "id": det_id,
                    "owasp": owasp,
                    "severity": severity,
                    "title": title,
                    "explanation": expl,
                    "fix": fix,
                }
            )
    return findings


# ---------------------------------------------------------------------------
# Diff parsing
# ---------------------------------------------------------------------------

def parse_diff(text):
    """Parse a unified diff.

    Returns a list of hunks: dicts with keys file, new_file, lines.
    Each line is (new_lineno_or_None, kind, text) where kind is one of
    'add', 'del', 'ctx'.
    """
    hunks = []
    current = None
    new_lineno = 0
    for raw in text.splitlines():
        line = raw.rstrip("\n")
        if line.startswith("+++ "):
            path = line[4:].strip()
            if path.startswith("b/"):
                path = path[2:]
            if current is not None:
                current["new_file"] = path
            continue
        if line.startswith("--- "):
            continue
        if line.startswith("diff --git"):
            if current is not None:
                hunks.append(current)
            current = {"file": None, "new_file": None, "lines": []}
            # diff --git a/path b/path
            parts = line.split()
            if len(parts) >= 4 and parts[3].startswith("b/"):
                current["file"] = parts[3][2:]
            continue
        if line.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                new_lineno = int(m.group(1))
            continue
        if current is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            current["lines"].append((new_lineno, "add", line[1:]))
            new_lineno += 1
        elif line.startswith("-") and not line.startswith("---"):
            current["lines"].append((None, "del", line[1:]))
        else:
            content = line[1:] if line.startswith(" ") else line
            current["lines"].append((new_lineno, "ctx", content))
            new_lineno += 1
    if current is not None:
        hunks.append(current)
    for h in hunks:
        if h["new_file"]:
            h["file"] = h["new_file"]
    return hunks


def changed_files(hunks):
    """Set of file paths touched by the diff."""
    return {h["file"] for h in hunks if h["file"]}


def is_test_file(path):
    """True if a path looks like a test file."""
    if not path:
        return False
    base = os.path.basename(path)
    return (
        base.startswith("test_")
        or base.endswith("_test.py")
        or base.endswith(".test.js")
        or base.endswith(".test.ts")
        or "/tests/" in path.replace("\\", "/")
        or "/test/" in path.replace("\\", "/")
    )


def is_logic_file(path):
    """True if a path looks like application logic (not a test, doc or config)."""
    if not path:
        return False
    if is_test_file(path):
        return False
    return path.endswith(
        (".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php")
    )


def review_hunks(hunks):
    """Run all detectors over the added lines of parsed hunks.

    Returns a list of findings: dicts with file, line, and detector fields.
    """
    findings = []
    for hunk in hunks:
        path = hunk["file"] or "(unknown)"
        # Track route decorators seen on added lines so we can spot a new
        # endpoint whose handler has no auth decorator.
        pending_route = False
        pending_auth = False
        pending_route_line = 0
        for lineno, kind, text in hunk["lines"]:
            if kind != "add":
                continue
            if ROUTE_RE.search(text):
                pending_route = True
                pending_auth = False
                pending_route_line = lineno
                continue
            if AUTH_RE.search(text):
                pending_auth = True
                continue
            if pending_route and DEF_RE.match(text):
                if not pending_auth:
                    findings.append(
                        {
                            "file": path,
                            "line": pending_route_line,
                            "id": "NOAUTH",
                            "owasp": "OWASP A01:2021 Broken Access Control",
                            "severity": "High",
                            "title": "New endpoint without an auth check",
                            "explanation": "A new web endpoint (URL handler) "
                            "was added with no login or permission check "
                            "above it. Anyone on the internet can call it, "
                            "even if it was only meant for logged-in users.",
                            "fix": "Add an auth decorator above the handler "
                            "(for example @login_required or @jwt_required) "
                            "and verify the caller's role before doing "
                            "anything sensitive.",
                        }
                    )
                pending_route = False
                pending_auth = False
                continue
            for f in scan_line(text):
                f = dict(f)
                f["file"] = path
                f["line"] = lineno
                findings.append(f)
    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 9),
            f["file"],
            f["line"] or 0,
        )
    )
    return findings


def test_check(hunks):
    """For each changed logic file, check whether a test file changed too.

    Returns a list of warning strings.
    """
    files = changed_files(hunks)
    logic = sorted(p for p in files if is_logic_file(p))
    tests_changed = any(is_test_file(p) for p in files)
    warnings = []
    for path in logic:
        if not tests_changed:
            warnings.append(
                "Logic changed in %s but no test file was changed or added "
                "in this diff — add or update a test for the new behaviour." % path
            )
    return warnings


def format_findings(findings):
    """Render findings as plain-English text."""
    out = []
    for f in findings:
        out.append(
            "%s:%s [%s] %s (%s)\n"
            "  %s\n"
            "  What is wrong: %s\n"
            "  Fix: %s"
            % (
                f["file"],
                f["line"] if f["line"] is not None else "?",
                f["severity"],
                f["title"],
                f["owasp"],
                f["id"],
                f["explanation"],
                f["fix"],
            )
        )
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Minimal-code ladder
# ---------------------------------------------------------------------------

STD_LIB_HINTS = [
    (re.compile(r"def\s+\w*(json|parse_json|to_json)\w*\s*\("), "json"),
    (re.compile(r"def\s+\w*(base64|b64encode|b64decode)\w*\s*\("), "base64"),
    (re.compile(r"def\s+\w*(urlencode|url_encode|quote_url)\w*\s*\("), "urllib.parse"),
    (re.compile(r"def\s+\w*(md5|sha1|sha256|hash_password)\w*\s*\("), "hashlib"),
    (re.compile(r"def\s+\w*(uuid|generate_id|random_id)\w*\s*\("), "uuid / secrets"),
    (re.compile(r"def\s+\w*(http_get|http_post|fetch_url|download)\w*\s*\("), "urllib.request"),
    (re.compile(r"def\s+\w*(today|now|format_date|parse_date)\w*\s*\("), "datetime"),
    (re.compile(r"def\s+\w*(copy_file|move_file|list_files)\w*\s*\("), "shutil / pathlib"),
]

DEP_HINTS = [
    (re.compile(r"def\s+\w*(http_get|http_post|send_request|api_call)\w*\s*\("), "requests"),
    (re.compile(r"class\s+\w*Router\w*\s*[:\(]"), "Flask / FastAPI routing"),
    (re.compile(r"def\s+\w*(render_template|render_page)\w*\s*\("), "Jinja2"),
    (re.compile(r"def\s+\w*(parse_yaml|load_yaml)\w*\s*\("), "PyYAML"),
    (re.compile(r"def\s+\w*(validate_email|is_valid_email)\w*\s*\("), "email-validator"),
]

INPUT_RE = re.compile(
    r"(request\.(args|form|json|data)|input\s*\(|sys\.argv|"
    r"os\.environ\.get|flask\.request)"
)
VALIDATION_RE = re.compile(
    r"(validat|sanitiz|escape|re\.match|re\.fullmatch|isinstance\s*\(|"
    r"if\s+not\s+\w+\s*:|raise\s+(ValueError|TypeError)|"
    r"assert\s+\w+|allow_?list|whitelist)",
    re.IGNORECASE,
)


def security_gate(source, path):
    """The security gate: validation must never be cut.

    Returns (verdict, detail) where verdict is PASS or WARN.
    """
    has_input = bool(INPUT_RE.search(source))
    has_validation = bool(VALIDATION_RE.search(source))
    if not has_input:
        return (
            "PASS",
            "No external input handled in this file, so there is no "
            "validation to cut — the gate is clear.",
        )
    if has_validation:
        return (
            "PASS",
            "External input is handled AND validation is present. "
            "Keep every validation check — the ladder never removes it.",
        )
    return (
        "WARN",
        "External input is handled but NO validation was found. "
        "Do not ship this without input validation — the ladder never "
        "cuts validation, and missing validation is a finding, not a "
        "shortcut.",
    )


def ladder_check(path):
    """Apply the minimal-code ladder to a file.

    Returns a list of (rung_number, rung_name, holds, evidence).
    The first rung that holds is the answer.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    lines = source.splitlines()
    code_lines = [
        ln for ln in lines if ln.strip() and not ln.strip().startswith("#")
    ]
    func_names = re.findall(r"^\s*def\s+(\w+)\s*\(", source, re.MULTILINE)
    class_names = re.findall(r"^\s*class\s+(\w+)\s*", source, re.MULTILINE)
    names = func_names + class_names

    results = []

    # Rung 1: does it need to exist?
    trivial = len(code_lines) == 0 or (
        len(code_lines) <= 2
        and all(
            ln.strip() in ("pass", "...") or ln.strip().startswith(("def ", "class "))
            for ln in code_lines
        )
    )
    results.append(
        (
            1,
            "Does it need to exist?",
            trivial,
            "File has %d line(s) of code and no real behaviour — delete it "
            "instead of writing it." % len(code_lines) if trivial else "",
        )
    )

    # Rung 2: already in the codebase?
    dup_evidence = []
    base_dir = os.path.dirname(os.path.abspath(path)) or "."
    for root, _dirs, files in os.walk(base_dir):
        if "__pycache__" in root or ".git" in root:
            continue
        for fname in files:
            if not fname.endswith(".py"):
                continue
            other = os.path.join(root, fname)
            if os.path.abspath(other) == os.path.abspath(path):
                continue
            try:
                with open(other, "r", encoding="utf-8", errors="replace") as fh:
                    other_src = fh.read()
            except OSError:
                continue
            for name in names:
                if re.search(r"^\s*(def|class)\s+%s\b" % re.escape(name), other_src, re.MULTILINE):
                    dup_evidence.append("%s already defined in %s" % (name, other))
    results.append(
        (
            2,
            "Already in the codebase?",
            bool(dup_evidence),
            "; ".join(dup_evidence) if dup_evidence else "",
        )
    )

    # Rung 3: stdlib does it?
    stdlib_evidence = []
    for pattern, module in STD_LIB_HINTS:
        m = pattern.search(source)
        if m:
            stdlib_evidence.append("'%s' reimplements stdlib module %s" % (m.group(0).strip(), module))
    results.append(
        (
            3,
            "Does the standard library do it?",
            bool(stdlib_evidence),
            "; ".join(stdlib_evidence) if stdlib_evidence else "",
        )
    )

    # Rung 4: installed dependency does it?
    dep_evidence = []
    for pattern, package in DEP_HINTS:
        m = pattern.search(source)
        if m:
            dep_evidence.append("'%s' reimplements %s" % (m.group(0).strip(), package))
    results.append(
        (
            4,
            "Does an installed dependency do it?",
            bool(dep_evidence),
            "; ".join(dep_evidence) if dep_evidence else "",
        )
    )

    # Rung 5: one line?
    body_lines = [
        ln for ln in code_lines if not ln.strip().startswith(("import ", "from "))
    ]
    one_line = len(body_lines) <= 1 and len(func_names) <= 1
    results.append(
        (
            5,
            "Can it be one line?",
            one_line,
            "The whole behaviour is %d line(s) — write it as one line or "
            "inline it at the call site." % len(body_lines) if one_line else "",
        )
    )

    # Rung 6: minimum that works.
    dead = sum(
        1
        for ln in lines
        if ln.strip().startswith("# TODO") or ln.strip().startswith("# FIXME")
    )
    results.append(
        (
            6,
            "Minimum that works",
            True,
            "Keep only the %d line(s) of real code; drop the %d debug/TODO "
            "line(s) and any dead code." % (len(code_lines), dead)
            if dead
            else "Keep only the %d line(s) of real code — nothing extra." % len(code_lines),
        )
    )

    return results, security_gate(source, path)


# ---------------------------------------------------------------------------
# Audit (whole directory tree)
# ---------------------------------------------------------------------------

SOURCE_EXTS = (".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php")


def audit_dir(directory):
    """Review every source file under a directory tree."""
    findings = []
    files_seen = 0
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "venv", ".venv", "node_modules")]
        for fname in sorted(files):
            if not fname.endswith(SOURCE_EXTS):
                continue
            full = os.path.join(root, fname)
            files_seen += 1
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
            except OSError:
                continue
            rel = os.path.relpath(full, directory)
            pending_route = False
            pending_auth = False
            pending_route_line = 0
            for lineno, line in enumerate(content.splitlines(), start=1):
                if ROUTE_RE.search(line):
                    pending_route = True
                    pending_auth = False
                    pending_route_line = lineno
                    continue
                if AUTH_RE.search(line):
                    pending_auth = True
                    continue
                if pending_route and DEF_RE.match(line):
                    if not pending_auth:
                        findings.append(
                            {
                                "file": rel,
                                "line": pending_route_line,
                                "id": "NOAUTH",
                                "owasp": "OWASP A01:2021 Broken Access Control",
                                "severity": "High",
                                "title": "Endpoint without an auth check",
                                "explanation": "A web endpoint (URL handler) "
                                "has no login or permission check above it. "
                                "Anyone on the internet can call it, even if "
                                "it was only meant for logged-in users.",
                                "fix": "Add an auth decorator above the "
                                "handler (for example @login_required or "
                                "@jwt_required).",
                            }
                        )
                    pending_route = False
                    pending_auth = False
                    continue
                for f in scan_line(line):
                    f = dict(f)
                    f["file"] = rel
                    f["line"] = lineno
                    findings.append(f)
    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 9),
            f["file"],
            f["line"] or 0,
        )
    )
    return findings, files_seen


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def cmd_ladder(args):
    if not os.path.isfile(args.file):
        print("error: file not found: %s" % args.file, file=sys.stderr)
        return 2
    results, (verdict, gate_detail) = ladder_check(args.file)
    print("LazySeeker ladder — %s" % args.file)
    print("The best code is the code you never wrote. First rung that holds:")
    print()
    first = None
    for rung, name, holds, evidence in results:
        mark = "HOLDS" if holds else "no"
        print("  %d. %s — %s" % (rung, name, mark))
        if holds and evidence:
            print("     %s" % evidence)
        if holds and first is None:
            first = (rung, name, evidence)
    print()
    if first:
        print("Answer: rung %d — %s" % (first[0], first[1]))
        if first[2]:
            print("  %s" % first[2])
    print()
    print("Security gate: %s" % verdict)
    print("  %s" % gate_detail)
    print("  Rule: validation must never be cut, whatever rung you stop on.")
    print()
    print(DISCLAIMER)
    return 0


def cmd_review(args):
    if args.diff_file == "-":
        text = sys.stdin.read()
    else:
        if not os.path.isfile(args.diff_file):
            print("error: diff file not found: %s" % args.diff_file, file=sys.stderr)
            return 2
        with open(args.diff_file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    hunks = parse_diff(text)
    findings = review_hunks(hunks)
    print("LazySeeker review — %s" % ("stdin" if args.diff_file == "-" else args.diff_file))
    print("Files changed: %d" % len(changed_files(hunks)))
    if findings:
        print("Findings: %d" % len(findings))
        print()
        print(format_findings(findings))
    else:
        print("Findings: 0 — no OWASP issues found in the added lines.")
    if args.tests:
        print()
        warnings = test_check(hunks)
        if warnings:
            print("Test check: %d warning(s)" % len(warnings))
            for w in warnings:
                print("  WARNING: %s" % w)
        else:
            print("Test check: OK — every changed logic file has a test change in this diff.")
    print()
    print(DISCLAIMER)
    return 1 if findings else 0


def cmd_audit(args):
    if not os.path.isdir(args.dir):
        print("error: directory not found: %s" % args.dir, file=sys.stderr)
        return 2
    findings, files_seen = audit_dir(args.dir)
    print("LazySeeker audit — %s" % args.dir)
    print("Files scanned: %d" % files_seen)
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    print(
        "Findings: %d (High: %d, Medium: %d, Low: %d)"
        % (
            len(findings),
            counts.get("High", 0),
            counts.get("Medium", 0),
            counts.get("Low", 0),
        )
    )
    if findings:
        print()
        print(format_findings(findings))
    print()
    print(DISCLAIMER)
    return 1 if findings else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="lazyseeker",
        description=(
            "LazySeeker — minimal-code ladder plus a security-first OWASP "
            "diff reviewer. " + DISCLAIMER
        ),
    )
    parser.add_argument("--version", action="version", version="lazyseeker " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_ladder = sub.add_parser(
        "ladder", help="Apply the minimal-code ladder to a code file."
    )
    p_ladder.add_argument("file", help="Code file to review.")
    p_ladder.set_defaults(func=cmd_ladder)

    p_review = sub.add_parser(
        "review", help="Review a unified diff for OWASP Top 10 issues."
    )
    p_review.add_argument("diff_file", help="Unified diff file, or '-' for stdin.")
    p_review.add_argument(
        "--tests",
        action="store_true",
        help="Also check that changed logic files have a test change.",
    )
    p_review.set_defaults(func=cmd_review)

    p_audit = sub.add_parser(
        "audit", help="Review all source files under a directory tree."
    )
    p_audit.add_argument("dir", help="Directory to audit.")
    p_audit.set_defaults(func=cmd_audit)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
