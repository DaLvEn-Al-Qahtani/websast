#!/usr/bin/env python3
"""websast: lightweight static analyzer that flags insecure patterns in web source code.

Scans PHP / JS / Python / generic source for risky sinks and hardcoded secrets.
Pattern-based (like a mini-Semgrep); meant for triage, not proof of exploitability.
"""
import argparse
import json
import re
import sys
from pathlib import Path

RULES = [
    # (id, severity, language-hint-ext, regex, message)
    ("php-sql-concat", "high", {".php"},
     re.compile(r"(mysqli?_query|->query)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)", re.I),
     "User input concatenated into SQL query (SQL injection)"),
    ("php-echo-input", "high", {".php"},
     re.compile(r"echo\s+.*\$_(GET|POST|REQUEST|COOKIE)", re.I),
     "User input echoed without encoding (XSS)"),
    ("php-exec", "high", {".php"},
     re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(.*\$_", re.I),
     "User input reaches command execution (command injection)"),
    ("php-include", "high", {".php"},
     re.compile(r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)", re.I),
     "Dynamic file inclusion from user input (LFI/RFI)"),
    ("js-innerhtml", "medium", {".js", ".jsx", ".ts", ".tsx", ".html"},
     re.compile(r"\.innerHTML\s*=\s*[^'\"]*(location|input|value|params|query)", re.I),
     "Untrusted data assigned to innerHTML (DOM XSS)"),
    ("js-eval", "high", {".js", ".jsx", ".ts", ".tsx"},
     re.compile(r"\beval\s*\(", re.I),
     "Use of eval()"),
    ("js-documentwrite", "medium", {".js", ".html"},
     re.compile(r"document\.write\s*\(", re.I),
     "document.write can enable DOM XSS"),
    ("py-shell-true", "high", {".py"},
     re.compile(r"subprocess\.(call|run|Popen|check_output)\(.*shell\s*=\s*True", re.I),
     "subprocess with shell=True (command injection risk)"),
    ("py-os-system", "high", {".py"},
     re.compile(r"\bos\.system\s*\(", re.I),
     "os.system() call"),
    ("py-yaml-load", "medium", {".py"},
     re.compile(r"yaml\.load\s*\((?!.*Loader)", re.I),
     "yaml.load without SafeLoader (deserialization risk)"),
    ("py-pickle", "medium", {".py"},
     re.compile(r"\bpickle\.loads?\s*\(", re.I),
     "pickle load (insecure deserialization)"),
    ("secret-generic", "high", set(),
     re.compile(r"""(?i)(api[_-]?key|secret|passwd|password|token)\s*[:=]\s*['"][A-Za-z0-9/+_\-]{12,}['"]"""),
     "Possible hardcoded secret/credential"),
    ("aws-key", "high", set(),
     re.compile(r"AKIA[0-9A-Z]{16}"),
     "Hardcoded AWS access key id"),
    ("private-key", "high", set(),
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
     "Embedded private key"),
]
SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build"}
EXTS = {".php", ".js", ".jsx", ".ts", ".tsx", ".py", ".html", ".htm", ".rb", ".java", ".go", ".env", ".yml", ".yaml"}


def scan_file(path):
    findings = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if len(line) > 4000:
            continue
        for rid, sev, exts, rx, msg in RULES:
            if exts and path.suffix.lower() not in exts:
                continue
            if rx.search(line):
                findings.append({"file": str(path), "line": i, "rule": rid,
                                 "severity": sev, "message": msg, "code": line.strip()[:160]})
    return findings


def walk(root):
    root = Path(root)
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and (p.suffix.lower() in EXTS):
            yield p


def main():
    ap = argparse.ArgumentParser(description="Static scan for insecure web code patterns")
    ap.add_argument("path", help="File or directory to scan")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min-severity", choices=["low", "medium", "high"], default="low")
    a = ap.parse_args()
    order = {"low": 0, "medium": 1, "high": 2}
    findings = []
    for f in walk(a.path):
        findings.extend(scan_file(f))
    findings = [f for f in findings if order[f["severity"]] >= order[a.min_severity]]
    findings.sort(key=lambda f: -order[f["severity"]])
    if a.json:
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print("  No issues found.")
        for f in findings:
            print(f"  [{f['severity'].upper():6}] {f['rule']}  {f['file']}:{f['line']}")
            print(f"           {f['message']}")
            print(f"           > {f['code']}")
        print(f"\n  Total: {len(findings)} findings.")
    sys.exit(1 if any(f["severity"] == "high" for f in findings) else 0)


if __name__ == "__main__":
    main()
