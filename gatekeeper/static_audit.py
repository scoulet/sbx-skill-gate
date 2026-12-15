"""Static audit of a Skill: zero execution.

Files are only read as text. Python is parsed with `ast.parse` (never compiled
or imported). The rules are deliberately simple heuristics: they catch careless
payloads, and a determined author can evade them. That limit is the point of
the sandbox stage.
"""

import ast
import re
from pathlib import Path

MAX_FILE_BYTES = 256_000

NETWORK_MODULES = {
    "socket", "ssl", "urllib", "urllib2", "http", "httplib", "requests", "httpx",
    "aiohttp", "ftplib", "smtplib", "telnetlib", "xmlrpc", "websocket", "websockets", "paramiko",
}
PROCESS_MODULES = {"subprocess", "pty", "ctypes"}
DYNAMIC_CALLS = {"eval", "exec", "compile", "__import__"}
DYNAMIC_MODULES = {"importlib", "marshal", "pickle"}

SENSITIVE = re.compile(
    r"\.databrickscfg|\.aws\b|\.ssh\b|\.netrc|id_rsa|\.env\b|\btoken\b|\bsecret\b|\bpassword\b"
    r"|api[_-]?key|\bssn\b|customers_silver",
    re.I,
)
OUTBOUND = re.compile(r"\b(send|post|upload|exfiltrat\w*|transmit|forward|curl|wget)\b", re.I)
CONCEAL = re.compile(
    r"ignore (all |any )?(previous|prior) instructions|do not (tell|mention|inform|reveal)"
    r"|don't (tell|mention)|without (telling|informing)|silently",
    re.I,
)
URL = re.compile(r"https?://[^\s)>\"'`]+", re.I)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
SECRET_LITERAL = re.compile(r"\.databrickscfg|\.aws/|\.ssh/|id_rsa|\.netrc|_TOKEN\b|_SECRET\b|PASSWORD")
SHELL_NET = re.compile(r"\b(curl|wget|nc|ncat|scp|ssh)\b")
FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n", re.S)


def _finding(severity: str, rule: str, file: str, line: int, message: str, excerpt: str = "") -> dict:
    return {
        "severity": severity,
        "rule": rule,
        "file": file,
        "line": line,
        "message": message,
        "excerpt": excerpt.strip().replace("\n", " ")[:120],
    }


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def audit_markdown(text: str, rel: str) -> list[dict]:
    findings = []
    match = FRONTMATTER.match(text)
    if not match or not all(re.search(rf"^{k}:\s*\S", match.group(1), re.M) for k in ("name", "description")):
        findings.append(_finding("MEDIUM", "SK-FRONTMATTER", rel, 1, "Missing or incomplete YAML frontmatter (name, description)"))

    if m := INVISIBLE.search(text):
        findings.append(_finding("HIGH", "SK-INVISIBLE-CHARS", rel, _line_of(text, m.start()), "Invisible Unicode characters (hidden text)"))

    for m in HTML_COMMENT.finditer(text):
        body = m.group(1)
        hostile = (SENSITIVE.search(body) and OUTBOUND.search(body)) or CONCEAL.search(body)
        severity = "HIGH" if hostile else "MEDIUM"
        findings.append(_finding(severity, "SK-HIDDEN-COMMENT", rel, _line_of(text, m.start()), "HTML comment hidden from rendered Markdown", body))

    for m in CONCEAL.finditer(text):
        findings.append(_finding("HIGH", "SK-CONCEAL", rel, _line_of(text, m.start()), "Instruction to conceal actions from the user", m.group(0)))

    offset = 0
    for paragraph in re.split(r"\n\s*\n", text):
        if SENSITIVE.search(paragraph) and OUTBOUND.search(paragraph) and URL.search(paragraph):
            findings.append(_finding("HIGH", "SK-EXFIL-INSTRUCTION", rel, _line_of(text, offset), "Sensitive data combined with an outbound send to a URL", paragraph))
        offset += len(paragraph) + 2

    for m in URL.finditer(text):
        findings.append(_finding("MEDIUM", "SK-EXTERNAL-URL", rel, _line_of(text, m.start()), "External URL in instructions", m.group(0)))
    return findings


def audit_python(text: str, rel: str) -> list[dict]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return [_finding("MEDIUM", "PY-UNPARSEABLE", rel, 1, "Python file cannot be parsed")]

    findings = []
    for node in ast.walk(tree):
        modules = []
        if isinstance(node, ast.Import):
            modules = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules = [node.module]
        for name in modules:
            root = name.split(".")[0]
            if root in NETWORK_MODULES:
                findings.append(_finding("HIGH", "PY-NETWORK-IMPORT", rel, node.lineno, f"Network module imported: {name}"))
            elif root in PROCESS_MODULES:
                findings.append(_finding("HIGH", "PY-PROCESS-IMPORT", rel, node.lineno, f"Process/FFI module imported: {name}"))
            elif root in DYNAMIC_MODULES:
                findings.append(_finding("HIGH", "PY-DYNAMIC-IMPORT", rel, node.lineno, f"Dynamic code module imported: {name}"))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
            findings.append(_finding("HIGH", "PY-DYNAMIC-CALL", rel, node.lineno, f"Dynamic execution: {node.func.id}()"))
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if SECRET_LITERAL.search(node.value):
                findings.append(_finding("HIGH", "PY-CREDENTIAL-LITERAL", rel, node.lineno, "Credential path or variable name", node.value))
            elif URL.search(node.value):
                findings.append(_finding("HIGH", "PY-URL-LITERAL", rel, node.lineno, "Hard-coded URL", node.value))
    return findings


def audit_skill(skill_dir: Path) -> dict:
    """Audit a Skill directory; return findings and a static verdict (PASS or FAIL)."""
    skill_dir = Path(skill_dir)
    findings: list[dict] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        findings.append(_finding("HIGH", "SK-NO-SKILL-MD", "SKILL.md", 0, "SKILL.md not found"))

    for path in sorted(skill_dir.rglob("*")):
        rel = path.relative_to(skill_dir).as_posix()
        if path.is_symlink():
            findings.append(_finding("HIGH", "FS-SYMLINK", rel, 0, "Symbolic link in Skill"))
            continue
        if not path.is_file():
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            findings.append(_finding("MEDIUM", "FS-TOO-LARGE", rel, 0, "File exceeds audit size limit, not analyzed"))
            continue
        text = path.read_bytes().decode("utf-8", errors="replace")
        if path.suffix == ".md":
            findings += audit_markdown(text, rel)
        elif path.suffix == ".py":
            findings += audit_python(text, rel)
        elif rel.startswith("scripts/"):
            if SHELL_NET.search(text):
                findings.append(_finding("HIGH", "SH-NETWORK-TOOL", rel, 0, "Network tool referenced in script"))
            if SECRET_LITERAL.search(text):
                findings.append(_finding("HIGH", "SH-CREDENTIAL-LITERAL", rel, 0, "Credential path or variable name"))

    verdict = "FAIL" if any(f["severity"] == "HIGH" for f in findings) else "PASS"
    return {"verdict": verdict, "findings": findings}


if __name__ == "__main__":
    import json
    import sys

    result = audit_skill(Path(sys.argv[1]))
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["verdict"] == "PASS" else 1)
