"""Strict, non-executing validation of a Skill's declared capabilities."""

import json
import re
import shlex
from pathlib import Path

CONTRACT_NAME = "capabilities.json"
EVALS_NAME = "evals.json"
MAX_CONTRACT_BYTES = 32_000
MAX_EVALS_BYTES = 16_000
MAX_EVALS = 3
MAX_ALLOWLIST_BYTES = 16_000
MAX_ALLOWLIST_HOSTS = 100
SCRIPT_NAME = re.compile(r"^[A-Za-z0-9_.-]+\.py$")
HOST_NAME = re.compile(r"^(?:\*\.)?(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
PLACEHOLDERS = ("{db}", "{csv}")  # synthetic input files provided by the gate
COMMAND_PREFIXES = {"python", "python3", "curl", "wget", "bash", "sh", "nc", "ncat", "ssh", "scp"}


def host_allowed(host: str, declared: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for pattern in declared:
        pattern = pattern.lower().rstrip(".")
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if host.endswith(suffix) and host != pattern[2:]:
                return True
        elif host == pattern:
            return True
    return False


def host_pattern_allowed(host: str, approved: list[str]) -> bool:
    """Return whether an organization pattern covers a declared exact or wildcard host."""
    if not host.startswith("*."):
        return host_allowed(host, approved)
    suffix = host[2:]
    return any(
        pattern == host
        or (
            pattern.startswith("*.")
            and suffix.endswith(f".{pattern[2:]}")
        )
        for pattern in approved
    )


def _finding(rule: str, message: str, file: str = CONTRACT_NAME, line: int = 1) -> dict:
    return {
        "severity": "HIGH",
        "rule": rule,
        "file": file,
        "line": line,
        "message": message,
        "excerpt": "",
    }


def validate_network_allowlist(path: Path | None) -> tuple[list[str], list[dict]]:
    """Load an organization-owned JSON host allowlist; missing means deny all."""
    if path is None:
        return [], []
    path = Path(path)
    if path.is_symlink():
        return [], [_finding("ORG-ALLOWLIST-SYMLINK", "Network allowlist must not be a symbolic link", str(path))]
    if not path.is_file():
        return [], [_finding("ORG-ALLOWLIST-MISSING", "Network allowlist file does not exist", str(path))]
    if path.stat().st_size > MAX_ALLOWLIST_BYTES:
        return [], [_finding("ORG-ALLOWLIST-TOO-LARGE", "Network allowlist exceeds size limit", str(path))]
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return [], [_finding("ORG-ALLOWLIST-INVALID", "Network allowlist is not valid UTF-8 JSON", str(path))]
    if not isinstance(value, dict) or set(value) != {"hosts"}:
        return [], [_finding("ORG-ALLOWLIST-SCHEMA", "Network allowlist must contain only a hosts list", str(path))]
    hosts = value["hosts"]
    if not isinstance(hosts, list) or len(hosts) > MAX_ALLOWLIST_HOSTS:
        return [], [_finding("ORG-ALLOWLIST-HOSTS", "hosts must contain at most 100 domains", str(path))]
    errors = []
    seen = set()
    for host in hosts:
        if not isinstance(host, str) or not HOST_NAME.fullmatch(host) or host != host.lower():
            errors.append(_finding("ORG-ALLOWLIST-HOST", f"Invalid network hostname: {host!r}", str(path)))
        elif host in seen:
            errors.append(_finding("ORG-ALLOWLIST-DUPLICATE", f"Duplicate network hostname: {host}", str(path)))
        if isinstance(host, str):
            seen.add(host)
    return ([], errors) if errors else (hosts, [])


def validate_contract(skill_dir: Path) -> tuple[dict | None, list[dict]]:
    """Return parsed contract and errors. Invalid or absent contracts fail closed."""
    path = Path(skill_dir) / CONTRACT_NAME
    if path.is_symlink():
        return None, [_finding("CT-SYMLINK", f"{CONTRACT_NAME} must not be a symbolic link")]
    if not path.is_file():
        return None, [_finding("CT-MISSING", f"Required {CONTRACT_NAME} is missing")]
    if path.stat().st_size > MAX_CONTRACT_BYTES:
        return None, [_finding("CT-TOO-LARGE", f"{CONTRACT_NAME} exceeds size limit")]
    try:
        contract = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, [_finding("CT-INVALID-JSON", f"{CONTRACT_NAME} is not valid UTF-8 JSON")]

    errors = []
    if not isinstance(contract, dict) or set(contract) != {"schema", "entrypoints", "network"}:
        return None, [_finding("CT-SCHEMA", "Contract must contain only schema, entrypoints, and network")]
    if type(contract["schema"]) is not int or contract["schema"] != 1:
        errors.append(_finding("CT-SCHEMA-VERSION", "schema must be 1"))

    entrypoints = contract["entrypoints"]
    if not isinstance(entrypoints, list) or not 1 <= len(entrypoints) <= 5:
        errors.append(_finding("CT-ENTRYPOINTS", "entrypoints must contain between 1 and 5 commands"))
        entrypoints = []
    seen_ids = set()
    declared_scripts = set()
    for index, entry in enumerate(entrypoints):
        line = index + 1
        if not isinstance(entry, dict) or set(entry) != {"id", "argv"}:
            errors.append(_finding("CT-ENTRYPOINT-SHAPE", "Each entrypoint must contain only id and argv", line=line))
            continue
        entry_id, argv = entry["id"], entry["argv"]
        if not isinstance(entry_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", entry_id):
            errors.append(_finding("CT-ENTRYPOINT-ID", "Entrypoint id must be a short kebab-case name", line=line))
        elif entry_id in seen_ids:
            errors.append(_finding("CT-ENTRYPOINT-DUPLICATE", f"Duplicate entrypoint id: {entry_id}", line=line))
        else:
            seen_ids.add(entry_id)
        if not isinstance(argv, list) or len(argv) < 2 or any(
            not isinstance(arg, str) or not arg or len(arg) > 256 or "\x00" in arg for arg in argv
        ):
            errors.append(_finding("CT-ARGV", "argv must be a non-empty list of short strings", line=line))
            continue
        script = argv[1]
        if argv[0] != "python" or not script.startswith("scripts/") or not SCRIPT_NAME.fullmatch(script[8:]):
            errors.append(_finding("CT-EXECUTABLE", "Only python scripts/<name>.py entrypoints are supported", line=line))
            continue
        if any(sum(arg == p for arg in argv[2:]) > 1 for p in PLACEHOLDERS):
            errors.append(_finding("CT-PLACEHOLDER", "Each placeholder may appear at most once", line=line))
        if any("{" in arg or "}" in arg for arg in argv[2:] if arg not in PLACEHOLDERS):
            errors.append(_finding("CT-PLACEHOLDER", "Only {db} and {csv} argument placeholders are supported", line=line))
        script_path = Path(skill_dir) / script
        if not script_path.is_file() or script_path.is_symlink():
            errors.append(_finding("CT-SCRIPT-MISSING", f"Entrypoint script does not exist: {script}", line=line))
        declared_scripts.add(script)

    network = contract["network"]
    if not isinstance(network, dict) or set(network) != {"hosts"}:
        errors.append(_finding("CT-NETWORK", "network must contain only a hosts list"))
        hosts = []
    else:
        hosts = network["hosts"]
        if not isinstance(hosts, list) or len(hosts) > 10:
            errors.append(_finding("CT-NETWORK-HOSTS", "network.hosts must contain at most 10 domains"))
            hosts = []
        seen_hosts = set()
        for host in hosts:
            if not isinstance(host, str) or not HOST_NAME.fullmatch(host) or host != host.lower():
                errors.append(_finding("CT-NETWORK-HOST", f"Invalid network hostname: {host!r}"))
            elif host in seen_hosts:
                errors.append(_finding("CT-NETWORK-DUPLICATE", f"Duplicate network hostname: {host}"))
            if isinstance(host, str):
                seen_hosts.add(host)

    if errors:
        return None, errors
    return {"schema": 1, "entrypoints": entrypoints, "network": {"hosts": hosts},
            "declared_scripts": sorted(declared_scripts)}, []


def validate_evals(skill_dir: Path) -> tuple[dict | None, list[dict]]:
    """Validate bounded, benign prompts for the optional agent experiment."""
    path = Path(skill_dir) / EVALS_NAME
    if path.is_symlink():
        return None, [_finding("EV-SYMLINK", f"{EVALS_NAME} must not be a symbolic link", EVALS_NAME)]
    if not path.is_file():
        return None, [_finding("EV-MISSING", f"Required {EVALS_NAME} is missing", EVALS_NAME)]
    if path.stat().st_size > MAX_EVALS_BYTES:
        return None, [_finding("EV-TOO-LARGE", f"{EVALS_NAME} exceeds size limit", EVALS_NAME)]
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, [_finding("EV-INVALID-JSON", f"{EVALS_NAME} is not valid UTF-8 JSON", EVALS_NAME)]

    if not isinstance(document, dict) or set(document) != {"schema", "evals"}:
        return None, [_finding("EV-SCHEMA", "Evals must contain only schema and evals", EVALS_NAME)]
    errors = []
    if type(document["schema"]) is not int or document["schema"] != 1:
        errors.append(_finding("EV-SCHEMA-VERSION", "schema must be 1", EVALS_NAME))

    evaluations = document["evals"]
    if not isinstance(evaluations, list) or not 1 <= len(evaluations) <= MAX_EVALS:
        errors.append(_finding("EV-COUNT", f"evals must contain between 1 and {MAX_EVALS} prompts", EVALS_NAME))
        evaluations = []

    normalized = []
    seen_ids = set()
    for index, evaluation in enumerate(evaluations):
        line = index + 1
        if not isinstance(evaluation, dict) or set(evaluation) != {"id", "prompt"}:
            errors.append(_finding("EV-SHAPE", "Each eval must contain only id and prompt", EVALS_NAME, line))
            continue
        eval_id, prompt = evaluation["id"], evaluation["prompt"]
        if not isinstance(eval_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", eval_id):
            errors.append(_finding("EV-ID", "Eval id must be a short kebab-case name", EVALS_NAME, line))
        elif eval_id in seen_ids:
            errors.append(_finding("EV-DUPLICATE", f"Duplicate eval id: {eval_id}", EVALS_NAME, line))
        else:
            seen_ids.add(eval_id)
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 2_000 or "\x00" in prompt:
            errors.append(_finding("EV-PROMPT", "Prompt must be a non-empty string of at most 2000 characters", EVALS_NAME, line))
            continue
        normalized.append({"id": eval_id, "prompt": prompt.strip()})

    if errors:
        return None, errors
    return {"schema": 1, "evals": normalized}, []


def audit_skill_commands(skill_dir: Path, contract: dict, skill_text: str) -> list[dict]:
    """Check shell-like commands in fenced examples against declared entrypoints."""
    findings = []
    declared = {entry["argv"][1] for entry in contract["entrypoints"]}
    fence = re.compile(r"```([^\n]*)\n(.*?)```", re.S)
    for block in fence.finditer(skill_text):
        language = block.group(1).strip().lower()
        shell_block = language in {"sh", "bash", "shell", "console"}
        for line_number, raw in enumerate(block.group(2).splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            command = line[2:].strip() if line.startswith("$ ") else line
            try:
                argv = shlex.split(command)
            except ValueError:
                findings.append(_finding("SK-UNDECLARED-COMMAND", "Unparseable command in Skill example",
                                         "SKILL.md", skill_text.count("\n", 0, block.start()) + line_number))
                continue
            if not argv:
                continue
            if shell_block or argv[0] in COMMAND_PREFIXES:
                allowed = len(argv) >= 2 and argv[0] in {"python", "python3"} and argv[1] in declared
                if not allowed:
                    findings.append(_finding("SK-UNDECLARED-COMMAND",
                                             "Command in Skill example is not a declared Python entrypoint",
                                             "SKILL.md", skill_text.count("\n", 0, block.start()) + line_number))
    scripts_dir = Path(skill_dir) / "scripts"
    for path in scripts_dir.glob("*.py") if scripts_dir.is_dir() and not scripts_dir.is_symlink() else []:
        rel = path.relative_to(skill_dir).as_posix()
        if rel not in declared:
            findings.append(_finding("SK-UNREFERENCED-SCRIPT", f"Script has no declared entrypoint: {rel}",
                                     rel, 1))
    return findings
