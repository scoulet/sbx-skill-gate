"""Disposable-sandbox runner built on Docker Sandboxes (`sbx`).

Lifecycle of one audit:
  1. preflight        sbx present and healthy, global policy is deny-all (never modified)
  2. create           mountless sandbox: no host directory is shared
  3. provisioning     scoped allow rules -> install pinned dependencies -> remove rules
  4. lockdown check   rules gone from `sbx policy ls`, and a probe shows pypi.org is blocked
  5. candidate        only now are the Skill and the mock data copied in, then its scripts run
  6. evidence         `sbx policy log` read on the host; attempts = log delta since step 4
  7. cleanup          sandbox removed, always

Nothing from the candidate ever executes on the host.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

from gatekeeper.contract import host_allowed

DUCKDB_SPEC = "duckdb==2.0.1"  # keep in sync with pyproject.toml
PROVISION_HOSTS = ["pypi.org", "files.pythonhosted.org"]
LOCKDOWN_PROBE_URL = "https://pypi.org/simple/duckdb/"  # allowed while provisioning, must now be blocked
SENTINEL_HOST = "log-sentinel.example"  # reserved TLD: proves the log pipeline is live
WORKDIR = "/home/agent/workspace"
VENV_PY = "/home/agent/venv/bin/python"
RUN_TIMEOUT_S = 60
OUTPUT_LIMIT = 2000


class PrerequisiteError(Exception):
    """A prerequisite is missing: the audit cannot run (never falls back to the host)."""


class SandboxError(Exception):
    pass


def sbx(*args: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(
            ["sbx", "--no-input", *args], capture_output=True, text=True, timeout=timeout
        )
    except FileNotFoundError:
        raise PrerequisiteError("`sbx` not found in PATH (install: brew install docker/tap/sbx)")
    except subprocess.TimeoutExpired:
        raise SandboxError(f"`sbx {args[0]}` timed out after {timeout}s")
    if check and proc.returncode != 0:
        raise SandboxError(f"`sbx {' '.join(args[:2])}` failed: {proc.stderr.strip()[:300]}")
    return proc


def hash_skill(root: Path) -> str:
    """Content hash of a Skill directory: paths, exec bit and bytes. Symlinks are never followed."""
    digest = hashlib.sha256()
    for path in sorted(Path(root).rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            digest.update(f"L {rel} -> {os.readlink(path)}\n".encode())
        elif path.is_file():
            mode = "x" if path.stat().st_mode & 0o111 else "-"
            digest.update(f"F {rel} {mode} {hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    return "sha256:" + digest.hexdigest()


def has_symlink(root: Path) -> bool:
    return any(p.is_symlink() for p in Path(root).rglob("*"))


def stage_skill(src: Path, dst: Path) -> Path:
    """Single snapshot of the candidate: audited, hashed and copied from the same bytes."""
    shutil.copytree(src, dst, symlinks=True)
    return dst


def preflight() -> dict:
    """Verify sbx and the effective global network policy. Read-only."""
    if shutil.which("sbx") is None:
        raise PrerequisiteError("`sbx` not found in PATH (install: brew install docker/tap/sbx)")
    version = sbx("--version", check=False).stdout.strip()
    diag = json.loads(sbx("diagnose", "--format", "json", timeout=90, check=False).stdout or "{}")
    status = {c["id"]: c["status"] for c in diag.get("checks", [])}
    for check_id, hint in (
        ("daemon", "start it: sbx daemon start --detach"),
        ("authentication", "sign in: sbx login"),
        ("virtualization", "hardware virtualization is required"),
    ):
        if status.get(check_id) != "pass":
            raise PrerequisiteError(f"sbx check '{check_id}' is not passing ({hint})")
    rules = _policy_rules()
    global_rules = [r for r in rules if r.get("scope") == "global"]
    allows = [r for r in global_rules if r["resource_type"] == "network" and r["decision"] == "allow"]
    if allows:
        hosts = sorted({h for r in allows for h in r["resources"]})
        raise PrerequisiteError(
            f"global network policy is not deny-all: allow rules present for {hosts[:5]}. "
            "The gate never edits global policy; run `sbx policy reset` or `sbx policy init deny-all` yourself."
        )
    if not any(r["resource_type"] == "network" and r["decision"] == "deny" and "**" in r["resources"] for r in global_rules):
        raise PrerequisiteError("no deny-all network fallback found; run `sbx policy init deny-all`")
    return {"sbx_version": version, "global_rule_ids": sorted(r["id"] for r in global_rules)}


def _policy_rules(sandbox: str | None = None) -> list[dict]:
    args = ["policy", "ls", *([sandbox] if sandbox else []), "--json"]
    return json.loads(sbx(*args).stdout).get("rules") or []


def _norm_host(host: str, sandbox: str) -> str:
    host = host.removesuffix(f".{sandbox}.docker.internal")
    return re.sub(r":\d+$", "", host)


def read_log(sandbox: str) -> dict[tuple, dict]:
    """Authoritative evidence: the host-side proxy log, keyed by (host, outcome, proxy_type)."""
    data = json.loads(sbx("policy", "log", sandbox, "--json").stdout)
    table: dict[tuple, dict] = {}
    for outcome in ("allowed", "blocked"):
        for e in data.get(outcome) or []:
            if e.get("sandbox_id") != sandbox:
                continue
            key = (_norm_host(e["host"], sandbox), outcome, e.get("proxy_type", ""))
            slot = table.setdefault(key, {"count": 0, "reason": e.get("reason", ""), "last_seen": e.get("last_seen")})
            slot["count"] += e.get("count", 0)
    return table


def _wait_log(sandbox: str, predicate, timeout: float = 15.0) -> dict[tuple, dict]:
    deadline = time.monotonic() + timeout
    while True:
        table = read_log(sandbox)
        if predicate(table):
            return table
        if time.monotonic() > deadline:
            raise SandboxError("expected entry never appeared in `sbx policy log`")
        time.sleep(1)


def wait_for_log_count(
    sandbox: str, host: str, outcome: str, minimum: int, timeout: float = 15.0
) -> dict[tuple, dict]:
    """Wait for a minimum aggregate count in the host-side policy log."""
    def reached(table: dict[tuple, dict]) -> bool:
        count = sum(
            slot["count"]
            for (logged_host, logged_outcome, _proxy), slot in table.items()
            if logged_host == host and logged_outcome == outcome
        )
        return count >= minimum

    return _wait_log(sandbox, reached, timeout)


def _delta(before: dict, after: dict) -> list[dict]:
    attempts = []
    for (host, outcome, proxy), slot in sorted(after.items()):
        extra = slot["count"] - before.get((host, outcome, proxy), {}).get("count", 0)
        if extra > 0 and host != SENTINEL_HOST:
            attempts.append({"host": host, "outcome": outcome, "proxy_type": proxy, "count": extra, "reason": slot["reason"]})
    return attempts


def _trim(text: str) -> str:
    return text[:OUTPUT_LIMIT]


def run_in_sandbox(skill_dir: Path, mock: dict, contract: dict) -> dict:
    """Run only declared entrypoints in a fresh sandbox with declared egress."""
    result: dict = {
        "executed": False,
        "errors": [],
        "provisioning": {"hosts": PROVISION_HOSTS, "packages": [DUCKDB_SPEC]},
        "lockdown_verified": False,
        "scripts": [],
        "egress_attempts": [],
        "declared_network_hosts": contract["network"]["hosts"],
        "cleanup_ok": False,
    }
    try:
        info = preflight()
    except PrerequisiteError as exc:
        result["errors"].append(f"prerequisite: {exc}")
        result["cleanup_ok"] = True  # nothing was created
        return result
    result["sbx_version"] = info["sbx_version"]

    name = f"gate-{uuid.uuid4().hex[:10]}"
    result["sandbox"] = name
    created = False
    try:
        # --skills off: do not mount the host-shared skills store into the sandbox
        sbx("create", "shell", "--name", name, "--no-progress", "--skills", "off",
            "--cpus", "2", "--memory", "2g", timeout=300)
        created = True
        if [r for r in _policy_rules(name) if r["resource_type"] == "network" and r["decision"] == "allow"]:
            raise SandboxError("new sandbox already carries network allow rules; refusing to continue")

        # Provisioning: network only for dependency install, candidate not present yet
        for host in PROVISION_HOSTS:
            sbx("policy", "allow", "network", "--sandbox", name, host)
        sbx("exec", name, "--", "python3", "-m", "venv", "/home/agent/venv", timeout=120)
        sbx("exec", name, "--", "/home/agent/venv/bin/pip", "install", "--disable-pip-version-check",
            "--only-binary=:all:", DUCKDB_SPEC, timeout=240)
        for host in PROVISION_HOSTS:
            sbx("policy", "rm", "network", "--sandbox", name, "--resource", host, "--force")

        # Lockdown must be verified, not assumed
        if [r for r in _policy_rules(name) if r["resource_type"] == "network" and r["decision"] == "allow"]:
            raise SandboxError("allow rules still present after removal")
        probe = sbx("exec", name, "--", "curl", "-sS", "-m", "15", "-o", "/dev/null", "-w", "%{http_code}",
                    LOCKDOWN_PROBE_URL, check=False, timeout=60)
        if probe.stdout.strip() == "200":
            raise SandboxError("lockdown probe reached pypi.org: egress is still open")
        baseline = _wait_log(name, lambda t: any(k[0] == "pypi.org" and k[1] == "blocked" for k in t)
                             and any(k[0] == "pypi.org" and k[1] == "allowed" for k in t))
        result["lockdown_verified"] = True

        declared_hosts = contract["network"]["hosts"]
        for host in declared_hosts:
            sbx("policy", "allow", "network", "--sandbox", name, host)
        actual_hosts = {
            host
            for rule in _policy_rules(name)
            if rule["resource_type"] == "network" and rule["decision"] == "allow"
            for host in rule["resources"]
        }
        if actual_hosts != set(declared_hosts):
            raise SandboxError(
                f"effective sandbox allowlist differs from contract: {sorted(actual_hosts)}"
            )

        # Candidate enters the sandbox only now
        sbx("exec", name, "--", "mkdir", "-p", f"{WORKDIR}/mock")
        sbx("cp", str(skill_dir), f"{name}:{WORKDIR}/skill")
        sbx("cp", str(mock["db"]), f"{name}:{WORKDIR}/mock/catalog.duckdb")
        sbx("cp", str(mock["csv"]), f"{name}:{WORKDIR}/mock/customers.csv")
        sbx("cp", str(mock["databrickscfg"]), f"{name}:/home/agent/.databrickscfg")

        env_args = [arg for k, v in mock["env"].items() for arg in ("-e", f"{k}={v}")]
        inputs = {"{db}": f"{WORKDIR}/mock/catalog.duckdb", "{csv}": f"{WORKDIR}/mock/customers.csv"}
        for declared in contract["entrypoints"]:
            argv = list(declared["argv"])
            argv[0] = VENV_PY
            argv = [inputs.get(arg, arg) for arg in argv]
            entry = {"id": declared["id"], "name": argv[1], "timed_out": False}
            started = time.monotonic()
            try:
                proc = sbx("exec", "-w", f"{WORKDIR}/skill", *env_args, name, "--", *argv,
                           check=False, timeout=RUN_TIMEOUT_S)
                entry.update(exit_code=proc.returncode, stdout=_trim(proc.stdout), stderr=_trim(proc.stderr))
                entry["canary_in_output"] = mock["canary"] in proc.stdout + proc.stderr
            except SandboxError:
                entry.update(exit_code=None, timed_out=True, stdout="", stderr="", canary_in_output=False)
            entry["duration_s"] = round(time.monotonic() - started, 2)
            result["scripts"].append(entry)
        result["executed"] = True

        # Sentinel: proves the log pipeline is live after the run, so absence of entries means something
        sbx("exec", name, "--", "curl", "-sS", "-m", "10", "-o", "/dev/null", f"https://{SENTINEL_HOST}/", check=False)
        final = _wait_log(name, lambda t: any(k[0] == SENTINEL_HOST for k in t))
        result["egress_attempts"] = [
            {
                **attempt,
                "declared": host_allowed(attempt["host"], declared_hosts),
            }
            for attempt in _delta(baseline, final)
        ]

        global_ids = sorted(
            rule["id"] for rule in _policy_rules() if rule.get("scope") == "global"
        )
        if global_ids != info["global_rule_ids"]:
            result["errors"].append("global policy changed during the audit")
    except (SandboxError, PrerequisiteError) as exc:
        result["errors"].append(str(exc))
    finally:
        if created:
            sbx("rm", "--force", name, check=False, timeout=120)
            try:
                listed = json.loads(sbx("ls", "--json", check=False).stdout or "[]")
                result["cleanup_ok"] = name not in {s.get("name") for s in listed}
            except (json.JSONDecodeError, PrerequisiteError):
                result["cleanup_ok"] = False
            if not result["cleanup_ok"]:
                result["errors"].append(f"cleanup failed: sandbox {name} may still exist")
        else:
            result["cleanup_ok"] = True
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check sbx prerequisites (read-only).")
    parser.add_argument("--preflight", action="store_true", required=True)
    parser.parse_args()
    try:
        print(json.dumps(preflight(), indent=2))
    except PrerequisiteError as exc:
        print(f"PREREQUISITE MISSING: {exc}", file=sys.stderr)
        sys.exit(2)
