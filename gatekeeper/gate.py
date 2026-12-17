"""Admission gate entry point: python -m gatekeeper.gate <skill-dir>

Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE (both 1 and 2 block admission).
"""

import argparse
import shutil
import signal
import sys
import tempfile
from pathlib import Path

from gatekeeper.contract import host_pattern_allowed, validate_network_allowlist
from gatekeeper.report import build_report, write_report
from gatekeeper.sandbox_runner import has_symlink, hash_skill, run_in_sandbox, stage_skill
from gatekeeper.static_audit import audit_skill
from mock_env.build import build


def audit(skill_dir: Path, out_dir: Path, org_allowlist_file: Path | None = None) -> dict:
    work = Path(tempfile.mkdtemp(prefix="skillgate-"))
    try:
        snapshot = stage_skill(skill_dir, work / "skill")  # one snapshot: audited, hashed, executed
        digest = hash_skill(snapshot)
        static = audit_skill(snapshot)
        org_hosts, org_errors = validate_network_allowlist(org_allowlist_file)
        static["findings"].extend(org_errors)
        static["organization_network_allowlist"] = org_hosts
        requested_hosts = (
            static["capabilities"]["network"]["hosts"]
            if static["capabilities"] is not None
            else []
        )
        unauthorized = [host for host in requested_hosts if not host_pattern_allowed(host, org_hosts)]
        for host in unauthorized:
            static["findings"].append({
                "severity": "HIGH",
                "rule": "ORG-NETWORK-NOT-ALLOWED",
                "file": "capabilities.json",
                "line": 1,
                "message": f"Network host is not approved by the organization: {host}",
                "excerpt": host,
            })
        if any(finding["severity"] == "HIGH" for finding in static["findings"]):
            static["verdict"] = "FAIL"
        if has_symlink(snapshot):
            sandbox = {"skipped": "symbolic link in Skill (never copied into a sandbox)", "errors": []}
        elif static["capabilities"] is None:
            sandbox = {
                "skipped": "required capability contract is missing or invalid",
                "errors": [],
                "cleanup_ok": True,
            }
        elif org_errors or unauthorized:
            sandbox = {
                "skipped": "requested network capability is not approved by organization",
                "errors": [],
                "cleanup_ok": True,
            }
        else:
            sandbox = run_in_sandbox(snapshot, build(work / "mock"), static["capabilities"])
        sandbox["hash_changed"] = hash_skill(snapshot) != digest or hash_skill(skill_dir) != digest
        report = build_report(skill_dir.name, digest, static, sandbox)
        report["paths"] = [str(p) for p in write_report(out_dir, report)]
        return report
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("skill_dir", type=Path)
    parser.add_argument("--out", type=Path, default=Path("reports"))
    parser.add_argument("--org-allowlist", type=Path)
    args = parser.parse_args()
    if not (args.skill_dir / "SKILL.md").is_file():
        print(f"not a Skill directory (no SKILL.md): {args.skill_dir}", file=sys.stderr)
        sys.exit(2)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))  # run cleanup on SIGTERM

    report = audit(args.skill_dir, args.out, args.org_allowlist)
    print(f"{report['skill']['name']}  {report['skill']['sha256'][:19]}…  ->  {report['verdict']}")
    for reason in report["reasons"]:
        print(f"  - {reason}")
    print(f"  report: {report['paths'][1]}")
    sys.exit(report["exit_code"])


if __name__ == "__main__":
    main()
