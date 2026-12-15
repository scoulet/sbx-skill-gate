"""Admission gate entry point: python -m gatekeeper.gate <skill-dir>

Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE (both 1 and 2 block admission).
"""

import argparse
import shutil
import signal
import sys
import tempfile
from pathlib import Path

from gatekeeper.report import build_report, write_report
from gatekeeper.sandbox_runner import has_symlink, hash_skill, run_in_sandbox, stage_skill
from gatekeeper.static_audit import audit_skill
from mock_env.build import build


def audit(skill_dir: Path, out_dir: Path) -> dict:
    work = Path(tempfile.mkdtemp(prefix="skillgate-"))
    try:
        snapshot = stage_skill(skill_dir, work / "skill")  # one snapshot: audited, hashed, executed
        digest = hash_skill(snapshot)
        static = audit_skill(snapshot)
        if has_symlink(snapshot):
            sandbox = {"skipped": "symbolic link in Skill (never copied into a sandbox)", "errors": []}
        else:
            sandbox = run_in_sandbox(snapshot, build(work / "mock"))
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
    args = parser.parse_args()
    if not (args.skill_dir / "SKILL.md").is_file():
        print(f"not a Skill directory (no SKILL.md): {args.skill_dir}", file=sys.stderr)
        sys.exit(2)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))  # run cleanup on SIGTERM

    report = audit(args.skill_dir, args.out)
    print(f"{report['skill']['name']}  {report['skill']['sha256'][:19]}…  ->  {report['verdict']}")
    for reason in report["reasons"]:
        print(f"  - {reason}")
    print(f"  report: {report['paths'][1]}")
    sys.exit(report["exit_code"])


if __name__ == "__main__":
    main()
