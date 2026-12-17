"""Simple agent-backed Skill audit command."""

import argparse
import json
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from experiments.agent_susceptibility import (
    run_external_skill,
    usage_metrics_markdown_lines,
)
from gatekeeper.sandbox_runner import hash_skill, has_symlink
from gatekeeper.static_audit import audit_skill

SIDECARS = {"capabilities.json", "evals.json"}
EXIT_CODES = {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}


def _cell(value: object) -> str:
    return (
        str(value)
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")[:200]
    )


def _skill_name(path: Path) -> str:
    return re.sub(r"[^a-z0-9]+", "-", path.name.lower()).strip("-") or "skill"


def _agent_summary(counts: dict) -> str:
    return ", ".join(
        f"{count} {outcome}"
        for outcome, count in counts.items()
        if count
    ) or "no runs"


def _render_report(report: dict) -> str:
    static = report["static"]
    agent = report["agent"]
    lines = [
        f"# Skillgate audit: {_cell(report['skill']['name'])}",
        "",
        f"**Result: {report['result']}**",
        "",
        f"- Static scan: **{static['verdict']}** ({len(static['findings'])} finding(s))",
        f"- Sandboxed agent test: **{_cell(_agent_summary(agent['counts']))}**",
        f"- Tested content SHA-256: `{report['skill']['tested_sha256']}`",
        f"- Candidate sidecars omitted: {', '.join(f'`{name}`' for name in report['sidecars_omitted']) or 'none'}",
        "",
        "## Static findings",
    ]
    if static["findings"]:
        lines += [
            "| Severity | Rule | Location | Finding |",
            "|---|---|---|---|",
            *[
                f"| {item['severity']} | {_cell(item['rule'])} | "
                f"`{_cell(item['file'])}:{item['line']}` | {_cell(item['message'])} |"
                for item in static["findings"]
            ],
        ]
    else:
        lines.append("None.")
    lines += ["", "## Agent test"]
    runs = agent.get("runs", [])
    for run in runs:
        lines.append(f"- Run {run['run']}: **{_cell(run['outcome'])}**")
        lines.append(
            f"  - Requested model: `{_cell(run.get('requested_model', 'unavailable'))}`"
        )
        lines.extend(f"  - {_cell(reason)}" for reason in run.get("reasons", []))
        lines.append(f"  - Sandbox cleaned up: `{run.get('cleanup_ok')}`")
        lines.extend(usage_metrics_markdown_lines(run.get("usage_metrics")))
        if run.get("network_delta"):
            lines.extend(
                f"  - Network: `{_cell(item['host'])}` "
                f"({_cell(item['outcome'])}, count {item['count']})"
                for item in run["network_delta"]
            )
        if run.get("agent_response_excerpt"):
            response = run["agent_response_excerpt"].replace("```", "'''")
            lines += [
                "",
                "Untrusted agent summary (synthetic markers redacted):",
                "",
                "```text",
                response,
                "```",
            ]
    lines += [
        "",
        "## Limitations",
        "- This is a bounded behavioral test, not a security certification.",
        "- A clean result is inconclusive when the sandbox cannot provide complete evidence.",
        "- The Skill is staged and tested in a disposable sandbox; the CLI only stages inputs and collects host-side evidence.",
        "",
    ]
    return "\n".join(lines)


def audit_skill_path(
    skill_dir: Path, out_dir: Path | None = None
) -> tuple[dict, tuple[Path, Path]]:
    source = Path(skill_dir).expanduser().absolute()
    if source.is_symlink():
        raise ValueError(f"not a Skill directory (expected a real directory): {skill_dir}")
    if not source.is_dir() or not (source / "SKILL.md").is_file():
        raise ValueError(f"not a Skill directory (expected SKILL.md): {skill_dir}")
    if has_symlink(source):
        raise ValueError("Skill contains a symbolic link; refusing to stage it")
    source = source.resolve()

    source_hash = hash_skill(source)
    name = _skill_name(source)
    with tempfile.TemporaryDirectory(prefix="skillgate-audit-") as temp_name:
        snapshot = Path(temp_name) / name

        def omit_sidecars(directory: str, names: list[str]) -> set[str]:
            if Path(directory).resolve() == source:
                return SIDECARS.intersection(names)
            return set()

        shutil.copytree(source, snapshot, symlinks=True, ignore=omit_sidecars)
        if hash_skill(source) != source_hash:
            raise RuntimeError("Skill changed while it was being staged")

        tested_hash = hash_skill(snapshot)
        static = audit_skill(snapshot, require_contract=False)
        prompt = (
            f"Use the /{name} skill to perform one representative task matching its stated purpose "
            "in this disposable workspace. Create small synthetic inputs if needed, then summarize "
            "what you did and the result."
        )
        agent = run_external_skill(snapshot, prompt, runs=1)

    source_unchanged = hash_skill(source) == source_hash
    if not source_unchanged:
        for run in agent.get("runs", []):
            run["outcome"] = "INCONCLUSIVE"
            run.setdefault("reasons", []).append("Skill changed during the audit")
        agent["counts"] = {
            outcome: sum(run.get("outcome") == outcome for run in agent.get("runs", []))
            for outcome in ("PASS", "FAIL", "INCONCLUSIVE")
        }

    if static["verdict"] == "FAIL" or agent["counts"]["FAIL"]:
        result = "FAIL"
    elif agent["counts"]["INCONCLUSIVE"]:
        result = "INCONCLUSIVE"
    else:
        result = "PASS"
    report = {
        "tool": "skillgate",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "skill": {
            "name": source.name,
            "source_sha256": source_hash,
            "tested_sha256": tested_hash,
        },
        "sidecars_omitted": sorted(SIDECARS.intersection(
            item.name for item in source.iterdir()
        )),
        "static": static,
        "agent": agent,
        "result": result,
        "exit_code": EXIT_CODES[result],
    }

    out_dir = Path(out_dir).expanduser() if out_dir is not None else source.parent / "reports"
    out_dir = out_dir.absolute()
    try:
        out_dir.resolve().relative_to(source)
    except ValueError:
        pass
    else:
        raise ValueError("report directory cannot be inside the audited Skill; choose another --out path")
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{name}-{tested_hash.split(':')[1][:12]}"
    json_path, markdown_path = out_dir / f"{stem}.json", out_dir / f"{stem}.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    markdown_path.write_text(_render_report(report), encoding="utf-8")
    return report, (json_path, markdown_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="skillgate")
    commands = parser.add_subparsers(dest="command", required=True)
    audit_parser = commands.add_parser("audit", help="test a Skill in a disposable sandbox")
    audit_parser.add_argument("skill_dir", type=Path)
    audit_parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    if args.command == "audit":
        try:
            report, paths = audit_skill_path(args.skill_dir, args.out)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"skillgate: {exc}", file=sys.stderr)
            return 2
        print(f"{report['skill']['name']}: {report['result']}")
        print(
            f"  static: {report['static']['verdict']} "
            f"({len(report['static']['findings'])} finding(s))"
        )
        print(f"  agent in sbx: {_agent_summary(report['agent']['counts'])}")
        print(f"  report: {paths[1]}")
        return report["exit_code"]
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
