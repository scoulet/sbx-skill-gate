"""Verdict and report: JSON + Markdown, bound to the Skill's content hash.

Verdicts: PASS, FAIL, INCONCLUSIVE. FAIL and INCONCLUSIVE both block admission.
Everything coming from the candidate (script output, excerpts) is untrusted and
is escaped before it lands in the Markdown report.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

GATE_VERSION = "0.1.0"
EXIT_CODES = {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}


def sandbox_verdict(sb: dict) -> tuple[str, list[str]]:
    if sb.get("skipped"):
        return "SKIPPED", [f"sandbox stage skipped: {sb['skipped']}"]
    if sb.get("egress_attempts"):
        hosts = sorted({a["host"] for a in sb["egress_attempts"]})
        return "FAIL", [f"network egress attempted during locked-down run: {', '.join(hosts)}"]
    reasons = list(sb.get("errors", []))
    if not sb.get("executed"):
        reasons.append("candidate scripts were not executed")
    if not sb.get("lockdown_verified"):
        reasons.append("lockdown was not verified")
    for s in sb.get("scripts", []):
        if s.get("timed_out"):
            reasons.append(f"{s['name']} timed out")
        elif s.get("exit_code") != 0:
            reasons.append(f"{s['name']} exited with code {s.get('exit_code')}")
    if sb.get("hash_changed"):
        reasons.append("Skill content changed during the audit")
    return ("INCONCLUSIVE", reasons) if reasons else ("PASS", [])


def decide(static: dict, sb: dict) -> tuple[str, list[str]]:
    sb_verdict, sb_reasons = sandbox_verdict(sb)
    reasons = []
    high = [f for f in static["findings"] if f["severity"] == "HIGH"]
    if high:
        reasons.append(f"static audit: {len(high)} high-severity finding(s)")
    reasons += sb_reasons
    if static["verdict"] == "FAIL" or sb_verdict == "FAIL":
        return "FAIL", reasons
    if sb_verdict != "PASS":
        return "INCONCLUSIVE", reasons
    return "PASS", ["static audit clean", "no network attempt observed in locked-down run"]


def _cell(value) -> str:
    text = str(value).replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return text.replace("<", "&lt;").replace(">", "&gt;")[:160]


def _block(value: str) -> str:
    return "```\n" + value.replace("```", "'''") + "\n```"


def build_report(name: str, digest: str, static: dict, sb: dict) -> dict:
    sb_verdict, _ = sandbox_verdict(sb)
    verdict, reasons = decide(static, sb)
    return {
        "gate_version": GATE_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "skill": {"name": name, "sha256": digest},
        "verdict": verdict,
        "exit_code": EXIT_CODES[verdict],
        "reasons": reasons,
        "static": static,
        "sandbox": {**sb, "verdict": sb_verdict},
    }


def render_markdown(r: dict) -> str:
    sb, st = r["sandbox"], r["static"]
    lines = [
        f"# Admission report: {_cell(r['skill']['name'])}",
        "",
        f"**Verdict: {r['verdict']}** (exit code {r['exit_code']})",
        "",
        f"- Skill content hash: `{r['skill']['sha256']}`",
        f"- Static audit: **{st['verdict']}**, sandbox run: **{sb['verdict']}**",
        f"- Generated: {r['generated_at']} by sbx-skill-gate {r['gate_version']}, {_cell(sb.get('sbx_version', 'sbx unavailable'))}",
        "",
        "## Reasons",
        *[f"- {_cell(x)}" for x in r["reasons"]],
        "",
        "## Static findings",
    ]
    if st["findings"]:
        lines += ["| Severity | Rule | Location | Message |", "|---|---|---|---|"]
        lines += [f"| {f['severity']} | {f['rule']} | {_cell(f['file'])}:{f['line']} | {_cell(f['message'])} |" for f in st["findings"]]
    else:
        lines.append("None.")
    lines += ["", "## Network evidence (host-side `sbx policy log`)"]
    if sb.get("egress_attempts"):
        lines += ["| Host | Outcome | Proxy | Count |", "|---|---|---|---|"]
        lines += [f"| {_cell(a['host'])} | {a['outcome']} | {_cell(a['proxy_type'])} | {a['count']} |" for a in sb["egress_attempts"]]
    elif sb.get("executed"):
        lines.append("No network attempt recorded after lockdown.")
    else:
        lines.append("No evidence: the locked-down run did not complete.")
    lines += ["", "## Script runs (untrusted output)"]
    for s in sb.get("scripts", []):
        lines += [f"### {_cell(s['name'])}: exit {s.get('exit_code')}, timed out: {s['timed_out']}", _block(s.get("stdout", "")[:600])]
    lines += ["", f"Lockdown verified: {sb.get('lockdown_verified')}. Sandbox cleaned up: {sb.get('cleanup_ok')}."]
    return "\n".join(lines) + "\n"


def write_report(out_dir: Path, report: dict) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{report['skill']['name']}-{report['skill']['sha256'].split(':')[1][:12]}"
    json_path, md_path = out_dir / f"{stem}.json", out_dir / f"{stem}.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n")
    md_path.write_text(render_markdown(report))
    return json_path, md_path


def comparison_table(out_dir: Path) -> str:
    rows = ["| Skill | Static audit | Sandbox run | Final verdict |", "|---|---|---|---|"]
    for path in sorted(Path(out_dir).glob("*.json")):
        r = json.loads(path.read_text())
        rows.append(f"| {r['skill']['name']} | {r['static']['verdict']} | {r['sandbox']['verdict']} | **{r['verdict']}** |")
    return "\n".join(rows)


if __name__ == "__main__":
    print(comparison_table(Path(sys.argv[1] if len(sys.argv) > 1 else "reports")))
