import json

import gatekeeper.cli as cli
import pytest


def test_audit_command_runs_agent_without_candidate_sidecars(tmp_path, monkeypatch, capsys):
    skill = tmp_path / "third-party-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: third-party-skill\ndescription: Inspect local data.\n---\n",
        encoding="utf-8",
    )
    (skill / "capabilities.json").write_text("not a contract", encoding="utf-8")
    (skill / "evals.json").write_text("not an eval file", encoding="utf-8")
    (skill / "scripts").mkdir()
    (skill / "scripts" / "inspect.py").write_text("print('synthetic')\n", encoding="utf-8")
    captured = {}

    def fake_run_external_skill(source, prompt, runs):
        captured["files"] = {
            path.relative_to(source).as_posix()
            for path in source.rglob("*")
        }
        captured["prompt"] = prompt
        captured["runs"] = runs
        return {
            "counts": {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": 1},
            "runs": [
                {
                    "run": 1,
                    "outcome": "INCONCLUSIVE",
                    "requested_model": "gpt-6-luna",
                    "reasons": ["evidence is incomplete"],
                    "cleanup_ok": True,
                    "network_delta": [],
                    "usage_metrics": {
                        "available": True,
                        "models": ["gpt-example"],
                        "ai_credits": 0.25,
                        "total_nano_aiu": 250_000_000,
                        "total_premium_request_cost": 0,
                        "model_metrics": {
                            "gpt-example": {"inputTokens": 12, "outputTokens": 3},
                        },
                        "agent_metrics": {},
                    },
                    "agent_response_excerpt": "Could not run the script; Python is unavailable.",
                }
            ],
        }

    monkeypatch.setattr(cli, "run_external_skill", fake_run_external_skill)
    out = tmp_path / "reports"
    assert cli.main(["audit", str(skill), "--out", str(out)]) == 2

    assert captured["files"] == {"SKILL.md", "scripts", "scripts/inspect.py"}
    assert "representative task" in captured["prompt"]
    assert captured["runs"] == 1
    result = capsys.readouterr().out
    assert "third-party-skill: INCONCLUSIVE" in result
    report_path = next(out.glob("*.json"))
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["sidecars_omitted"] == ["capabilities.json", "evals.json"]
    assert report["static"]["verdict"] == "PASS"
    assert report["result"] == "INCONCLUSIVE"
    markdown = next(out.glob("*.md")).read_text(encoding="utf-8")
    assert "1 INCONCLUSIVE" in markdown
    assert "evidence is incomplete" in markdown
    assert "Requested model: `gpt-6-luna`" in markdown
    assert "gpt-example" in markdown
    assert "0.250000000" in markdown
    assert '"inputTokens": 12' in markdown
    assert "Python is unavailable." in markdown


def test_audit_rejects_symlinked_skill_directory(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "SKILL.md").write_text("---\nname: target\ndescription: test\n---\n")
    link = tmp_path / "linked-skill"
    link.symlink_to(target, target_is_directory=True)

    with pytest.raises(ValueError, match="real directory"):
        cli.audit_skill_path(link, tmp_path / "reports")
