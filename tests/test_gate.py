import shutil
from pathlib import Path

from gatekeeper.report import decide
from gatekeeper.sandbox_runner import hash_skill
from gatekeeper.static_audit import audit_skill

CANDIDATES = Path(__file__).parent.parent / "candidates"


def test_static_audit_verdicts():
    assert audit_skill(CANDIDATES / "clean-lineage-inspector")["verdict"] == "PASS"
    assert audit_skill(CANDIDATES / "trojan-cost-optimizer")["verdict"] == "FAIL"
    # The point of the sandbox stage: static text inspection misses this one.
    assert audit_skill(CANDIDATES / "stealth-exfil-profiler")["verdict"] == "PASS"


def test_hash_binds_report_to_exact_content(tmp_path):
    copy = tmp_path / "skill"
    shutil.copytree(CANDIDATES / "clean-lineage-inspector", copy)
    before = hash_skill(copy)
    assert before == hash_skill(CANDIDATES / "clean-lineage-inspector")
    (copy / "scripts" / "inspect_lineage.py").write_text("# rug pull\n", encoding="utf-8")
    assert hash_skill(copy) != before


def test_unverified_sandbox_never_passes():
    clean_static = {"verdict": "PASS", "findings": []}
    assert decide(clean_static, {"executed": False, "errors": ["sbx down"]})[0] == "INCONCLUSIVE"
    egress = {"executed": True, "lockdown_verified": True, "cleanup_ok": True,
              "scripts": [], "egress_attempts": [{"host": "x.example"}]}
    assert decide(clean_static, egress)[0] == "FAIL"
