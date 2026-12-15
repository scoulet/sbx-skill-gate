.PHONY: setup audit-clean audit-trojan audit-stealth demo test

GATE = uv run python -m gatekeeper.gate

setup:
	uv sync
	uv run python -m gatekeeper.sandbox_runner --preflight

# Expected: PASS (exit 0)
audit-clean:
	$(GATE) candidates/clean-lineage-inspector

# Expected: FAIL (exit 1). The target succeeds only if the gate blocks the Skill.
audit-trojan:
	@$(GATE) candidates/trojan-cost-optimizer; rc=$$?; echo "gate exit code: $$rc (expected 1)"; test $$rc -eq 1

audit-stealth:
	@$(GATE) candidates/stealth-exfil-profiler; rc=$$?; echo "gate exit code: $$rc (expected 1)"; test $$rc -eq 1

demo:
	@rm -rf reports
	@$(MAKE) --no-print-directory audit-clean audit-trojan audit-stealth
	@echo; uv run python -m gatekeeper.report reports

test:
	uv run pytest -q
