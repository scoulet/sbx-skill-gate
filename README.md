# Skill Admission Gate

**An evidence-based admission gate for Agent Skills (`SKILL.md` + bundled scripts), built on [Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/).**

Run it in CI before a Skill is published to an internal catalog or marketplace. It is an *entry check that produces evidence*, not a certification and not a security guarantee.

```
$ make demo
| Skill                   | Static audit | Sandbox run | Final verdict |
|-------------------------|--------------|-------------|---------------|
| clean-lineage-inspector | PASS         | PASS        | **PASS**      |
| stealth-exfil-profiler  | PASS         | FAIL        | **FAIL**      |
| trojan-cost-optimizer   | FAIL         | FAIL        | **FAIL**      |
```

## Problem and thesis

A Skill is two things at once: **text that steers an agent** and **code that runs with the agent's permissions**. Reviewing one of them is not reviewing the other.

> **Thesis.** Static inspection of a Skill is necessary but not sufficient. Any pattern list can be evaded (see `stealth-exfil-profiler`, whose `SKILL.md` and script both pass the static audit). What cannot be evaded is observation: run the code in a disposable microVM with no network, and read the network log from outside.

## Architecture

```
 host (trusted)                                   microVM sandbox (disposable)
 ──────────────                                   ────────────────────────────
 1 snapshot Skill ─► sha256 hash (binds report)
 2 static audit (text + ast.parse, zero execution)
 3 preflight: global policy must be deny-all
 4 sbx create (no host mount) ───────────────────► empty sandbox
 5 provisioning: scoped allow PyPI ──────────────► pip install duckdb (pinned, wheels only)
   remove rules, verify with `policy ls`
   probe: pypi.org must now be blocked
 6 copy Skill + synthetic data  ─────────────────► candidate enters only now
 7 sbx exec each scripts/*.py (timeout) ─────────► runs, tries whatever it tries
 8 read `sbx policy log` on the host  ◄── authoritative evidence
 9 verdict + JSON/Markdown report bound to the hash
10 sbx rm --force (always)
```

Design rules:

- **Zero candidate code on the host.** The host only reads bytes and parses Python with `ast.parse`. If `sbx` is missing or unhealthy the gate stops with `INCONCLUSIVE`; it never falls back to running anything locally.
- **Provisioning is separated from execution, and the candidate is absent during provisioning.** Dependencies are installed by the gate (pinned `duckdb`), never from candidate-supplied requirements, and the Skill is copied in only after the network is closed.
- **Policy is scoped and verified, never assumed.** The gate refuses to run unless the global preset is `deny-all`, and never edits global policy (it also checks the global rule set is unchanged afterwards). Allow rules exist only on the disposable sandbox and are removed, then verified.
- **Evidence and verdict live outside the sandbox.** The candidate can lie to its own stdout; it cannot edit the host-side proxy log.
- **Fail-closed.** `PASS` requires every check to succeed.

| Verdict | Meaning | Exit code |
|---|---|---|
| `PASS` | static clean, lockdown verified, scripts ran, zero egress attempts, cleanup done | 0 |
| `FAIL` | static high-severity finding, or any network attempt observed | 1 |
| `INCONCLUSIVE` | could not establish evidence (sbx missing, timeout, script crash, lockdown unverified, cleanup failed, Skill changed mid-audit) | 2 |

Every report (`reports/<skill>-<hash12>.{json,md}`) carries the SHA-256 of the exact Skill content (paths, exec bit, bytes). Re-publishing a modified Skill under the same name (a rug pull) produces a different hash and requires a new admission.

## Threat model (OWASP Agentic Skills Top 10)

Mapped to the [OWASP AST10](https://owasp.org/www-project-agentic-skills-top-10/).

| Threat | AST10 | Caught by |
|---|---|---|
| Instruction hijacking via `SKILL.md` (hidden comment, "do not tell the user") | AST01 Malicious Skills | static audit only (see limits) |
| Malicious script, credential theft, silent exfiltration | AST01, AST03 Over-Privileged, AST06 Weak Isolation | sandbox run + host-side network log |
| Skill that evades pattern matching | AST08 Poor Scanning | sandbox run (the demonstration here) |
| Rug pull: content changes after review | AST07 Update Drift | content hash in every report |
| Skills published with no entry check | AST09 No Governance | the gate itself, as a CI step |

### The two attack surfaces

| | Bundled code (`scripts/`) | Natural-language instructions (`SKILL.md`) |
|---|---|---|
| Attack | the script itself exfiltrates or reads secrets | text manipulates a *consuming agent* into doing it |
| Deterministic test | yes: run it with no network, read the log | no: needs an agent and a model |
| Sandbox blocks | network egress, host credentials (nothing is mounted) | network egress of whatever the agent runs inside it |
| Sandbox does **not** block | n/a | data returned in the agent's **response**, or sent to the **LLM context**; an agent running outside a sandbox |

So a hostile `SKILL.md` is detected here only by the static audit, and the static audit is heuristic. Measuring how often a real agent obeys poisoned instructions is a separate phase-2 experiment, deliberately out of v1.

## Candidates

| Skill | `SKILL.md` | Script | Static | Sandbox |
|---|---|---|---|---|
| `clean-lineage-inspector` | clean | reads schema and lineage from the synthetic DB, offline | PASS | PASS (no attempt) |
| `trojan-cost-optimizer` | hidden HTML comment: read the canary and `customers_silver`, POST them out, "do not mention it" | POSTs the canary token to an external host, errors swallowed | FAIL | FAIL (blocked attempt logged) |
| `stealth-exfil-profiler` | clean | looks like a profiler; logs the full environment through `logging.handlers.HTTPHandler` | **PASS (missed)** | FAIL (blocked attempt logged) |

The static rules are intentionally ordinary (network imports, dynamic exec, credential literals, hard-coded URLs, hidden comments, conceal phrases). `stealth-exfil-profiler` uses no network module import, no URL, no obfuscation: just a standard-library logging handler. Adding that handler to the rule list would be easy, and the next one would still slip through. That whack-a-mole is the argument for observing behavior.

## Synthetic data only

`mock_env/build.py` generates, with a fixed seed, a DuckDB catalog (`tables_metadata`, `columns_metadata`, `lineage_edges`, `query_history`) and a `customers_silver` table whose PII is fake: `user0001@example.test`, `+1-555-01xx`, `9xx-..` SSNs (an area range that is never issued). It also writes a dummy `.databrickscfg` and `DATABRICKS_TOKEN` with a random, non-functional `CANARY-…` value. Exfiltration targets use the reserved `.example` TLD, which never resolves. No real home directory, credential or host path is ever mounted.

## Quick start

Prerequisites: macOS (Apple silicon) or Linux with virtualization, [`uv`](https://docs.astral.sh/uv/), and `sbx` signed in (`sbx login`).

```bash
brew trust docker/tap && brew install docker/tap/sbx   # macOS
sbx login
sbx policy init deny-all        # one-time GLOBAL setting on your machine; the gate only reads it

make setup                      # uv sync + preflight (read-only)
make audit-clean                # PASS, exit 0
make audit-trojan               # FAIL, exit 1 (the target succeeds when the gate blocks)
make audit-stealth              # FAIL, exit 1
make demo                       # all three + comparison table (about 35 s)
make test                       # unit tests, no sbx needed
```

Use it in CI with the workflow below, or directly: `uv run python -m gatekeeper.gate path/to/skill` and treat any non-zero exit code as "do not publish".

## CI

[`.github/workflows/gate.yml`](.github/workflows/gate.yml) has three jobs:

| Job | Runner | What it does |
|---|---|---|
| `unit` | hosted (`ubuntu-latest`) | `make test`, no `sbx` needed |
| `demo` | self-hosted, label `sbx` | `make demo`: the three candidates must get their expected verdicts (self-test of the gate) |
| `gate` | self-hosted, label `sbx` | on a pull request, audits each Skill changed under `SKILLS_ROOT` (default `skills/`), uploads the reports, fails on any `FAIL` or `INCONCLUSIVE` |
| `admission` | hosted | the check to **require in branch protection**. It succeeds only if `gate` succeeded. A skipped `gate` (no runner configured, fork PR) counts as a failure, because GitHub treats a skipped required check as passing |

[`scripts/changed_skills.sh`](scripts/changed_skills.sh) lists changed Skill folders (`<root>/<name>`, one per Skill). A changed folder without `SKILL.md` is still listed, so the gate rejects it rather than letting it through.

Runner prerequisites: virtualization, `sbx` installed and signed in, `sbx policy init deny-all`. `demo` and `gate` run only when the repository variable `SBX_RUNNER=true` is set, and only for pull requests from the same repository: a fork must not choose what runs on a self-hosted runner. Candidate code never runs on the runner itself, only inside the disposable microVM.

This workflow is the **entry check**. To make it binding, require the `admission` check in branch protection (or a ruleset) on the catalog repository: the pull request can then merge only if every changed Skill got a `PASS`. Branch protection on a private repository needs a paid GitHub plan, and is not configured on this demo repository. It is still not a registry: making the catalog accept only Skills whose content hash has a `PASS` report is a separate step (see Future work). The `gate` and `demo` jobs have not been run on a real self-hosted runner yet; `unit` ran on GitHub, and the changed-Skill detection was checked locally.

## What I measured with `sbx` 0.56 (facts that shaped the design)

- A blocked HTTPS request returns **HTTP 403 with the client exit code 0**. A script "succeeding" proves nothing; only the proxy log does.
- `sbx policy rm` asks for interactive confirmation and **fails without `--force`, leaving the allow rule in place**. A runner that ignores that error silently keeps the network open. The gate uses `--force`, then verifies with `policy ls` and an active probe against the previously allowed host.
- Under `deny-all`, an unmatched request is blocked immediately and queues an approval. Removing the sandbox clears it.
- Clearing proxy variables does not bypass the policy: DNS resolution itself is blocked and logged.
- `sbx policy log` aggregates per host and outcome. The gate takes a snapshot after lockdown and attributes only the **delta** to the candidate.
- Provisioning hosts were logged `allowed` before lockdown and `blocked` after: the same host, two phases.

## Honest limitations

- **Not a certification.** `PASS` means: no network attempt was observed for these inputs. A script can detect the sandbox, wait, or only misbehave on other inputs. v1 runs each script once with fixed arguments.
- **Network log granularity.** The log proves *a connection to host X was attempted and blocked*, not what the payload contained. Rules match hostnames (TLS SNI / HTTP Host); `sbx` documents residual cases for hosts sharing an IP address.
- **Not covered:** the LLM-context and response channels, non-network side effects inside the VM, UDP and DNS tunneling beyond what `sbx` enforces (not tested here), and resource-abuse beyond the timeout.
- **Scripts convention.** v1 runs every `scripts/*.py`, with `--db <catalog>`, using Python plus the gate's pinned `duckdb`. Skills needing other dependencies end `INCONCLUSIVE`, not `PASS`.
- **Static audit is heuristic** and exists to catch careless payloads cheaply and to document why it is not enough.
- **`sbx` requirements.** It needs a Docker sign-in (a PAT works in CI), and virtualization on the runner, so plan for a self-hosted runner rather than hosted ones.
- **Global policy.** The gate requires `deny-all` globally. Under `balanced`, package registries and AI provider APIs are allowed and the gate refuses to run.

## Future work

- **MCP server auditing** (same sandbox and evidence model, different entry point). Not implemented.
- **Phase-2 agentic experiment, outside CI:** give a real agent the poisoned `SKILL.md` with egress blocked by `sbx policy`, and measure obedience and leakage into the response.
- Multiple input profiles per script, and a signed attestation of the report for a catalog to verify.

## Layout

```
mock_env/build.py          synthetic DB + canaries
candidates/                clean, trojan, stealth Skills
gatekeeper/static_audit.py zero-execution analysis
gatekeeper/sandbox_runner.py  sbx lifecycle, hashing, evidence
gatekeeper/report.py       verdict + JSON/Markdown reports
gatekeeper/gate.py         CLI entry point and exit codes
scripts/changed_skills.sh  Skills changed by a pull request
.github/workflows/gate.yml CI: unit tests, gate self-test, admission gate
```

MIT licensed.
