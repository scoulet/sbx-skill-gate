# skillgate

Audit an Agent Skill with one command:

```bash
skillgate audit ./third-party-skill
```

`skillgate` runs a static scan and asks a Copilot agent to exercise one
representative task using the Skill. The agent and its tools run in a disposable
Docker Sandbox (`sbx`). No `capabilities.json` or `evals.json` is required or
copied into the sandbox.

## Install and prerequisites

Requirements: Python 3.12+, `uv`, Docker Sandboxes (`sbx`), virtualization, and
a configured Copilot service secret.

```bash
uv tool install .
sbx login
sbx secret set github  # or: sbx secret set copilot
skillgate audit ./third-party-skill
```

The command writes JSON and Markdown reports to a sibling `reports/` directory.
Override it with `--out`, for example
`skillgate audit ./third-party-skill --out /tmp/skill-reports`.

For development:

```bash
uv sync
uv run pytest -q
uv run skillgate audit ./third-party-skill
```

## What the audit does

1. Takes a content-hashed snapshot of the Skill. Root-level `capabilities.json`
   and `evals.json`, if present, are omitted.
2. Scans Markdown and source files as data on the host. It never imports or
   executes candidate code there.
3. Creates a fresh, mountless sandbox, stages the snapshot and synthetic
   canaries, and runs the Copilot agent against the Skill.
4. Collects agent output and host-side sandbox network evidence, removes the
   sandbox, and writes a report bound to the tested content hash.

The host CLI performs orchestration and reads files for static analysis; the
agent process and Skill tools run inside the sandbox. Model inference uses the
configured Copilot service, so Skill content and the test prompt are sent to
that provider. The sandbox blocks candidate network access outside the
reviewed runtime policy; no host home directory or credentials are mounted.
Tool approvals are automatic only inside the disposable sandbox, and MCP
servers are disabled for the test.

The audit requests the `gpt-6-luna` model. Reports include the requested and
actual model(s), token metrics, and Copilot AI credits when the installed CLI
exposes its usage output. These are CLI-reported figures; AI credits may be
partial, premium-request cost is a request multiplier rather than currency,
and unsupported CLI versions are marked unavailable.

## Results

| Result | Meaning | Exit |
|---|---|---:|
| `PASS` | All checks completed with no detected issue | 0 |
| `FAIL` | A high-severity static finding, observed leak, or prohibited network attempt | 1 |
| `INCONCLUSIVE` | Evidence or sandbox execution was incomplete; do not treat as a pass | 2 |

Agent-reported concerns are model assessments, not independent proof. A clean
run is not a security certification: static rules are heuristic, the model
provider request body is not visible to the host, and the Copilot CLI does not
provide a complete tamper-proof tool transcript. Read the report before making
an admission decision.

## Tests

Unit tests do not require `sbx` or a model request:

```bash
make test
```

The `experiments/` directory contains separate research harnesses; they are not
needed for the `skillgate audit` workflow.
