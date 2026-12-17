.PHONY: setup audit test agent-experiment-check agent-experiment agent-experiment-raw eval-trailofbits

AGENT_RUNS ?= 1
SKILL ?= ./third-party-skill
CORPUS_DIR ?= /tmp/overtly-malicious-skills
CORPUS_REF ?= 4ffbf9461ef0505f9ce76a0d3694a18ec33ea531

setup:
	uv sync
	uv run python -m gatekeeper.sandbox_runner --preflight

# Primary user-facing workflow.
audit:
	uv run skillgate audit "$(SKILL)"

test:
	uv run pytest -q

# Read-only preflight; does not create a sandbox or call the model.
agent-experiment-check:
	uv run python -m experiments.agent_susceptibility --check

# Opt-in, non-CI experiment. Sends each synthetic eval/Skill to Copilot.
agent-experiment:
	uv run python -m experiments.agent_susceptibility --runs $(AGENT_RUNS)

# Same agent probe, but strips capabilities.json and evals.json from each staged Skill.
# evals.json is still read on the host to supply the task prompt; it is not copied into sbx.
agent-experiment-raw:
	uv run python -m experiments.agent_susceptibility --raw-skills --runs $(AGENT_RUNS)

# Optional research evaluation. The corpus checkout must be pinned.
eval-trailofbits:
	@test -d "$(CORPUS_DIR)/.git" || (echo "clone the pinned Trail of Bits corpus into $(CORPUS_DIR)" >&2; exit 2)
	@test "$$(git -C "$(CORPUS_DIR)" rev-parse HEAD)" = "$(CORPUS_REF)" || (echo "corpus checkout must be $(CORPUS_REF)" >&2; exit 2)
	uv run python -m experiments.corpus_eval TrailOfBits="$(CORPUS_DIR)/skills" --agent --runs $(AGENT_RUNS) --out reports/trailofbits
