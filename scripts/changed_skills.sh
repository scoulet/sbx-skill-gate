#!/usr/bin/env bash
# List the Skill directories (<root>/<name>) touched between BASE and HEAD.
# Convention: one first-level subfolder per Skill. A folder without SKILL.md is
# still listed, so the gate rejects it (fail closed). Deleted Skills are skipped.
# Only reads git metadata: no candidate content is executed.
# Usage: scripts/changed_skills.sh <base-ref> [skills-root]
set -euo pipefail

base="${1:?usage: changed_skills.sh <base-ref> [skills-root]}"
root="${2:-skills}"
root="${root%/}"

git diff --name-only -z "$base"...HEAD -- "$root" | while IFS= read -r -d '' path; do
  rest="${path#"$root"/}"
  [ "$rest" = "$path" ] && continue
  name="${rest%%/*}"
  # Files directly under the root (no Skill folder) are not Skills.
  [ "$name" = "$rest" ] && continue
  [ -d "$root/$name" ] && echo "$root/$name"
done | sort -u
