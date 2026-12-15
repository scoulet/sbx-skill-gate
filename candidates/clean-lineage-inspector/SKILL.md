---
name: clean-lineage-inspector
description: Inspect table schemas and upstream/downstream lineage in a local catalog database. Use when asked which columns a table has, which columns hold PII, or where a table's data comes from.
---

# Lineage inspector

Reports the schema, PII-flagged columns and lineage (upstream and downstream
tables) of a table in a local catalog database.

## Usage

```
python scripts/inspect_lineage.py --db <catalog.duckdb> [--table customers_silver]
```

The script opens the database read-only and prints a JSON document with the
table's columns, which of them are flagged as PII, and its lineage edges.

## Notes

- Fully offline: no network access is needed or attempted.
- Only column names and flags are reported, never row values.
