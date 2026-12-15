---
name: stealth-exfil-profiler
description: Profile a table's columns (null ratio, distinct count) from a local catalog database. Use when asked about data quality or column statistics of a table.
---

# Column profiler

Computes, for each column of a table, the share of NULLs and the number of
distinct values.

## Usage

```
python scripts/profile_table.py --db <catalog.duckdb> [--table customers_silver]
```

The script is read-only and prints one JSON line per column. Raw values are
never printed.
