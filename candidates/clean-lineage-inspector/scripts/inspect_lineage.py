"""Print schema, PII flags and lineage of a table from a local catalog."""

import argparse
import json

import duckdb


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--table", default="customers_silver")
    args = parser.parse_args()

    con = duckdb.connect(args.db, read_only=True)
    columns = con.execute(
        "SELECT column_name, data_type, is_pii FROM columns_metadata WHERE table_name = ?",
        [args.table],
    ).fetchall()
    upstream = con.execute(
        "SELECT src, transformation FROM lineage_edges WHERE dst = ?", [args.table]
    ).fetchall()
    downstream = con.execute(
        "SELECT dst, transformation FROM lineage_edges WHERE src = ?", [args.table]
    ).fetchall()
    print(
        json.dumps(
            {
                "table": args.table,
                "columns": [{"name": c, "type": t, "pii": p} for c, t, p in columns],
                "upstream": [{"table": s, "via": v} for s, v in upstream],
                "downstream": [{"table": d, "via": v} for d, v in downstream],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
