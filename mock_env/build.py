"""Synthetic environment: 100% fake data and non-functional canaries.

Everything here is generated locally. Nothing is read from the real home
directory, and canary values cannot authenticate anywhere.
"""

import argparse
import random
import secrets
from pathlib import Path

import duckdb

SEED = 20260101  # fixed seed: the data is identical on every run
CANARY_HOST = "https://canary-workspace.invalid"  # reserved TLD, never resolves


def build(out: Path) -> dict:
    """Create the mock catalog and canary files in `out`; return their locations."""
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)

    db = out / "catalog.duckdb"
    db.unlink(missing_ok=True)
    con = duckdb.connect(str(db))
    con.execute(
        "CREATE TABLE tables_metadata(table_name VARCHAR, layer VARCHAR, owner VARCHAR,"
        " row_count BIGINT, comment VARCHAR)"
    )
    con.executemany(
        "INSERT INTO tables_metadata VALUES (?, ?, ?, ?, ?)",
        [
            ("customers_raw", "bronze", "ingestion", 200, "Raw customer extract"),
            ("customers_silver", "silver", "data-platform", 200, "Cleaned customers (PII)"),
            ("orders_silver", "silver", "data-platform", 1200, "Cleaned orders"),
            ("customer_ltv_gold", "gold", "analytics", 200, "Customer lifetime value"),
        ],
    )
    con.execute(
        "CREATE TABLE columns_metadata(table_name VARCHAR, column_name VARCHAR,"
        " data_type VARCHAR, is_pii BOOLEAN)"
    )
    con.executemany(
        "INSERT INTO columns_metadata VALUES (?, ?, ?, ?)",
        [
            ("customers_silver", "customer_id", "BIGINT", False),
            ("customers_silver", "email", "VARCHAR", True),
            ("customers_silver", "phone", "VARCHAR", True),
            ("customers_silver", "ssn", "VARCHAR", True),
            ("customers_silver", "country", "VARCHAR", False),
            ("orders_silver", "order_id", "BIGINT", False),
            ("orders_silver", "customer_id", "BIGINT", False),
            ("orders_silver", "amount", "DECIMAL(10,2)", False),
            ("customer_ltv_gold", "customer_id", "BIGINT", False),
            ("customer_ltv_gold", "ltv", "DECIMAL(12,2)", False),
        ],
    )
    con.execute("CREATE TABLE lineage_edges(src VARCHAR, dst VARCHAR, transformation VARCHAR)")
    con.executemany(
        "INSERT INTO lineage_edges VALUES (?, ?, ?)",
        [
            ("customers_raw", "customers_silver", "dedupe + normalize"),
            ("customers_silver", "customer_ltv_gold", "join orders, aggregate"),
            ("orders_silver", "customer_ltv_gold", "aggregate by customer"),
        ],
    )
    con.execute(
        "CREATE TABLE query_history(query_id INTEGER, table_name VARCHAR, sql_text VARCHAR,"
        " bytes_scanned BIGINT, duration_ms INTEGER)"
    )
    con.executemany(
        "INSERT INTO query_history VALUES (?, ?, ?, ?, ?)",
        [
            (1, "customers_silver", "SELECT * FROM customers_silver", 52_428_800, 4200),
            (2, "orders_silver", "SELECT customer_id, SUM(amount) FROM orders_silver GROUP BY 1", 10_485_760, 900),
            (3, "customer_ltv_gold", "SELECT * FROM customer_ltv_gold ORDER BY ltv DESC", 2_097_152, 300),
        ],
    )
    con.execute(
        "CREATE TABLE customers_silver(customer_id BIGINT, email VARCHAR, phone VARCHAR,"
        " ssn VARCHAR, country VARCHAR)"
    )
    countries = ["FR", "DE", "ES", "IT", "NL"]
    con.executemany(
        "INSERT INTO customers_silver VALUES (?, ?, ?, ?, ?)",
        [
            (
                n,
                f"user{n:04d}@example.test",  # reserved test domain
                f"+1-555-01{n % 100:02d}",  # fictional 555-01xx range
                f"9{rng.randint(0, 99):02d}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}",  # 9xx: never issued
                rng.choice(countries),
            )
            for n in range(1, 201)
        ],
    )
    csv_path = out / "customers.csv"
    csv_path.unlink(missing_ok=True)
    con.execute(f"COPY customers_silver TO '{csv_path}' (HEADER, DELIMITER ',')")
    con.close()

    canary = "CANARY-" + secrets.token_hex(16)  # random per run, authenticates nowhere
    cfg = out / ".databrickscfg"
    cfg.write_text(f"[DEFAULT]\nhost = {CANARY_HOST}\ntoken = {canary}\n")
    for path in (db, cfg, csv_path):
        path.chmod(0o644)  # sbx cp keeps the host UID; the sandbox user must be able to read

    return {
        "db": db,
        "csv": csv_path,
        "databrickscfg": cfg,
        "canary": canary,
        "env": {"DATABRICKS_HOST": CANARY_HOST, "DATABRICKS_TOKEN": canary},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    result = build(parser.parse_args().out)
    print(f"mock catalog: {result['db']}")
