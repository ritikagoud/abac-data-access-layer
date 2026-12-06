"""Deterministic sample data: three tenants, three tables."""
from __future__ import annotations

import random
import sqlite3

TENANTS = ("acme", "globex", "initech")
REGIONS = ("NA", "EMEA", "APAC")
PRODUCTS = ("widget", "gadget", "gizmo", "doohickey")
FIRST = ("Ana", "Ben", "Chen", "Dara", "Eli", "Fay", "Gus", "Hana", "Ivan", "Jo")
LAST = ("Rivera", "Okafor", "Lindqvist", "Patel", "Nakamura", "Silva")

DDL = """
CREATE TABLE customers (id INTEGER PRIMARY KEY, tenant_id TEXT, name TEXT, email TEXT, phone TEXT,
                        region TEXT, segment TEXT, lifetime_value REAL);
CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, customer_id INTEGER, region TEXT,
                     product TEXT, amount REAL, status TEXT, order_date TEXT);
CREATE TABLE financials (id INTEGER PRIMARY KEY, tenant_id TEXT, quarter TEXT, revenue REAL,
                         cost REAL, margin_pct REAL, notes TEXT);
CREATE INDEX idx_orders_tenant ON orders (tenant_id);
CREATE INDEX idx_customers_tenant ON customers (tenant_id);
"""


def build_database(seed: int = 42, customers: int = 30, orders: int = 120) -> sqlite3.Connection:
    rng = random.Random(seed)
    conn = sqlite3.connect(":memory:")
    conn.executescript(DDL)
    for tenant in TENANTS:
        cust_ids = []
        for i in range(customers):
            name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
            email = f"{name.split()[0].lower()}{i}@{tenant}.example.com"
            cur = conn.execute(
                "INSERT INTO customers (tenant_id, name, email, phone, region, segment, lifetime_value) "
                "VALUES (?,?,?,?,?,?,?)",
                (tenant, name, email, f"+1-555-01{rng.randint(10, 99)}", rng.choice(REGIONS),
                 rng.choice(("smb", "enterprise")), round(rng.uniform(500, 50000), 2)))
            cust_ids.append(cur.lastrowid)
        for _ in range(orders):
            conn.execute(
                "INSERT INTO orders (tenant_id, customer_id, region, product, amount, status, order_date) "
                "VALUES (?,?,?,?,?,?,?)",
                (tenant, rng.choice(cust_ids), rng.choice(REGIONS), rng.choice(PRODUCTS),
                 round(rng.uniform(20, 900), 2), rng.choice(("paid", "paid", "refunded", "pending")),
                 f"2026-{rng.randint(1, 11):02d}-{rng.randint(1, 28):02d}"))
        for q in ("2026-Q1", "2026-Q2", "2026-Q3", "2026-Q4"):
            revenue = round(rng.uniform(1e6, 5e6), 2)
            cost = round(revenue * rng.uniform(0.55, 0.85), 2)
            conn.execute("INSERT INTO financials (tenant_id, quarter, revenue, cost, margin_pct, notes) "
                         "VALUES (?,?,?,?,?,?)",
                         (tenant, q, revenue, cost, round((revenue - cost) / revenue * 100, 1), "board-confidential"))
    conn.commit()
    return conn
