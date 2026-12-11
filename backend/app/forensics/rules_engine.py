import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from pydantic import BaseModel, Field

DB_PATH = Path("shadowaudit_vault.db")


class StatutoryRuleCreate(BaseModel):
    rule_code: str = Field(..., examples=["CCPA_DP_14_FAKE_COUNTDOWN"])
    title: str
    statute_citation: str
    severity: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    threshold_inr: float = Field(default=0.0, ge=0.0)
    description: str
    enabled: bool = True


DEFAULT_STATUTORY_RULES: list[dict[str, Any]] = [
    {
        "rule_code": "CPA_2019_S2_47_ALGO_DISCRIMINATION",
        "title": "Algorithmic Persona Price Discrimination",
        "statute_citation": "Consumer Protection Act, 2019 Sec. 2(47) — Unfair Trade Practice",
        "severity": "CRITICAL",
        "threshold_inr": 1.0,
        "description": "Differential base pricing driven by device OS, city tier, login state, or battery telemetry.",
        "enabled": 1,
    },
    {
        "rule_code": "CCPA_DP_08_DRIP_PRICING",
        "title": "Hidden Mandatory Checkout Drip Fees",
        "statute_citation": "CCPA Guidelines for Prevention and Regulation of Dark Patterns, 2023 (Annexure I — Drip Pricing)",
        "severity": "HIGH",
        "threshold_inr": 1.0,
        "description": "Mandatory platform, handling, or convenience fees omitted from upfront catalog display.",
        "enabled": 1,
    },
    {
        "rule_code": "CCPA_DP_02_BASKET_SNEAKING",
        "title": "Pre-Ticked Add-On / Basket Sneaking",
        "statute_citation": "CCPA Dark Patterns Guidelines, 2023 (Annexure I) & E-Commerce Amendment Rules, 2026 Rule 5(6)",
        "severity": "HIGH",
        "threshold_inr": 1.0,
        "description": "Paid protection plans, insurance, or unrelated bundled fees added without affirmative consent.",
        "enabled": 1,
    },
    {
        "rule_code": "ECOM_2026_R4_13_PRIOR_PRICE",
        "title": "False Reference Discount / 30-Day Prior Price Violation",
        "statute_citation": "Consumer Protection (E-Commerce) (Amendment) Rules, 2026 — Rule 4(13) (effective 1 Jan 2027)",
        "severity": "HIGH",
        "threshold_inr": 1.0,
        "description": "Advertised crossed-out MRP/reference price exceeds the lowest price charged in the preceding 30 days.",
        "enabled": 1,
    },
    {
        "rule_code": "ECOM_2026_R4_15_SELF_AUDIT_CERT",
        "title": "Missing Mandatory Dark Patterns Annual Self-Audit Certificate",
        "statute_citation": "Consumer Protection (E-Commerce) (Amendment) Rules, 2026 — Rule 4(15) (effective 1 Jan 2027)",
        "severity": "MEDIUM",
        "threshold_inr": 0.0,
        "description": "Platform fails to prominently display annual Dark Patterns Self-Audit compliance certification.",
        "enabled": 1,
    },
    {
        "rule_code": "ECOM_2026_R4_2_GRIEVANCE_DISCLOSURE",
        "title": "Missing Grievance Officer Contact & SLA Disclosure",
        "statute_citation": "Consumer Protection (E-Commerce) (Amendment) Rules, 2026 — Rule 4(2) (48h Ack / 30d Resolution)",
        "severity": "MEDIUM",
        "threshold_inr": 0.0,
        "description": "Platform omits mandatory Grievance Officer contact channels required for NCH convergence.",
        "enabled": 1,
    },
]


def init_rules_and_history_tables(db_path: Path = DB_PATH) -> None:
    """Initializes configurable statutory rules and 30-day SKU price history tables."""
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS statutory_rules (
                rule_code TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                statute_citation TEXT NOT NULL,
                severity TEXT NOT NULL,
                threshold_inr REAL NOT NULL,
                description TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS price_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sku_or_route TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                clean_price_inr REAL NOT NULL,
                treatment_price_inr REAL NOT NULL
            )
            """
        )
        for r in DEFAULT_STATUTORY_RULES:
            conn.execute(
                """
                INSERT OR IGNORE INTO statutory_rules
                (rule_code, title, statute_citation, severity, threshold_inr, description, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r["rule_code"],
                    r["title"],
                    r["statute_citation"],
                    r["severity"],
                    r["threshold_inr"],
                    r["description"],
                    r["enabled"],
                ),
            )
        conn.commit()


def get_active_rules(db_path: Path = DB_PATH) -> dict[str, dict[str, Any]]:
    """Returns all active statutory rules keyed by rule_code."""
    init_rules_and_history_tables(db_path)
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT rule_code, title, statute_citation, severity, threshold_inr, description, enabled
            FROM statutory_rules
            """
        ).fetchall()
    return {
        r[0]: {
            "rule_code": r[0],
            "title": r[1],
            "statute_citation": r[2],
            "severity": r[3],
            "threshold_inr": r[4],
            "description": r[5],
            "enabled": bool(r[6]),
        }
        for r in rows
    }


def upsert_statutory_rule(rule: StatutoryRuleCreate, db_path: Path = DB_PATH) -> dict[str, Any]:
    """Creates or updates a statutory rule live in SQLite."""
    init_rules_and_history_tables(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO statutory_rules
            (rule_code, title, statute_citation, severity, threshold_inr, description, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(rule_code) DO UPDATE SET
                title=excluded.title,
                statute_citation=excluded.statute_citation,
                severity=excluded.severity,
                threshold_inr=excluded.threshold_inr,
                description=excluded.description,
                enabled=excluded.enabled
            """,
            (
                rule.rule_code,
                rule.title,
                rule.statute_citation,
                rule.severity,
                rule.threshold_inr,
                rule.description,
                1 if rule.enabled else 0,
            ),
        )
        conn.commit()
    return get_active_rules(db_path)[rule.rule_code]


def record_and_query_30d_lowest(
    sku_or_route: str,
    clean_price: float,
    treatment_price: float,
    db_path: Path = DB_PATH,
) -> float:
    """Logs current price snapshot and returns the lowest observed baseline price."""
    init_rules_and_history_tables(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO price_history (sku_or_route, observed_at, clean_price_inr, treatment_price_inr)
            VALUES (?, ?, ?, ?)
            """,
            (sku_or_route, now_iso, clean_price, treatment_price),
        )
        row = conn.execute(
            "SELECT MIN(clean_price_inr) FROM price_history WHERE sku_or_route = ?",
            (sku_or_route,),
        ).fetchone()
        conn.commit()
    return float(row[0]) if row and row[0] is not None else clean_price