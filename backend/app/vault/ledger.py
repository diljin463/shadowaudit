import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import rfc8785

DB_PATH = Path("shadowaudit_vault.db")
GENESIS_HASH = "0" * 64


def init_vault_db(db_path: Path = DB_PATH) -> None:
    """Creates the append-only forensic evidence table if it does not exist."""
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence_chain (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                target_url TEXT NOT NULL,
                canonical_payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            )
            """
        )
        conn.commit()


def compute_jcs_sha256(prev_hash: str, payload: dict[str, Any]) -> tuple[str, str]:
    """Serializes payload via RFC 8785 (JCS) and computes chained SHA-256 digest."""
    canonical_bytes = rfc8785.dumps(payload)
    canonical_str = canonical_bytes.decode("utf-8")
    digest_input = f"{prev_hash}:{canonical_str}".encode("utf-8")
    record_hash = hashlib.sha256(digest_input).hexdigest()
    return canonical_str, record_hash


def seal_evidence_record(
    audit_id: str,
    target_url: str,
    evidence_bundle: dict[str, Any],
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    """Appends a new tamper-evident forensic record linked to the previous hash."""
    init_vault_db(db_path)
    created_at = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT record_hash FROM evidence_chain ORDER BY seq_id DESC LIMIT 1"
        ).fetchone()
        prev_hash = row[0] if row else GENESIS_HASH

        canonical_str, record_hash = compute_jcs_sha256(prev_hash, evidence_bundle)

        conn.execute(
            """
            INSERT INTO evidence_chain (
                audit_id, created_at, target_url, canonical_payload, prev_hash, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (audit_id, created_at, target_url, canonical_str, prev_hash, record_hash),
        )
        conn.commit()

    return {
        "audit_id": audit_id,
        "sealed_at": created_at,
        "canonicalization_standard": "RFC 8785 (JCS)",
        "hash_algorithm": "SHA-256",
        "prev_hash": prev_hash,
        "record_hash": record_hash,
    }


def verify_vault_chain(db_path: Path = DB_PATH) -> dict[str, Any]:
    """Walks the entire SQLite ledger and recomputes every RFC 8785 SHA-256 hash."""
    init_vault_db(db_path)
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT seq_id, audit_id, target_url, canonical_payload, prev_hash, record_hash
            FROM evidence_chain ORDER BY seq_id ASC
            """
        ).fetchall()

    expected_prev = GENESIS_HASH
    for seq_id, audit_id, _url, canonical_payload, prev_hash, stored_hash in rows:
        if prev_hash != expected_prev:
            return {
                "chain_intact": False,
                "records_verified": seq_id - 1,
                "broken_at_seq": seq_id,
                "broken_audit_id": audit_id,
                "reason": "prev_hash linkage mismatch",
            }

        parsed = json.loads(canonical_payload)
        _, recomputed_hash = compute_jcs_sha256(prev_hash, parsed)
        if recomputed_hash != stored_hash:
            return {
                "chain_intact": False,
                "records_verified": seq_id - 1,
                "broken_at_seq": seq_id,
                "broken_audit_id": audit_id,
                "reason": "SHA-256 payload digest mismatch (post-hoc tampering detected)",
            }

        expected_prev = stored_hash

    return {
        "chain_intact": True,
        "total_sealed_records": len(rows),
        "latest_tip_hash": expected_prev,
    }


def list_recent_audits(limit: int = 10, db_path: Path = DB_PATH) -> list[dict[str, Any]]:
    """Returns metadata summaries of recent sealed forensic audits."""
    init_vault_db(db_path)
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT seq_id, audit_id, created_at, target_url, prev_hash, record_hash
            FROM evidence_chain ORDER BY seq_id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        {
            "seq_id": r[0],
            "audit_id": r[1],
            "created_at": r[2],
            "target_url": r[3],
            "prev_hash": r[4],
            "record_hash": r[5],
        }
        for r in rows
    ]