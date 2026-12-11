import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import rfc8785

from backend.app.vault.merkle import build_merkle_tree_and_proof
from backend.app.vault.signer import sign_hex_digest, verify_hex_signature
from backend.app.vault.warc_tsa import request_rfc3161_timestamp, write_iso_warc_archive

DB_PATH = Path("shadowaudit_vault.db")
GENESIS_HASH = "0" * 64


def init_vault_db(db_path: Path = DB_PATH) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence_chain_v2 (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                target_url TEXT NOT NULL,
                canonical_payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                ed25519_sig_b64 TEXT NOT NULL,
                public_key_pem TEXT NOT NULL,
                warc_meta_json TEXT NOT NULL,
                rfc3161_meta_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def compute_jcs_sha256(prev_hash: str, payload: dict[str, Any]) -> tuple[str, str]:
    canonical_bytes = rfc8785.dumps(payload)
    canonical_str = canonical_bytes.decode("utf-8")
    digest_input = f"{prev_hash}:{canonical_str}".encode("utf-8")
    record_hash = hashlib.sha256(digest_input).hexdigest()
    return canonical_str, record_hash


async def seal_evidence_record_v2(
    audit_id: str,
    target_url: str,
    evidence_bundle: dict[str, Any],
    enable_network_tsa: bool = False,
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    """Seals evidence with RFC 8785 SHA-256, Ed25519 signature, ISO 28500 WARC, RFC 3161 TSA, and Merkle Proof."""
    init_vault_db(db_path)
    created_at = datetime.now(timezone.utc).isoformat()

    warc_meta = write_iso_warc_archive(
        audit_id=audit_id,
        target_url=target_url,
        probe_telemetry=evidence_bundle.get("probe_telemetry", {}),
    )
    evidence_bundle["warc_archive"] = warc_meta

    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT record_hash FROM evidence_chain_v2 ORDER BY seq_id ASC"
        ).fetchall()
        existing_hashes = [r[0] for r in rows]
        prev_hash = existing_hashes[-1] if existing_hashes else GENESIS_HASH

        canonical_str, record_hash = compute_jcs_sha256(prev_hash, evidence_bundle)
        sig_bundle = sign_hex_digest(record_hash)
        tsa_meta = await request_rfc3161_timestamp(
            record_hash, enable_network_tsa=enable_network_tsa
        )

        conn.execute(
            """
            INSERT INTO evidence_chain_v2 (
                audit_id, created_at, target_url, canonical_payload,
                prev_hash, record_hash, ed25519_sig_b64, public_key_pem,
                warc_meta_json, rfc3161_meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                created_at,
                target_url,
                canonical_str,
                prev_hash,
                record_hash,
                sig_bundle["signature_b64"],
                sig_bundle["public_key_pem"],
                json.dumps(warc_meta),
                json.dumps(tsa_meta),
            ),
        )
        conn.commit()

    all_hashes = existing_hashes + [record_hash]
    merkle_proof = build_merkle_tree_and_proof(all_hashes, target_index=len(all_hashes) - 1)

    return {
        "audit_id": audit_id,
        "sealed_at": created_at,
        "canonicalization_standard": "RFC 8785 (JCS)",
        "hash_algorithm": "SHA-256",
        "prev_hash": prev_hash,
        "record_hash": record_hash,
        "ed25519_signature": sig_bundle,
        "merkle_transparency_proof": merkle_proof,
        "iso_warc_archive": warc_meta,
        "rfc3161_timestamp": tsa_meta,
    }


def verify_vault_chain(db_path: Path = DB_PATH) -> dict[str, Any]:
    """Verifies every SHA-256 hash link AND every Ed25519 cryptographic signature in the vault."""
    init_vault_db(db_path)
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT seq_id, audit_id, canonical_payload, prev_hash, record_hash,
                   ed25519_sig_b64, public_key_pem
            FROM evidence_chain_v2 ORDER BY seq_id ASC
            """
        ).fetchall()

    expected_prev = GENESIS_HASH
    all_hashes: list[str] = []

    for seq_id, audit_id, canonical_payload, prev_hash, stored_hash, sig_b64, pub_pem in rows:
        if prev_hash != expected_prev:
            return {
                "chain_intact": False,
                "broken_at_seq": seq_id,
                "broken_audit_id": audit_id,
                "reason": "prev_hash linkage mismatch",
            }
        _, recomputed = compute_jcs_sha256(prev_hash, json.loads(canonical_payload))
        if recomputed != stored_hash:
            return {
                "chain_intact": False,
                "broken_at_seq": seq_id,
                "broken_audit_id": audit_id,
                "reason": "SHA-256 payload digest mismatch (tampering detected)",
            }
        if not verify_hex_signature(stored_hash, sig_b64, pub_pem):
            return {
                "chain_intact": False,
                "broken_at_seq": seq_id,
                "broken_audit_id": audit_id,
                "reason": "Ed25519 signature verification failed",
            }
        expected_prev = stored_hash
        all_hashes.append(stored_hash)

    merkle_summary = build_merkle_tree_and_proof(all_hashes, max(0, len(all_hashes) - 1))
    return {
        "chain_intact": True,
        "total_sealed_records": len(rows),
        "latest_tip_hash": expected_prev,
        "merkle_tree_root": merkle_summary["merkle_root"],
        "signed_tree_head": merkle_summary.get("signed_tree_head"),
    }


def fetch_sealed_audit(audit_id: str, db_path: Path = DB_PATH) -> dict[str, Any] | None:
    """Retrieves a complete sealed audit record for ZIP/PDF export."""
    init_vault_db(db_path)
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT seq_id, audit_id, created_at, target_url, canonical_payload,
                   prev_hash, record_hash, ed25519_sig_b64, public_key_pem,
                   warc_meta_json, rfc3161_meta_json
            FROM evidence_chain_v2 WHERE audit_id = ?
            """,
            (audit_id,),
        ).fetchone()
        all_rows = conn.execute(
            "SELECT record_hash FROM evidence_chain_v2 ORDER BY seq_id ASC"
        ).fetchall()

    if not row:
        return None

    all_hashes = [r[0] for r in all_rows]
    merkle = build_merkle_tree_and_proof(all_hashes, target_index=row[0] - 1)

    return {
        "seq_id": row[0],
        "audit_id": row[1],
        "sealed_at": row[2],
        "target_url": row[3],
        "evidence_bundle": json.loads(row[4]),
        "prev_hash": row[5],
        "record_hash": row[6],
        "ed25519_signature_b64": row[7],
        "public_key_pem": row[8],
        "iso_warc_archive": json.loads(row[9]),
        "rfc3161_timestamp": json.loads(row[10]),
        "merkle_transparency_proof": merkle,
    }