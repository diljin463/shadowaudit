import uuid
from fastapi import FastAPI, HTTPException, Query
from backend.app.forensics.analyzer import analyze_twin_telemetry
from backend.app.telemetry.wiretap import run_twin_probe
from backend.app.vault.ledger import list_recent_audits, seal_evidence_record, verify_vault_chain

app = FastAPI(
    title="ShadowAudit Forensic Engine",
    description="Algorithmic Pricing & Dark-Pattern Audit API (CCPA 2023 & E-Commerce Rules 2026)",
    version="0.3.0",
)


@app.get("/")
async def root():
    return {
        "service": "ShadowAudit",
        "message": "Forensic API is online. Visit /docs to run full audits or verify vault integrity.",
    }


@app.get("/health")
async def health_check():
    return {"status": "ok", "stage": "step-6-forensic-vault"}


@app.post("/api/v1/probe")
async def trigger_twin_probe(
    target_url: str = Query(default="http://127.0.0.1:8001/product/SM-HEADPHONES-01"),
    dark_mode: bool = Query(default=True),
):
    """Runs twin-persona browser telemetry wiretap only."""
    try:
        return await run_twin_probe(target_url=target_url, dark_mode=dark_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Probe failed: {type(exc).__name__}: {exc}")


@app.post("/api/v1/audit")
async def run_full_forensic_audit(
    target_url: str = Query(
        default="http://127.0.0.1:8001/product/SM-HEADPHONES-01",
        description="Target URL (ShadowMart port 8001 or ShadowRide port 8002)",
    ),
    dark_mode: bool = Query(
        default=True,
        description="Toggle dark-pattern simulation on local testbeds",
    ),
):
    """Executes Stages 1-4: Twin Probe -> Causal & Legal Analysis -> RFC 8785 SHA-256 Vault Seal."""
    try:
        probe_data = await run_twin_probe(target_url=target_url, dark_mode=dark_mode)
        forensic_report = analyze_twin_telemetry(probe_data)

        audit_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        evidence_bundle = {
            "audit_id": audit_id,
            "target_url": target_url,
            "probe_telemetry": probe_data,
            "forensic_report": forensic_report,
        }
        cryptographic_seal = seal_evidence_record(
            audit_id=audit_id,
            target_url=target_url,
            evidence_bundle=evidence_bundle,
        )

        return {
            "audit_id": audit_id,
            "cryptographic_seal": cryptographic_seal,
            "forensic_report": forensic_report,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Audit failed: {type(exc).__name__}: {exc}")


@app.get("/api/v1/vault/verify")
async def check_vault_integrity():
    """Cryptographically verifies every RFC 8785 SHA-256 hash link in the evidence vault."""
    return verify_vault_chain()


@app.get("/api/v1/vault/audits")
async def get_audit_history(limit: int = Query(default=10, ge=1, le=50)):
    """Lists recent tamper-evident audit seals stored in SQLite."""
    return {"audits": list_recent_audits(limit=limit)}