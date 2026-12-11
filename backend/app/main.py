import uuid
from pathlib import Path
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

from backend.app.forensics.analyzer import analyze_twin_telemetry
from backend.app.legal.generator import generate_legal_notice
from backend.app.telemetry.wiretap import run_twin_probe
from backend.app.vault.ledger import list_recent_audits, seal_evidence_record, verify_vault_chain

FRONTEND_PATH = Path(__file__).resolve().parents[2] / "frontend" / "index.html"

app = FastAPI(
    title="ShadowAudit Forensic Engine",
    description="End-to-End Algorithmic Pricing & Dark-Pattern Audit Platform (CCPA 2023 & E-Commerce Rules 2026)",
    version="1.0.0",
)


@app.get("/")
async def root():
    return {
        "service": "ShadowAudit",
        "version": "1.0.0",
        "dashboard_url": "http://127.0.0.1:8000/dashboard",
        "api_docs_url": "http://127.0.0.1:8000/docs",
    }


@app.get("/dashboard")
async def serve_dashboard():
    """Serves the ShadowAudit Consumer Shield single-page web console."""
    if not FRONTEND_PATH.exists():
        raise HTTPException(status_code=404, detail="frontend/index.html not found")
    return FileResponse(FRONTEND_PATH)


@app.get("/health")
async def health_check():
    return {"status": "ok", "stage": "v1.0-complete-pipeline"}


@app.post("/api/v1/probe")
async def trigger_twin_probe(
    target_url: str = Query(default="http://127.0.0.1:8001/product/SM-HEADPHONES-01"),
    dark_mode: bool = Query(default=True),
):
    """Stages 1-2: Runs twin-persona browser telemetry wiretap only."""
    try:
        return await run_twin_probe(target_url=target_url, dark_mode=dark_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Probe failed: {type(exc).__name__}: {exc}")


@app.post("/api/v1/audit")
async def run_full_forensic_audit(
    target_url: str = Query(default="http://127.0.0.1:8001/product/SM-HEADPHONES-01"),
    dark_mode: bool = Query(default=True),
):
    """Stages 1-4: Twin Probe -> Causal & Legal Analysis -> RFC 8785 SHA-256 Vault Seal."""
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


@app.post("/api/v1/audit-and-notice")
async def run_audit_and_generate_notice(
    target_url: str = Query(default="http://127.0.0.1:8001/product/SM-HEADPHONES-01"),
    dark_mode: bool = Query(default=True),
    complainant_name: str = Query(default="Diljin C. J."),
):
    """Full 6-Stage Pipeline: Probe -> Causal Audit -> SHA-256 Seal -> Grounded Legal Notice."""
    audit_output = await run_full_forensic_audit(target_url=target_url, dark_mode=dark_mode)
    legal_notice = generate_legal_notice(
        audit_id=audit_output["audit_id"],
        target_url=target_url,
        forensic_report=audit_output["forensic_report"],
        cryptographic_seal=audit_output["cryptographic_seal"],
        complainant_name=complainant_name,
    )
    return {
        **audit_output,
        "legal_notice": legal_notice,
    }


@app.get("/api/v1/vault/verify")
async def check_vault_integrity():
    """Cryptographically verifies every RFC 8785 SHA-256 hash link in the evidence vault."""
    return verify_vault_chain()


@app.get("/api/v1/vault/audits")
async def get_audit_history(limit: int = Query(default=10, ge=1, le=50)):
    """Lists recent tamper-evident audit seals stored in SQLite."""
    return {"audits": list_recent_audits(limit=limit)}