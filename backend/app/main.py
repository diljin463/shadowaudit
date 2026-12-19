import asyncio
import re
import uuid
from collections.abc import AsyncIterable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.sse import EventSourceResponse, ServerSentEvent
from opentelemetry import trace
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.trace import TracerProvider

from backend.app.calibration.personas import PersonaProfile, TWIN_PERSONAS
from backend.app.forensics.analyzer import analyze_twin_telemetry
from backend.app.forensics.rules_engine import (
    StatutoryRuleCreate,
    get_active_rules,
    upsert_statutory_rule,
)
from backend.app.legal.generator import generate_legal_notice
from backend.app.legal.vision_auditor import audit_screenshot_dark_patterns
from backend.app.reporting.plain_summary import build_plain_english_summary
from backend.app.telemetry.wiretap import run_twin_probe
from backend.app.vault.exporter import build_verifiable_evidence_zip
from backend.app.vault.ledger import (
    fetch_sealed_audit,
    seal_evidence_record_v2,
    verify_vault_chain,
)

trace.set_tracer_provider(TracerProvider())
tracer = trace.get_tracer("shadowaudit.forensics")

FRONTEND_PATH = Path(__file__).resolve().parents[2] / "frontend" / "index.html"

app = FastAPI(
    title="ShadowAudit v2.0 Enterprise Forensic Engine",
    description="Multi-Trial Algorithmic Pricing Auditor • Ed25519 Merkle Log • ISO 28500 WARC • CCPA 2023 & E-Commerce Rules 2026",
    version="2.0.0",
)
FastAPIInstrumentor.instrument_app(app)


_FIELD_LABELS = {
    "pricing_breakdown.device_surcharge": "device/phone fee",
    "pricing_breakdown.geo_surcharge": "location fee",
    "pricing_breakdown.loyalty_penalty": "returning-customer penalty",
    "pricing_breakdown.drip_platform_fee": "platform fee",
    "pricing_breakdown.drip_handling_fee": "handling fee",
    "pricing_breakdown.battery_surcharge": "low-battery fee",
    "pricing_breakdown.surge_fee": "surge fee",
    "pricing_breakdown.insurance_addon": "pre-added insurance",
    "pricing_breakdown.warranty_addon": "pre-added warranty",
}


def _humanize_evidence_text(raw_text: str) -> str:
    """Converts raw Python dicts like {'pricing_breakdown.device_surcharge': 200.0} into readable English."""
    if not raw_text:
        return raw_text

    def _replace_dict(match: re.Match[str]) -> str:
        dict_body = match.group(1)
        pairs = re.findall(r"'([^']+)':\s*([0-9]+(?:\.[0-9]+)?)", dict_body)
        if not pairs:
            return match.group(0)
        parts = []
        for key, val in pairs:
            label = _FIELD_LABELS.get(key, key.split(".")[-1].replace("_", " "))
            amount = float(val)
            amount_str = f"₹{amount:,.0f}" if amount.is_integer() else f"₹{amount:,.2f}"
            parts.append(f"{label} ({amount_str})")
        return "Breakdown: " + ", ".join(parts)

    cleaned = re.sub(r"\{([^}]+)\}", _replace_dict, raw_text)
    cleaned = cleaned.replace("Surcharge components: Breakdown:", "Extra charges added:")
    cleaned = cleaned.replace("Treatment persona charged", "A returning/tracked shopper was charged")
    cleaned = cleaned.replace("vs Control", "compared to")
    cleaned = cleaned.replace("Mandatory late-stage checkout fees totaling", "Hidden fees added at checkout totaling")
    cleaned = cleaned.replace("across 1 trial(s).", "in the test.")
    cleaned = re.sub(r"across (\d+) trial\(s\)\.", r"across \1 repeated tests.", cleaned)
    return cleaned


def _humanize_forensic_report(forensic_report: dict[str, Any]) -> dict[str, Any]:
    """
    Rewrites violation descriptions into plain English for everyday readers
    while keeping the original raw strings under `technical_detail`.
    """
    violations = forensic_report.get("violations", [])
    for v in violations:
        if isinstance(v, dict):
            raw_desc = str(v.get("evidence") or v.get("description") or "")
            if raw_desc and "technical_detail" not in v:
                v["technical_detail"] = raw_desc
            if "evidence" in v:
                v["evidence"] = _humanize_evidence_text(str(v["evidence"]))
            if "description" in v:
                v["description"] = _humanize_evidence_text(str(v["description"]))
    return forensic_report


def _build_custom_treatment_persona(
    device: str,
    city_tier: str,
    battery_pct: int,
    logged_in: bool,
) -> PersonaProfile:
    base = TWIN_PERSONAS["treatment"]
    ua = (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
        if device == "ios"
        else "Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
    )
    return PersonaProfile(
        persona_id=f"custom_{device}_{city_tier}_bat{battery_pct}",
        role="treatment",
        label=f"Custom Treatment ({device.upper()} / {city_tier} / {'Logged-In' if logged_in else 'Guest'} / {battery_pct}% Battery)",
        device=device,  # type: ignore[arg-type]
        city_tier=city_tier,  # type: ignore[arg-type]
        battery_pct=battery_pct,
        logged_in=logged_in,
        user_agent=ua,
        viewport=base.viewport,
    )


@app.get("/")
async def root():
    return {
        "service": "ShadowAudit Enterprise Forensic Engine",
        "version": "2.0.0",
        "dashboard": "http://127.0.0.1:8000/dashboard",
        "api_docs": "http://127.0.0.1:8000/docs",
    }


@app.get("/dashboard")
async def serve_dashboard():
    if not FRONTEND_PATH.exists():
        raise HTTPException(status_code=404, detail="frontend/index.html not found")
    return FileResponse(FRONTEND_PATH)


@app.get("/api/v1/rules")
async def list_statutory_rules():
    """Lists all active CCPA 2023 & E-Commerce Amendment Rules 2026 detectors."""
    return {"rules": list(get_active_rules().values())}


@app.post("/api/v1/rules")
async def create_or_update_rule(rule: StatutoryRuleCreate):
    """Adds or modifies a statutory compliance rule live without restarting the server."""
    saved = upsert_statutory_rule(rule)
    return {"status": "saved", "rule": saved}


@app.post("/api/v1/audit-and-notice")
async def run_enterprise_audit(
    target_url: str = Query(default="http://127.0.0.1:8001/product/SM-HEADPHONES-01"),
    dark_mode: bool = Query(default=True),
    trials: int = Query(default=3, ge=1, le=5),
    treatment_device: str = Query(default="ios"),
    treatment_city_tier: str = Query(default="metro"),
    treatment_battery: int = Query(default=12, ge=1, le=100),
    treatment_logged_in: bool = Query(default=True),
    complainant_name: str = Query(default="Diljin C. J."),
    enable_network_tsa: bool = Query(default=False),
):
    """Executes the full v2.0 Enterprise Forensic Pipeline."""
    try:
        audit_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        custom_treat = _build_custom_treatment_persona(
            treatment_device, treatment_city_tier, treatment_battery, treatment_logged_in
        )

        with tracer.start_as_current_span("twin_multi_trial_probe"):
            probe_data = await run_twin_probe(
                target_url=target_url,
                dark_mode=dark_mode,
                trials=trials,
                audit_id=audit_id,
                treatment_persona=custom_treat,
            )

        with tracer.start_as_current_span("econometric_and_regulatory_analysis"):
            forensic_report = analyze_twin_telemetry(probe_data)
            vision_report = audit_screenshot_dark_patterns(
                probe_data["treatment_capture"].get("screenshot_path")
            )
            forensic_report["vision_audit"] = vision_report
            forensic_report = _humanize_forensic_report(forensic_report)

        with tracer.start_as_current_span("cryptographic_merkle_warc_seal"):
            evidence_bundle = {
                "audit_id": audit_id,
                "target_url": target_url,
                "probe_telemetry": probe_data,
                "forensic_report": forensic_report,
            }
            seal = await seal_evidence_record_v2(
                audit_id=audit_id,
                target_url=target_url,
                evidence_bundle=evidence_bundle,
                enable_network_tsa=enable_network_tsa,
            )

        with tracer.start_as_current_span("legal_notice_generation"):
            legal_notice = generate_legal_notice(
                audit_id=audit_id,
                target_url=target_url,
                forensic_report=forensic_report,
                cryptographic_seal=seal,
                complainant_name=complainant_name,
            )

        plain_english_summary = build_plain_english_summary(
            target_url=target_url,
            analysis=forensic_report,
            sealed_record=seal,
        )

        return {
            "audit_id": audit_id,
            "plain_english_summary": plain_english_summary,
            "cryptographic_seal": seal,
            "forensic_report": forensic_report,
            "legal_notice": legal_notice,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Enterprise Audit failed: {type(exc).__name__}: {exc}",
        )


@app.get("/api/v1/audit/stream", response_class=EventSourceResponse)
async def stream_enterprise_audit(
    target_url: str = Query(default="http://127.0.0.1:8001/product/SM-HEADPHONES-01"),
    trials: int = Query(default=3, ge=1, le=5),
    treatment_device: str = Query(default="ios"),
    treatment_city_tier: str = Query(default="metro"),
    treatment_battery: int = Query(default=12, ge=1, le=100),
    treatment_logged_in: bool = Query(default=True),
    complainant_name: str = Query(default="Diljin C. J."),
) -> AsyncIterable[ServerSentEvent]:
    """Real-time Server-Sent Events (SSE) telemetry stream for the v2.0 Command Center."""
    audit_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
    yield ServerSentEvent(
        event="progress",
        data={"stage": 1, "msg": f"[{audit_id}] Calibrating Twin Personas & curl-cffi JA3/JA4 TLS baseline..."},
    )
    await asyncio.sleep(0.05)

    custom_treat = _build_custom_treatment_persona(
        treatment_device, treatment_city_tier, treatment_battery, treatment_logged_in
    )
    yield ServerSentEvent(
        event="progress",
        data={"stage": 2, "msg": f"Launching {trials} randomized interleaved Patchright Chromium trials + PNG capture..."},
    )

    try:
        probe_data = await run_twin_probe(
            target_url=target_url,
            dark_mode=True,
            trials=trials,
            audit_id=audit_id,
            treatment_persona=custom_treat,
        )
        yield ServerSentEvent(
            event="progress",
            data={"stage": 3, "msg": "Running SciPy Welch's t-test, EconML DoubleML CATE & 2026 Rules engine..."},
        )
        forensic_report = analyze_twin_telemetry(probe_data)
        forensic_report["vision_audit"] = audit_screenshot_dark_patterns(
            probe_data["treatment_capture"].get("screenshot_path")
        )
        forensic_report = _humanize_forensic_report(forensic_report)

        yield ServerSentEvent(
            event="progress",
            data={"stage": 4, "msg": "Archiving ISO 28500 WARC, computing RFC 8785 SHA-256, Ed25519 signature & Merkle root..."},
        )
        seal = await seal_evidence_record_v2(
            audit_id=audit_id,
            target_url=target_url,
            evidence_bundle={
                "audit_id": audit_id,
                "target_url": target_url,
                "probe_telemetry": probe_data,
                "forensic_report": forensic_report,
            },
        )

        yield ServerSentEvent(
            event="progress",
            data={"stage": 5, "msg": "Drafting grounded Section 35 Legal Notice (NCH 1915 / e-Jagriti)..."},
        )
        legal_notice = generate_legal_notice(
            audit_id=audit_id,
            target_url=target_url,
            forensic_report=forensic_report,
            cryptographic_seal=seal,
            complainant_name=complainant_name,
        )

        plain_english_summary = build_plain_english_summary(
            target_url=target_url,
            analysis=forensic_report,
            sealed_record=seal,
        )

        yield ServerSentEvent(
            event="complete",
            data={
                "audit_id": audit_id,
                "plain_english_summary": plain_english_summary,
                "cryptographic_seal": seal,
                "forensic_report": forensic_report,
                "legal_notice": legal_notice,
            },
        )
    except Exception as exc:
        yield ServerSentEvent(
            event="error",
            data={"detail": f"{type(exc).__name__}: {exc}"},
        )


@app.get("/api/v1/vault/verify")
async def check_vault_integrity():
    return verify_vault_chain()


@app.get("/api/v1/vault/export/{audit_id}")
async def export_forensic_zip(audit_id: str, complainant_name: str = Query(default="Diljin C. J.")):
    """Exports a court-ready .zip containing ReportLab PDF Dossier, Ed25519 signature, WARC, and PNGs."""
    sealed = fetch_sealed_audit(audit_id)
    if not sealed:
        raise HTTPException(status_code=404, detail=f"Audit {audit_id} not found in v2 vault.")

    notice = generate_legal_notice(
        audit_id=audit_id,
        target_url=sealed["target_url"],
        forensic_report=sealed["evidence_bundle"]["forensic_report"],
        cryptographic_seal={
            "record_hash": sealed["record_hash"],
            "sealed_at": sealed["sealed_at"],
        },
        complainant_name=complainant_name,
    )
    zip_bytes = build_verifiable_evidence_zip(sealed, notice["notice_text"])
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{audit_id}_Court_Evidence_Pack.zip"'},
    )