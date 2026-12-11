import os
from datetime import datetime, timezone
from typing import Any
from dotenv import load_dotenv

load_dotenv()


def _build_deterministic_notice(
    audit_id: str,
    target_url: str,
    forensic_report: dict[str, Any],
    cryptographic_seal: dict[str, Any],
    complainant_name: str,
) -> str:
    """Deterministic statutory notice fallback when GEMINI_API_KEY is not configured."""
    metrics = forensic_report["metrics"]
    violations = forensic_report["violations"]
    today_str = datetime.now(timezone.utc).strftime("%d %B %Y")

    violation_lines = "\n".join(
        [
            f"  {idx}. [{v['code']}] (Disputed Amount: ₹{v['amount_inr']}) — {v['statute']}\n"
            f"     Forensic Finding: {v['evidence']}"
            for idx, v in enumerate(violations, start=1)
        ]
    )

    return f"""FORMAL PRE-LITIGATION LEGAL NOTICE UNDER SECTION 35 OF THE CONSUMER PROTECTION ACT, 2019
Date: {today_str}
Forensic Audit Reference ID: {audit_id}
Cryptographic Evidence Hash (RFC 8785 JCS + SHA-256): {cryptographic_seal['record_hash']}

TO:
The Grievance Officer / Compliance Head,
Target Digital Platform ({target_url})

FROM:
{complainant_name} (Aggrieved Consumer)

SUBJECT: Notice Regarding Unfair Trade Practices, Algorithmic Price Discrimination, and Prohibited Dark Patterns

Sir/Madam,

1. Take notice that on {today_str}, a controlled twin-persona forensic network audit (Audit ID: {audit_id}) was conducted against your platform endpoint ({target_url}) for "{metrics['product_or_route']}".

2. Simultaneous telemetry captures between a Control Baseline Persona and a Treatment Consumer Persona revealed an unlawful total overcharge of ₹{metrics['total_hidden_overcharge_inr']} above the clean baseline price of ₹{metrics['clean_baseline_price_inr']} (Control Total: ₹{metrics['control_total_inr']} vs. Treatment Total: ₹{metrics['treatment_total_inr']}).

3. Specific Statutory Violations Detected:
{violation_lines}

4. Legal Liability:
   The above practices constitute "Unfair Trade Practices" under Section 2(47) of the Consumer Protection Act, 2019, violate Annexure I of the Central Consumer Protection Authority (CCPA) Guidelines for Prevention and Regulation of Dark Patterns, 2023, and contravene the mandatory transparency, anti-bundling, and prior-price disclosure obligations notified under the Consumer Protection (E-Commerce) (Amendment) Rules, 2026 (effective 1 January 2027).

5. Demands & Redressal Escalation:
   You are hereby called upon within 15 days of receipt of this notice to:
   (a) Immediately cease algorithmic persona-based price discrimination, drip pricing, and pre-ticked basket sneaking on the cited listing;
   (b) Refund the excess overcharged sum of ₹{metrics['total_hidden_overcharge_inr']} along with applicable interest; and
   (c) Furnish written confirmation of compliance in accordance with Rule 4 grievance timelines.

   Failing compliance within 15 days, the undersigned shall initiate formal proceedings before the District Consumer Disputes Redressal Commission via the e-Jagriti portal (https://e-jagriti.gov.in/) and lodge a regulatory complaint with the National Consumer Helpline (NCH — Toll-Free 1915 / https://consumerhelpline.gov.in/) and the Central Consumer Protection Authority (CCPA), relying upon the tamper-evident RFC 8785 SHA-256 forensic ledger record cited above.

Yours faithfully,
{complainant_name}
Generated & Sealed by ShadowAudit Forensic Engine"""


def generate_legal_notice(
    audit_id: str,
    target_url: str,
    forensic_report: dict[str, Any],
    cryptographic_seal: dict[str, Any],
    complainant_name: str = "Aggrieved Consumer",
) -> dict[str, Any]:
    """Generates a grounded legal notice via Gemini 2.5 Flash, with deterministic fallback."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()

    if not api_key:
        notice_text = _build_deterministic_notice(
            audit_id, target_url, forensic_report, cryptographic_seal, complainant_name
        )
        return {
            "generation_mode": "deterministic_statutory_template",
            "model_used": "offline-rule-engine",
            "notice_text": notice_text,
            "filing_portals": {
                "national_consumer_helpline": "https://consumerhelpline.gov.in/ (Toll-Free: 1915 / WhatsApp: 8800001915)",
                "consumer_commission_efiling": "https://e-jagriti.gov.in/",
            },
        }

    from google import genai

    client = genai.Client(api_key=api_key)
    prompt = f"""You are an Indian Consumer Protection Legal Drafting Assistant.
Draft a formal, concise Pre-Litigation Consumer Legal Notice under Section 35 of the Consumer Protection Act, 2019 based ONLY on the verified forensic audit telemetry below. Do not invent any facts or figures not present in the data.

Verified Forensic Evidence:
- Complainant Name: {complainant_name}
- Audit ID: {audit_id}
- Target URL: {target_url}
- RFC 8785 SHA-256 Evidence Hash: {cryptographic_seal['record_hash']}
- Metrics: {forensic_report['metrics']}
- Statutory Violations: {forensic_report['violations']}

Include:
1. Header with Date, Audit ID, and SHA-256 Evidence Hash.
2. Exact rupee comparison between Control and Treatment personas.
3. Citations to Consumer Protection Act 2019 Section 2(47), CCPA Dark Patterns Guidelines 2023, and Consumer Protection (E-Commerce) (Amendment) Rules 2026 (effective 1 January 2027).
4. A 15-day compliance demand and escalation warning mentioning National Consumer Helpline (1915 / consumerhelpline.gov.in) and e-Jagriti (e-jagriti.gov.in).
"""
    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
        )
        notice_text = response.text or _build_deterministic_notice(
            audit_id, target_url, forensic_report, cryptographic_seal, complainant_name
        )
        mode = "gemini_ai_grounded"
        model_used = "gemini-2.5-flash"
    except Exception:
        notice_text = _build_deterministic_notice(
            audit_id, target_url, forensic_report, cryptographic_seal, complainant_name
        )
        mode = "deterministic_fallback_on_api_error"
        model_used = "offline-rule-engine"

    return {
        "generation_mode": mode,
        "model_used": model_used,
        "notice_text": notice_text,
        "filing_portals": {
            "national_consumer_helpline": "https://consumerhelpline.gov.in/ (Toll-Free: 1915 / WhatsApp: 8800001915)",
            "consumer_commission_efiling": "https://e-jagriti.gov.in/",
        },
    }