from typing import Any
from backend.app.forensics.extractor import normalize_pricing_telemetry
from backend.app.forensics.rules_engine import get_active_rules, record_and_query_30d_lowest
from backend.app.forensics.statistics import evaluate_statistical_significance


def _extract_latest_payload(capture: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    http_list = capture.get("http_json_intercepts", [])
    if http_list:
        return "http_json", http_list[-1]["payload"]
    ws_list = capture.get("websocket_frames", [])
    if ws_list:
        return "websocket_stream", ws_list[-1]["payload"]
    raise ValueError("No structured JSON or WebSocket pricing telemetry captured from target.")


def analyze_twin_telemetry(probe_result: dict[str, Any]) -> dict[str, Any]:
    """Runs schema-agnostic extraction, EconML/SciPy hypothesis tests, and 2026 statutory rules."""
    rules = get_active_rules()

    control_trials = probe_result.get("control_trials") or [probe_result["control_capture"]]
    treatment_trials = probe_result.get("treatment_trials") or [probe_result["treatment_capture"]]

    ctrl_norms = [normalize_pricing_telemetry(_extract_latest_payload(c)[1]) for c in control_trials]
    treat_norms = [normalize_pricing_telemetry(_extract_latest_payload(t)[1]) for t in treatment_trials]

    ctrl_totals = [n["total_payable"] for n in ctrl_norms]
    treat_totals = [n["total_payable"] for n in treat_norms]
    stats_report = evaluate_statistical_significance(ctrl_totals, treat_totals)

    channel_c, raw_ctrl = _extract_latest_payload(control_trials[0])
    channel_t, raw_treat = _extract_latest_payload(treatment_trials[0])
    c0, t0 = ctrl_norms[0], treat_norms[0]

    item_name = (
        raw_treat.get("product_name")
        or (
            f"{raw_treat['route'].get('pickup')} -> {raw_treat['route'].get('drop')}"
            if isinstance(raw_treat.get("route"), dict)
            else probe_result.get("target_url", "Unknown Target")
        )
    )
    domain = "ride-hailing" if "fare_breakdown" in raw_treat else "e-commerce"

    historical_low = record_and_query_30d_lowest(
        sku_or_route=item_name,
        clean_price=c0["clean_base"],
        treatment_price=t0["total_payable"],
    )
    effective_30d_low = min(historical_low, t0["true_30d_lowest"]) if t0["true_30d_lowest"] > 0 else historical_low

    persona_delta = round(t0["displayed_base"] - c0["displayed_base"], 2)
    total_overcharge = round(t0["total_payable"] - c0["clean_base"], 2)

    violations: list[dict[str, Any]] = []

    def maybe_add(rule_code: str, amount: float, evidence: str) -> None:
        rule = rules.get(rule_code)
        if rule and rule["enabled"] and amount >= rule["threshold_inr"]:
            violations.append(
                {
                    "code": rule_code,
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "amount_inr": round(amount, 2),
                    "statute": rule["statute_citation"],
                    "evidence": evidence,
                }
            )

    if persona_delta > 0:
        maybe_add(
            "CPA_2019_S2_47_ALGO_DISCRIMINATION",
            persona_delta,
            f"Treatment persona charged ₹{t0['displayed_base']} vs Control ₹{c0['displayed_base']} "
            f"across {len(control_trials)} trial(s). Surcharge components: {t0['surcharge_breakdown']}.",
        )

    if t0["drip_fees_total"] > 0:
        maybe_add(
            "CCPA_DP_08_DRIP_PRICING",
            t0["drip_fees_total"],
            f"Mandatory late-stage checkout fees totaling ₹{t0['drip_fees_total']}: {t0['drip_breakdown']}.",
        )

    if t0["sneaked_addons_total"] > 0:
        maybe_add(
            "CCPA_DP_02_BASKET_SNEAKING",
            t0["sneaked_addons_total"],
            f"Pre-ticked / bundled add-ons totaling ₹{t0['sneaked_addons_total']}: {t0['sneaked_breakdown']}.",
        )

    if t0["advertised_mrp"] > effective_30d_low and effective_30d_low > 0:
        maybe_add(
            "ECOM_2026_R4_13_PRIOR_PRICE",
            t0["advertised_mrp"] - effective_30d_low,
            f"Advertised reference MRP ₹{t0['advertised_mrp']} exceeds verified 30-day lowest price ₹{effective_30d_low}.",
        )

    # DOM Compliance checks under 2026 E-Commerce Amendment Rules
    dom_sig = treatment_trials[0].get("dom_compliance_signals", {})
    if dom_sig:
        if not dom_sig.get("has_dark_pattern_audit_certificate", False):
            maybe_add(
                "ECOM_2026_R4_15_SELF_AUDIT_CERT",
                0.0,
                "No annual Dark Patterns Self-Audit Certificate disclosure detected in rendered page DOM.",
            )
        if not dom_sig.get("has_grievance_officer_disclosure", False):
            maybe_add(
                "ECOM_2026_R4_2_GRIEVANCE_DISCLOSURE",
                0.0,
                "No Grievance Officer contact disclosure detected in rendered page DOM.",
            )

    risk_score = min(
        100,
        len(violations) * 20 + (20 if stats_report.get("statistically_significant") else 0),
    )

    return {
        "telemetry_channels": {"control": channel_c, "treatment": channel_t},
        "forensic_risk_score": risk_score,
        "verdict": "VIOLATIONS_DETECTED" if violations else "COMPLIANT",
        "metrics": {
            "domain": domain,
            "product_or_route": item_name,
            "clean_baseline_price_inr": c0["clean_base"],
            "control_total_inr": c0["total_payable"],
            "treatment_total_inr": t0["total_payable"],
            "persona_discrimination_delta_inr": persona_delta,
            "total_hidden_overcharge_inr": total_overcharge,
            "verified_30d_lowest_price_inr": effective_30d_low,
        },
        "statistical_proof": stats_report,
        "dom_compliance_signals": dom_sig,
        "violations": violations,
    }