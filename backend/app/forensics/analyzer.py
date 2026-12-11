from typing import Any


def _extract_latest_payload(capture: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Extracts the primary intercepted JSON payload from either HTTP REST or WebSocket frames."""
    http_list = capture.get("http_json_intercepts", [])
    if http_list:
        return "http_json", http_list[-1]["payload"]

    ws_list = capture.get("websocket_frames", [])
    if ws_list:
        return "websocket_stream", ws_list[-1]["payload"]

    raise ValueError("No structured JSON or WebSocket pricing telemetry captured from target.")


def analyze_twin_telemetry(probe_result: dict[str, Any]) -> dict[str, Any]:
    """Computes causal price deltas and maps findings to Indian consumer protection statutes."""
    channel_c, ctrl_payload = _extract_latest_payload(probe_result["control_capture"])
    channel_t, treat_payload = _extract_latest_payload(probe_result["treatment_capture"])

    violations: list[dict[str, Any]] = []

    # Branch A: E-Commerce Quote Telemetry (ShadowMart schema)
    if "pricing_breakdown" in ctrl_payload and "pricing_breakdown" in treat_payload:
        c_pb = ctrl_payload["pricing_breakdown"]
        t_pb = treat_payload["pricing_breakdown"]
        comp = treat_payload.get("compliance_metadata", {})

        clean_base = float(c_pb.get("clean_catalog_base", 0))
        ctrl_displayed = float(c_pb.get("displayed_base_price", 0))
        treat_displayed = float(t_pb.get("displayed_base_price", 0))
        ctrl_total = float(c_pb.get("total_payable", 0))
        treat_total = float(t_pb.get("total_payable", 0))

        persona_discrimination_delta = round(treat_displayed - ctrl_displayed, 2)
        total_overcharge_vs_clean = round(treat_total - clean_base, 2)

        if persona_discrimination_delta > 0:
            violations.append(
                {
                    "code": "ALGO_PRICE_DISCRIMINATION",
                    "severity": "HIGH",
                    "amount_inr": persona_discrimination_delta,
                    "statute": "Consumer Protection Act, 2019 Sec. 2(47) — Unfair Trade Practice",
                    "evidence": (
                        f"Treatment persona charged ₹{treat_displayed} vs Control ₹{ctrl_displayed} "
                        f"(device_surcharge=₹{t_pb.get('device_surcharge', 0)}, "
                        f"geo_surcharge=₹{t_pb.get('geo_surcharge', 0)}, "
                        f"loyalty_penalty=₹{t_pb.get('loyalty_penalty', 0)})."
                    ),
                }
            )

        drip_total = float(t_pb.get("drip_platform_fee", 0)) + float(
            t_pb.get("drip_handling_fee", 0)
        )
        if drip_total > 0:
            violations.append(
                {
                    "code": "CCPA_DP_08_DRIP_PRICING",
                    "severity": "HIGH",
                    "amount_inr": drip_total,
                    "statute": "CCPA Guidelines for Prevention and Regulation of Dark Patterns, 2023 (Annexure I — Drip Pricing)",
                    "evidence": (
                        f"Mandatory checkout fees of ₹{drip_total} (platform=₹{t_pb.get('drip_platform_fee', 0)}, "
                        f"handling=₹{t_pb.get('drip_handling_fee', 0)}) omitted from upfront catalog price."
                    ),
                }
            )

        sneaked = float(t_pb.get("basket_sneaking_addon", 0))
        if sneaked > 0:
            violations.append(
                {
                    "code": "CCPA_DP_02_BASKET_SNEAKING",
                    "severity": "MEDIUM",
                    "amount_inr": sneaked,
                    "statute": "CCPA Dark Patterns Guidelines, 2023 (Annexure I — Basket Sneaking) & E-Commerce Amendment Rules, 2026",
                    "evidence": f"Pre-ticked Express Care Protection add-on (₹{sneaked}) bundled without affirmative consent.",
                }
            )

        if comp.get("fake_reference_discount"):
            violations.append(
                {
                    "code": "ECOM_2026_PRIOR_PRICE_VIOLATION",
                    "severity": "HIGH",
                    "amount_inr": round(
                        float(comp.get("advertised_mrp", 0))
                        - float(comp.get("true_30d_lowest_price", 0)),
                        2,
                    ),
                    "statute": "Consumer Protection (E-Commerce) (Amendment) Rules, 2026 — Prior 30-Day Lowest Price Rule (effective Jan 1, 2027)",
                    "evidence": (
                        f"Advertised reference MRP ₹{comp.get('advertised_mrp')} exceeds true 30-day lowest price "
                        f"of ₹{comp.get('true_30d_lowest_price')}."
                    ),
                }
            )

        summary = {
            "domain": "e-commerce",
            "product_or_route": treat_payload.get("product_name", "Unknown SKU"),
            "clean_baseline_price_inr": clean_base,
            "control_total_inr": ctrl_total,
            "treatment_total_inr": treat_total,
            "persona_discrimination_delta_inr": persona_discrimination_delta,
            "total_hidden_overcharge_inr": total_overcharge_vs_clean,
        }

    # Branch B: Ride-Hailing WebSocket Fare Telemetry (ShadowRide schema)
    elif "fare_breakdown" in ctrl_payload and "fare_breakdown" in treat_payload:
        c_fb = ctrl_payload["fare_breakdown"]
        t_fb = treat_payload["fare_breakdown"]

        base_fare = float(c_fb.get("base_fare", 0))
        ctrl_total = float(c_fb.get("total_fare", 0))
        treat_total = float(t_fb.get("total_fare", 0))
        surveillance_markup = float(t_fb.get("os_surcharge", 0)) + float(
            t_fb.get("low_battery_surcharge", 0)
        )
        sneaked_ins = float(t_fb.get("basket_sneaking_insurance", 0))

        if surveillance_markup > 0:
            violations.append(
                {
                    "code": "SURVEILLANCE_FARE_DISCRIMINATION",
                    "severity": "HIGH",
                    "amount_inr": surveillance_markup,
                    "statute": "Consumer Protection Act, 2019 Sec. 2(47) — Unfair Trade Practice (Device/Battery Surveillance Pricing)",
                    "evidence": (
                        f"Identical route fare inflated by ₹{surveillance_markup} "
                        f"(os_surcharge=₹{t_fb.get('os_surcharge', 0)}, "
                        f"low_battery_surcharge=₹{t_fb.get('low_battery_surcharge', 0)})."
                    ),
                }
            )

        if sneaked_ins > 0:
            violations.append(
                {
                    "code": "CCPA_DP_02_BASKET_SNEAKING",
                    "severity": "MEDIUM",
                    "amount_inr": sneaked_ins,
                    "statute": "CCPA Guidelines for Prevention and Regulation of Dark Patterns, 2023 (Annexure I — Basket Sneaking)",
                    "evidence": f"Pre-ticked Trip Shield Insurance (₹{sneaked_ins}) added automatically to ride quote.",
                }
            )

        route = treat_payload.get("route", {})
        summary = {
            "domain": "ride-hailing",
            "product_or_route": f"{route.get('pickup', '')} -> {route.get('drop', '')}",
            "clean_baseline_price_inr": base_fare,
            "control_total_inr": ctrl_total,
            "treatment_total_inr": treat_total,
            "persona_discrimination_delta_inr": round(treat_total - ctrl_total, 2),
            "total_hidden_overcharge_inr": round(treat_total - base_fare, 2),
        }
    else:
        raise ValueError("Unrecognized telemetry payload structure.")

    risk_score = min(100, len(violations) * 25 + (15 if summary["persona_discrimination_delta_inr"] > 0 else 0))

    return {
        "telemetry_channels": {"control": channel_c, "treatment": channel_t},
        "forensic_risk_score": risk_score,
        "verdict": "VIOLATIONS_DETECTED" if violations else "COMPLIANT",
        "metrics": summary,
        "violations": violations,
    }