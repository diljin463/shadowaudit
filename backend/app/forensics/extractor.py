from typing import Any

TOTAL_KEYWORDS = ("total_payable", "total_fare", "grand_total", "final_price", "total_amount", "amount_payable")
SURCHARGE_KEYWORDS = ("surcharge", "penalty", "markup", "surge")
DRIP_KEYWORDS = ("platform_fee", "handling_fee", "convenience", "drip", "service_fee", "booking_fee")
SNEAK_KEYWORDS = ("sneaking", "addon", "insurance", "protection", "donation", "tip")
REFERENCE_KEYWORDS = ("advertised_mrp", "mrp", "list_price", "original_price")
PRIOR_LOW_KEYWORDS = ("true_30d_lowest", "lowest_30d", "prior_price", "min_30d")


def extract_monetary_signals(payload: Any, prefix: str = "") -> dict[str, float]:
    """Recursively flattens any nested JSON/GraphQL payload into numeric price signals."""
    signals: dict[str, float] = {}
    if isinstance(payload, dict):
        for k, v in payload.items():
            path = f"{prefix}.{k}" if prefix else k
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                signals[path.lower()] = float(v)
            elif isinstance(v, (dict, list)):
                signals.update(extract_monetary_signals(v, path))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            signals.update(extract_monetary_signals(item, f"{prefix}[{idx}]"))
    return signals


def normalize_pricing_telemetry(payload: dict[str, Any]) -> dict[str, Any]:
    """Maps arbitrary JSON/WebSocket payloads into normalized forensic buckets."""
    flat = extract_monetary_signals(payload)

    def sum_matching(keywords: tuple[str, ...]) -> tuple[float, dict[str, float]]:
        matched = {k: v for k, v in flat.items() if any(kw in k.split(".")[-1] for kw in keywords)}
        return round(sum(matched.values()), 2), matched

    def first_matching(keywords: tuple[str, ...], default: float = 0.0) -> float:
        for kw in keywords:
            for k, v in flat.items():
                if kw in k.split(".")[-1]:
                    return round(v, 2)
        return default

    total_payable = first_matching(TOTAL_KEYWORDS)
    displayed_base = first_matching(("displayed_base_price", "base_fare", "base_price"), default=total_payable)
    clean_base = first_matching(("clean_catalog_base", "base_fare", "base_price"), default=displayed_base)
    surcharge_sum, surcharge_items = sum_matching(SURCHARGE_KEYWORDS)
    drip_sum, drip_items = sum_matching(DRIP_KEYWORDS)
    sneak_sum, sneak_items = sum_matching(SNEAK_KEYWORDS)
    advertised_mrp = first_matching(REFERENCE_KEYWORDS, default=0.0)
    true_30d_lowest = first_matching(PRIOR_LOW_KEYWORDS, default=0.0)

    if total_payable == 0.0 and displayed_base > 0:
        total_payable = round(displayed_base + drip_sum + sneak_sum, 2)

    return {
        "clean_base": clean_base,
        "displayed_base": displayed_base,
        "total_payable": total_payable,
        "surcharges_total": surcharge_sum,
        "surcharge_breakdown": surcharge_items,
        "drip_fees_total": drip_sum,
        "drip_breakdown": drip_items,
        "sneaked_addons_total": sneak_sum,
        "sneaked_breakdown": sneak_items,
        "advertised_mrp": advertised_mrp,
        "true_30d_lowest": true_30d_lowest,
        "raw_numeric_fields": flat,
    }