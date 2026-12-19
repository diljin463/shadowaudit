from typing import Any


RULE_TRANSLATIONS: dict[str, tuple[str, str]] = {
    "DRIP_PRICING": (
        "Hidden Checkout Fees",
        "The site showed a lower price at first, then added extra mandatory fees at checkout.",
    ),
    "BASKET_SNEAKING": (
        "Pre-Added Extras",
        "An extra paid item (such as insurance, warranty, or a donation) was added to the cart automatically.",
    ),
    "FALSE_URGENCY": (
        "Fake Countdown or Low Stock",
        "The site tried to rush your purchase using a timer or low-stock warning that may not be genuine.",
    ),
    "FAKE_DISCOUNT": (
        "Misleading Discount",
        "The 'before' price used to advertise the discount appears higher than its real 30-day lowest price.",
    ),
    "PERSONALIZED_PRICING": (
        "Different Prices for Different Users",
        "The same product cost more depending on your browsing profile, device, or session.",
    ),
    "BUNDLING": (
        "Forced Bundle",
        "You were nudged or required to buy an unrelated add-on alongside the main item.",
    ),
    "DISGUISED_AD": (
        "Hidden Advertisement",
        "A paid promotion was displayed to look like an ordinary search result or recommendation.",
    ),
    "SUBSCRIPTION_TRAP": (
        "Hard-to-Cancel Subscription",
        "Signing up was quick and easy, but cancelling was hidden or unusually difficult.",
    ),
    "SELF_AUDIT": (
        "Missing Dark-Pattern Self-Audit Certificate",
        "The website did not display a valid annual self-audit certificate confirming it avoids dark patterns.",
    ),
}


def build_plain_english_summary(
    target_url: str,
    analysis: dict[str, Any],
    sealed_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Translates ShadowAudit's forensic statistics, statutory rules, and crypto seals
    into clear, jargon-free language for everyday consumers.
    """
    stats = analysis.get("statistics", {})
    violations = analysis.get("violations", [])

    control_mean = stats.get("control_mean_inr")
    treatment_mean = stats.get("treatment_mean_inr")
    diff_inr = stats.get("mean_difference_inr")
    p_val = stats.get("p_value")
    is_sig = stats.get("statistically_significant", False)

    # 1. Headline Verdict
    if is_sig and diff_inr and diff_inr > 0:
        verdict = "Unfair Pricing Detected"
        risk_level = "HIGH"
        if control_mean is not None and treatment_mean is not None:
            headline = (
                f"A returning or tracked user was charged about ₹{diff_inr:,.0f} more "
                f"on average (₹{treatment_mean:,.0f} vs ₹{control_mean:,.0f} for a fresh visitor)."
            )
        else:
            headline = (
                f"A returning or tracked user was charged about ₹{diff_inr:,.0f} more "
                "on average than a fresh visitor."
            )
    elif violations:
        verdict = "Suspicious Tactics Found"
        risk_level = "MEDIUM"
        headline = (
            f"We found {len(violations)} potential consumer-protection issue(s) "
            "on this page that could mislead shoppers."
        )
    else:
        verdict = "No Unfair Pricing Found"
        risk_level = "LOW"
        headline = (
            "Both fresh and returning visitors saw fair, consistent pricing "
            "with no hidden checkout traps detected."
        )

    # 2. Confidence in plain English
    if p_val is None:
        confidence = "We couldn't run a full statistical check on this capture."
    elif p_val < 0.01:
        confidence = (
            f"Very high confidence ({(1 - p_val) * 100:.1f}% sure this price gap "
            "is intentional, not random chance)."
        )
    elif p_val < 0.05:
        confidence = (
            f"High confidence ({(1 - p_val) * 100:.1f}% sure this price gap "
            "is real, not a coincidence)."
        )
    else:
        confidence = (
            "Low confidence — the small price difference could easily be normal "
            "random fluctuation."
        )

    # 3. Issues in plain English
    plain_issues: list[dict[str, str]] = []
    for v in violations:
        code = str(v.get("rule_code") or v.get("pattern") or "").upper()
        matched_title, matched_desc = None, None
        for key, (title, desc) in RULE_TRANSLATIONS.items():
            if key in code:
                matched_title, matched_desc = title, desc
                break
        plain_issues.append(
            {
                "what_happened": matched_title or v.get("title", "Unfair Practice Detected"),
                "in_plain_english": matched_desc
                or v.get(
                    "description",
                    "This practice may violate Indian consumer protection rules.",
                ),
                "legal_reference": v.get(
                    "rule_ref", "Consumer Protection (E-Commerce) Rules"
                ),
            }
        )

    # 4. Proof / Seal explanation
    if sealed_record:
        proof_status = (
            "Tamper-Proof Seal Active: This report has been digitally locked and "
            "timestamped. If anyone alters even a single digit later, the seal breaks."
        )
    else:
        proof_status = (
            "Pending Seal: Evidence has not been cryptographically locked yet."
        )

    # 5. Clear next steps
    if risk_level in ("HIGH", "MEDIUM"):
        what_you_can_do = [
            "Download the PDF / ZIP Evidence Pack to keep a locked copy of what happened.",
            "Double-check the final checkout total before paying — look for pre-ticked boxes or extra fees.",
            "File a complaint on the National Consumer Helpline (NCH) at 1915 or consumerhelpline.gov.in using the attached notice.",
        ]
    else:
        what_you_can_do = [
            "No action needed right now — pricing looked consistent across both test sessions.",
            "You can still keep the downloaded report if you want a record of today's price.",
        ]

    return {
        "target_url": target_url,
        "verdict": verdict,
        "risk_level": risk_level,
        "headline": headline,
        "confidence_explained": confidence,
        "issues_found": plain_issues,
        "proof_explained": proof_status,
        "what_you_can_do": what_you_can_do,
    }