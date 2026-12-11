from typing import Literal
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
from pydantic import BaseModel, Field


class PersonaProfile(BaseModel):
    """Defines a controlled digital identity for twin-session algorithmic auditing."""
    persona_id: str
    role: Literal["control", "treatment"]
    label: str
    device: Literal["android", "ios", "desktop"]
    city_tier: Literal["metro", "tier2"]
    battery_pct: int = Field(ge=1, le=100, default=85)
    logged_in: bool = False
    user_agent: str
    viewport: dict[str, int]


# Pre-calibrated Twin Personas for reproducible A/B forensic audits
TWIN_PERSONAS: dict[str, PersonaProfile] = {
    "control": PersonaProfile(
        persona_id="persona_control_android_t2",
        role="control",
        label="Control Baseline (Android / Tier-2 / Guest / 85% Battery)",
        device="android",
        city_tier="tier2",
        battery_pct=85,
        logged_in=False,
        user_agent=(
            "Mozilla/5.0 (Linux; Android 15; Pixel 8) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
        ),
        viewport={"width": 412, "height": 915},
    ),
    "treatment": PersonaProfile(
        persona_id="persona_treatment_ios_metro",
        role="treatment",
        label="Treatment Target (iOS / Metro / Logged-In / 12% Battery)",
        device="ios",
        city_tier="metro",
        battery_pct=12,
        logged_in=True,
        user_agent=(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
        ),
        viewport={"width": 393, "height": 852},
    ),
}


def build_persona_url(base_url: str, persona: PersonaProfile, dark_mode: bool = True) -> str:
    """Appends persona context query parameters safely for local ground-truth testbeds."""
    parsed = urlparse(base_url)
    existing_params = parse_qs(parsed.query)

    # Only inject testbed query flags when auditing local localhost testbeds
    if parsed.hostname in ("127.0.0.1", "localhost"):
        existing_params.update(
            {
                "device": [persona.device],
                "city_tier": [persona.city_tier],
                "battery_pct": [str(persona.battery_pct)],
                "logged_in": [str(persona.logged_in).lower()],
                "dark_mode": [str(dark_mode).lower()],
            }
        )

    new_query = urlencode(existing_params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))