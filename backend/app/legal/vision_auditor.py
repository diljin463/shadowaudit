import os
from pathlib import Path
from typing import Any
from dotenv import load_dotenv

load_dotenv()


def audit_screenshot_dark_patterns(screenshot_path: str | None) -> dict[str, Any]:
    """Inspects rendered checkout screenshot with Gemini Vision for visual UI dark patterns."""
    if not screenshot_path or not Path(screenshot_path).exists():
        return {
            "vision_mode": "skipped_no_screenshot",
            "visual_findings": [],
        }

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {
            "vision_mode": "offline_dom_heuristic_mode",
            "visual_findings": [
                "Visual screenshot captured and archived in evidence bundle. Configure GEMINI_API_KEY in .env to enable Gemini Vision UI dark-pattern OCR."
            ],
        }

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        img_bytes = Path(screenshot_path).read_bytes()

        prompt = (
            "You are an Indian CCPA Dark Patterns Forensic Auditor. Analyze this checkout screenshot "
            "and list any visual dark patterns (e.g., Fake Urgency countdown timers, Basket Sneaking pre-ticked boxes, "
            "Confirmshaming text, Drip Pricing hidden fees, or Interface Interference). Be concise and factual."
        )
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=[
                types.Part.from_bytes(data=img_bytes, mime_type="image/png"),
                prompt,
            ],
        )
        return {
            "vision_mode": "gemini_2_5_flash_multimodal",
            "visual_findings": [response.text.strip()] if response.text else [],
        }
    except Exception as exc:
        return {
            "vision_mode": f"vision_fallback ({type(exc).__name__})",
            "visual_findings": [],
        }