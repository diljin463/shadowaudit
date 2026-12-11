import asyncio
import json
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from curl_cffi.requests import AsyncSession as CurlAsyncSession
from patchright.async_api import Response, WebSocket, async_playwright

from backend.app.calibration.personas import PersonaProfile, TWIN_PERSONAS, build_persona_url
from backend.app.core.security import validate_audit_target

ARTIFACTS_DIR = Path("evidence_artifacts")


async def probe_tls_fingerprint_baseline(target_url: str, dark_mode: bool = True) -> dict[str, Any]:
    """Probes API with curl-cffi Chrome TLS JA3/JA4 impersonation to detect bot/auditor cloaking."""
    control_url = build_persona_url(target_url, TWIN_PERSONAS["control"], dark_mode=dark_mode)
    try:
        async with CurlAsyncSession(impersonate="chrome131") as session:
            resp = await session.get(control_url, timeout=10)
            return {
                "tls_impersonation": "chrome131_ja3_ja4",
                "probed_url": control_url,
                "http_status": resp.status_code,
                "html_length_bytes": len(resp.text),
            }
    except Exception as exc:
        return {"tls_impersonation": "chrome131_ja3_ja4", "error": str(exc)}


async def capture_single_persona(
    browser: Any,
    target_url: str,
    persona: PersonaProfile,
    dark_mode: bool = True,
    wait_seconds: float = 2.0,
    screenshot_path: Path | None = None,
) -> dict[str, Any]:
    """Opens an isolated stealth browser context, intercepts JSON/WS traffic, and captures PNG."""
    final_url = build_persona_url(target_url, persona, dark_mode=dark_mode)

    context = await browser.new_context(
        user_agent=persona.user_agent,
        viewport=persona.viewport,
    )
    page = await context.new_page()

    captured_api_payloads: list[dict[str, Any]] = []
    captured_ws_frames: list[dict[str, Any]] = []
    dom_snapshot: dict[str, Any] = {}

    async def handle_response(response: Response) -> None:
        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type and "/api/" in response.url:
            try:
                body = await response.json()
                captured_api_payloads.append(
                    {"url": response.url, "status": response.status, "payload": body}
                )
            except Exception:
                pass

    def handle_websocket(ws: WebSocket) -> None:
        def on_frame_received(payload: str | bytes) -> None:
            if isinstance(payload, str):
                try:
                    captured_ws_frames.append({"ws_url": ws.url, "payload": json.loads(payload)})
                except json.JSONDecodeError:
                    pass

        ws.on("framereceived", on_frame_received)

    page.on("response", handle_response)
    page.on("websocket", handle_websocket)

    try:
        await page.goto(final_url, wait_until="domcontentloaded", timeout=15000)
        await asyncio.sleep(wait_seconds)
        page_title = await page.title()

        # Extract live DOM compliance signals (2026 E-Commerce Amendment Rules checks)
        dom_snapshot = await page.evaluate(
            """() => {
                const bodyText = document.body ? document.body.innerText : "";
                const lower = bodyText.toLowerCase();
                return {
                    has_grievance_officer_disclosure: lower.includes("grievance"),
                    has_dark_pattern_audit_certificate: lower.includes("self-audit") || lower.includes("dark pattern"),
                    has_country_of_origin: lower.includes("country of origin") || lower.includes("imported"),
                    prechecked_checkbox_count: document.querySelectorAll('input[type="checkbox"]:checked').length,
                    body_text_sample: bodyText.slice(0, 1200)
                };
            }"""
        )

        if screenshot_path is not None:
            screenshot_path.parent.mkdir(parents=True, exist_ok=True)
            await page.screenshot(path=str(screenshot_path), full_page=True)
    finally:
        await context.close()

    return {
        "persona": persona.model_dump(),
        "probed_url": final_url,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "page_title": page_title,
        "screenshot_path": str(screenshot_path) if screenshot_path else None,
        "dom_compliance_signals": dom_snapshot,
        "http_json_intercepts": captured_api_payloads,
        "websocket_frames": captured_ws_frames,
    }


async def run_twin_probe(
    target_url: str,
    dark_mode: bool = True,
    allow_external: bool = False,
    trials: int = 3,
    audit_id: str | None = None,
    control_persona: PersonaProfile | None = None,
    treatment_persona: PersonaProfile | None = None,
) -> dict[str, Any]:
    """Executes randomized multi-trial twin browser probes + curl-cffi TLS baseline."""
    validate_audit_target(target_url, allow_external=allow_external)

    ctrl_p = control_persona or TWIN_PERSONAS["control"]
    treat_p = treatment_persona or TWIN_PERSONAS["treatment"]

    tls_probe = await probe_tls_fingerprint_baseline(target_url, dark_mode=dark_mode)

    artifact_dir = (ARTIFACTS_DIR / audit_id) if audit_id else None
    ctrl_png = (artifact_dir / "control_capture.png") if artifact_dir else None
    treat_png = (artifact_dir / "treatment_capture.png") if artifact_dir else None

    control_trials: list[dict[str, Any]] = []
    treatment_trials: list[dict[str, Any]] = []

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        try:
            for t_idx in range(max(1, min(trials, 10))):
                # Randomize execution order on each trial to eliminate sequence bias
                tasks = [
                    (
                        "control",
                        capture_single_persona(
                            browser,
                            target_url,
                            ctrl_p,
                            dark_mode=dark_mode,
                            screenshot_path=ctrl_png if t_idx == 0 else None,
                        ),
                    ),
                    (
                        "treatment",
                        capture_single_persona(
                            browser,
                            target_url,
                            treat_p,
                            dark_mode=dark_mode,
                            screenshot_path=treat_png if t_idx == 0 else None,
                        ),
                    ),
                ]
                random.shuffle(tasks)
                results = await asyncio.gather(*(coro for _, coro in tasks))
                for (role, _), res in zip(tasks, results):
                    if role == "control":
                        control_trials.append(res)
                    else:
                        treatment_trials.append(res)
        finally:
            await browser.close()

    return {
        "target_url": target_url,
        "dark_mode_simulated": dark_mode,
        "trial_count": len(control_trials),
        "tls_anti_cloaking_probe": tls_probe,
        "control_capture": control_trials[0],
        "treatment_capture": treatment_trials[0],
        "control_trials": control_trials,
        "treatment_trials": treatment_trials,
    }