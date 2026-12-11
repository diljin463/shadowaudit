import asyncio
import json
from datetime import datetime, timezone
from typing import Any
from patchright.async_api import async_playwright, Response, WebSocket

from backend.app.calibration.personas import PersonaProfile, TWIN_PERSONAS, build_persona_url
from backend.app.core.security import validate_audit_target


async def capture_single_persona(
    browser: Any,
    target_url: str,
    persona: PersonaProfile,
    dark_mode: bool = True,
    wait_seconds: float = 2.5,
) -> dict[str, Any]:
    """Opens an isolated browser context for one persona and wiretaps JSON + WebSocket traffic."""
    final_url = build_persona_url(target_url, persona, dark_mode=dark_mode)

    context = await browser.new_context(
        user_agent=persona.user_agent,
        viewport=persona.viewport,
    )
    page = await context.new_page()

    captured_api_payloads: list[dict[str, Any]] = []
    captured_ws_frames: list[dict[str, Any]] = []

    async def handle_response(response: Response) -> None:
        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type and "/api/" in response.url:
            try:
                body = await response.json()
                captured_api_payloads.append(
                    {
                        "url": response.url,
                        "status": response.status,
                        "payload": body,
                    }
                )
            except Exception:
                pass

    def handle_websocket(ws: WebSocket) -> None:
        def on_frame_received(payload: str | bytes) -> None:
            if isinstance(payload, str):
                try:
                    parsed = json.loads(payload)
                    captured_ws_frames.append({"ws_url": ws.url, "payload": parsed})
                except json.JSONDecodeError:
                    pass

        ws.on("framereceived", on_frame_received)

    page.on("response", handle_response)
    page.on("websocket", handle_websocket)

    try:
        await page.goto(final_url, wait_until="domcontentloaded", timeout=15000)
        await asyncio.sleep(wait_seconds)
        page_title = await page.title()
    finally:
        await context.close()

    return {
        "persona": persona.model_dump(),
        "probed_url": final_url,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "page_title": page_title,
        "http_json_intercepts": captured_api_payloads,
        "websocket_frames": captured_ws_frames,
    }


async def run_twin_probe(
    target_url: str,
    dark_mode: bool = True,
    allow_external: bool = False,
) -> dict[str, Any]:
    """Runs Control and Treatment personas concurrently against the target URL."""
    validate_audit_target(target_url, allow_external=allow_external)

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        try:
            control_task = capture_single_persona(
                browser, target_url, TWIN_PERSONAS["control"], dark_mode=dark_mode
            )
            treatment_task = capture_single_persona(
                browser, target_url, TWIN_PERSONAS["treatment"], dark_mode=dark_mode
            )
            control_result, treatment_result = await asyncio.gather(
                control_task, treatment_task
            )
        finally:
            await browser.close()

    return {
        "target_url": target_url,
        "dark_mode_simulated": dark_mode,
        "control_capture": control_result,
        "treatment_capture": treatment_result,
    }