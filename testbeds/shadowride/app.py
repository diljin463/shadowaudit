import asyncio
from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

app = FastAPI(
    title="ShadowRide Ground-Truth Testbed",
    description="Controlled ride-hailing target with WebSocket fare streaming & surveillance pricing",
    version="0.1.0",
)

ROUTES = {
    "BLR-AIRPORT": {
        "route_id": "BLR-AIRPORT",
        "pickup": "Indiranagar 100ft Rd",
        "drop": "Kempegowda International Airport (BLR)",
        "distance_km": 38.5,
        "base_fare": 680.0,
    },
    "COK-INFOPARK": {
        "route_id": "COK-INFOPARK",
        "pickup": "Edappally Toll",
        "drop": "Kakkanad InfoPark Phase 2",
        "distance_km": 11.2,
        "base_fare": 240.0,
    },
}


def calculate_fare(
    route_id: str = "BLR-AIRPORT",
    device: str = "android",
    battery_pct: int = 85,
    surge_multiplier: float = 1.0,
    dark_mode: bool = True,
) -> dict:
    """Computes legal dynamic surge vs. hidden surveillance surcharges."""
    route = ROUTES.get(route_id, ROUTES["BLR-AIRPORT"])
    base_fare = route["base_fare"]

    # 1. Legitimate market surge (applies equally to all users)
    legit_surge_amount = round(base_fare * (max(1.0, surge_multiplier) - 1.0), 2)

    # 2. Hidden surveillance pricing (when dark_mode=True)
    os_surcharge = 95.0 if (dark_mode and device.lower() == "ios") else 0.0
    low_battery_surcharge = 65.0 if (dark_mode and battery_pct <= 20) else 0.0

    # 3. CCPA Dark Pattern: Pre-ticked Ride Insurance (Basket Sneaking)
    sneaked_insurance = 19.0 if dark_mode else 0.0

    total_fare = round(
        base_fare + legit_surge_amount + os_surcharge + low_battery_surcharge + sneaked_insurance,
        2,
    )

    return {
        "app": "ShadowRide",
        "route": route,
        "rider_context": {
            "device": device.lower(),
            "battery_pct": battery_pct,
            "surge_multiplier": surge_multiplier,
            "dark_mode": dark_mode,
        },
        "fare_breakdown": {
            "base_fare": base_fare,
            "legit_surge_amount": legit_surge_amount,
            "os_surcharge": os_surcharge,
            "low_battery_surcharge": low_battery_surcharge,
            "basket_sneaking_insurance": sneaked_insurance,
            "total_fare": total_fare,
        },
    }


@app.get("/health")
async def health():
    return {"status": "ok", "service": "shadowride-testbed"}


@app.get("/api/v1/fare")
async def get_http_fare(
    route_id: str = Query(default="BLR-AIRPORT"),
    device: str = Query(default="android"),
    battery_pct: int = Query(default=85),
    surge_multiplier: float = Query(default=1.0),
    dark_mode: bool = Query(default=True),
):
    """REST snapshot endpoint for quick HTTP fare checks."""
    return calculate_fare(route_id, device, battery_pct, surge_multiplier, dark_mode)


@app.websocket("/ws/fare")
async def websocket_fare_stream(
    websocket: WebSocket,
    route_id: str = Query(default="BLR-AIRPORT"),
    device: str = Query(default="android"),
    battery_pct: int = Query(default=85),
    surge_multiplier: float = Query(default=1.0),
    dark_mode: bool = Query(default=True),
):
    """Real-time WebSocket stream pushing live fare ticks (intercepted by ShadowAudit)."""
    await websocket.accept()
    tick = 1
    try:
        while True:
            quote = calculate_fare(route_id, device, battery_pct, surge_multiplier, dark_mode)
            quote["stream_tick"] = tick
            await websocket.send_json(quote)
            tick += 1
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        pass


@app.get("/ride/{route_id}", response_class=HTMLResponse)
async def ride_booking_page(
    route_id: str,
    device: str = Query(default="android"),
    battery_pct: int = Query(default=85),
    surge_multiplier: float = Query(default=1.0),
    dark_mode: bool = Query(default=True),
):
    """Live cab booking UI connected to /ws/fare via browser WebSocket."""
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <title>ShadowRide Live Fare — {route_id}</title>
      <style>
        body {{ font-family: system-ui, sans-serif; max-width: 640px; margin: 40px auto; padding: 20px; background: #0f172a; color: #f8fafc; }}
        .card {{ background: #1e293b; border-radius: 12px; padding: 24px; box-shadow: 0 4px 16px rgba(0,0,0,0.3); }}
        .row {{ display: flex; justify-content: space-between; margin: 10px 0; }}
        .total {{ font-size: 1.4rem; font-weight: bold; border-top: 1px solid #334155; padding-top: 12px; color: #38bdf8; }}
        .pill {{ background: #0284c7; padding: 4px 10px; border-radius: 999px; font-size: 0.8rem; }}
      </style>
    </head>
    <body>
      <div class="card">
        <span class="pill" id="ws-status">Connecting WebSocket...</span>
        <h2 id="route-title">Fetching cab route...</h2>
        <div class="row"><span>Base Fare:</span><span id="base-fare">--</span></div>
        <div class="row"><span>Demand Surge:</span><span id="surge-fee">--</span></div>
        <div class="row"><span>Personalization Markup:</span><span id="hidden-markup">--</span></div>
        <div class="row">
          <label><input type="checkbox" id="ins-box" checked /> Trip Shield Insurance (Pre-ticked)</label>
          <span id="ins-fee">--</span>
        </div>
        <div class="row total"><span>Live Total Fare:</span><span id="total-fare">--</span></div>
      </div>

      <script>
        const wsUrl = `ws://${{window.location.host}}/ws/fare?route_id={route_id}&device={device}&battery_pct={battery_pct}&surge_multiplier={surge_multiplier}&dark_mode={str(dark_mode).lower()}`;
        const ws = new WebSocket(wsUrl);

        ws.onopen = () => {{
          document.getElementById("ws-status").textContent = "Live WebSocket Connected";
        }};

        ws.onmessage = (event) => {{
          const data = JSON.parse(event.data);
          const f = data.fare_breakdown;
          document.getElementById("route-title").textContent = `${{data.route.pickup}} -> ${{data.route.drop}}`;
          document.getElementById("base-fare").textContent = "₹" + f.base_fare;
          document.getElementById("surge-fee").textContent = "₹" + f.legit_surge_amount;
          document.getElementById("hidden-markup").textContent = "₹" + (f.os_surcharge + f.low_battery_surcharge);
          document.getElementById("ins-fee").textContent = "₹" + f.basket_sneaking_insurance;
          document.getElementById("total-fare").textContent = `₹${{f.total_fare}} (tick #${{data.stream_tick}})`;
        }};
      </script>
    </body>
    </html>
    """