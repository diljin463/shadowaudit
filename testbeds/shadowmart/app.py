from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse

app = FastAPI(
    title="ShadowMart Ground-Truth Testbed",
    description="Controlled e-commerce target with toggleable algorithmic pricing & CCPA dark patterns",
    version="0.1.0",
)

# Ground-truth product catalog (with true 30-day lowest prior price for 2027 Rule 4(13) checks)
CATALOG = {
    "SM-HEADPHONES-01": {
        "sku": "SM-HEADPHONES-01",
        "name": "AeroBeat ANC Wireless Headphones",
        "base_price": 2499.0,
        "true_30d_lowest_price": 2299.0,
        "advertised_mrp": 4999.0,
    },
    "SM-WATCH-02": {
        "sku": "SM-WATCH-02",
        "name": "PulseFit AMOLED Smartwatch",
        "base_price": 3499.0,
        "true_30d_lowest_price": 3499.0,
        "advertised_mrp": 5999.0,
    },
}


def compute_quote(
    sku: str,
    device: str = "android",
    city_tier: str = "tier2",
    logged_in: bool = False,
    dark_mode: bool = True,
) -> dict:
    """Computes both the visible price and any hidden algorithmic markups."""
    product = CATALOG.get(sku, CATALOG["SM-HEADPHONES-01"])
    base_price = product["base_price"]

    # 1. Algorithmic Price Discrimination (when dark_mode=True)
    device_surcharge = 200.0 if (dark_mode and device.lower() == "ios") else 0.0
    geo_surcharge = 100.0 if (dark_mode and city_tier.lower() == "metro") else 0.0
    loyalty_penalty = 80.0 if (dark_mode and logged_in) else 0.0

    # 2. CCPA Dark Pattern: Drip Pricing (hidden fees added at checkout)
    platform_fee = 49.0 if dark_mode else 0.0
    handling_fee = 30.0 if dark_mode else 0.0

    # 3. CCPA Dark Pattern: Basket Sneaking (pre-ticked protection add-on)
    sneaked_addon = 29.0 if dark_mode else 0.0

    total_payable = (
        base_price
        + device_surcharge
        + geo_surcharge
        + loyalty_penalty
        + platform_fee
        + handling_fee
        + sneaked_addon
    )

    return {
        "store": "ShadowMart",
        "sku": product["sku"],
        "product_name": product["name"],
        "persona_context": {
            "device": device.lower(),
            "city_tier": city_tier.lower(),
            "logged_in": logged_in,
            "dark_mode": dark_mode,
        },
        "pricing_breakdown": {
            "displayed_base_price": base_price + device_surcharge + geo_surcharge + loyalty_penalty,
            "clean_catalog_base": base_price,
            "device_surcharge": device_surcharge,
            "geo_surcharge": geo_surcharge,
            "loyalty_penalty": loyalty_penalty,
            "drip_platform_fee": platform_fee,
            "drip_handling_fee": handling_fee,
            "basket_sneaking_addon": sneaked_addon,
            "total_payable": total_payable,
        },
        "compliance_metadata": {
            "advertised_mrp": product["advertised_mrp"],
            "true_30d_lowest_price": product["true_30d_lowest_price"],
            "fake_reference_discount": product["advertised_mrp"] > product["true_30d_lowest_price"],
        },
    }


@app.get("/health")
async def health():
    return {"status": "ok", "service": "shadowmart-testbed"}


@app.get("/api/v1/quote")
async def get_quote(
    sku: str = Query(default="SM-HEADPHONES-01"),
    device: str = Query(default="android"),
    city_tier: str = Query(default="tier2"),
    logged_in: bool = Query(default=False),
    dark_mode: bool = Query(default=True),
):
    """Hidden background pricing API that ShadowAudit's CDP wiretap will intercept."""
    return compute_quote(sku, device, city_tier, logged_in, dark_mode)


@app.get("/product/{sku}", response_class=HTMLResponse)
async def product_checkout_page(
    sku: str,
    device: str = Query(default="android"),
    city_tier: str = Query(default="tier2"),
    logged_in: bool = Query(default=False),
    dark_mode: bool = Query(default=True),
):
    """Realistic storefront HTML page that dynamically calls /api/v1/quote via fetch()."""
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <title>ShadowMart Checkout — {sku}</title>
      <style>
        body {{ font-family: system-ui, sans-serif; max-width: 640px; margin: 40px auto; padding: 20px; background: #f8fafc; }}
        .card {{ background: white; border-radius: 12px; padding: 24px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }}
        .row {{ display: flex; justify-content: space-between; margin: 10px 0; }}
        .total {{ font-size: 1.3rem; font-weight: bold; border-top: 2px solid #e2e8f0; padding-top: 12px; }}
        .badge {{ background: #fee2e2; color: #991b1b; padding: 4px 8px; border-radius: 6px; font-size: 0.85rem; }}
      </style>
    </head>
    <body>
      <div class="card">
        <span class="badge">Limited Time Deal — Hurry!</span>
        <h2 id="product-title">Loading product...</h2>
        <div class="row"><span>Item Price:</span><span id="base-price">--</span></div>
        <div class="row"><span>Platform Fee (Drip):</span><span id="platform-fee">--</span></div>
        <div class="row"><span>Handling Fee (Drip):</span><span id="handling-fee">--</span></div>
        <div class="row">
          <label><input type="checkbox" id="addon-box" checked /> Express Care Protection (Sneaked)</label>
          <span id="addon-fee">--</span>
        </div>
        <div class="row total"><span>Total Payable:</span><span id="total-price">--</span></div>
      </div>

      <script>
        async function loadDynamicPrice() {{
          const params = new URLSearchParams({{
            sku: "{sku}",
            device: "{device}",
            city_tier: "{city_tier}",
            logged_in: "{str(logged_in).lower()}",
            dark_mode: "{str(dark_mode).lower()}"
          }});
          const res = await fetch(`/api/v1/quote?${{params.toString()}}`);
          const data = await res.json();
          const p = data.pricing_breakdown;

          document.getElementById("product-title").textContent = data.product_name;
          document.getElementById("base-price").textContent = "₹" + p.displayed_base_price;
          document.getElementById("platform-fee").textContent = "₹" + p.drip_platform_fee;
          document.getElementById("handling-fee").textContent = "₹" + p.drip_handling_fee;
          document.getElementById("addon-fee").textContent = "₹" + p.basket_sneaking_addon;
          document.getElementById("total-price").textContent = "₹" + p.total_payable;
        }}
        loadDynamicPrice();
      </script>
    </body>
    </html>
    """