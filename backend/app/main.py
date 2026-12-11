from fastapi import FastAPI, HTTPException, Query
from backend.app.telemetry.wiretap import run_twin_probe

app = FastAPI(
    title="ShadowAudit Forensic Engine",
    description="Algorithmic Pricing & Dark-Pattern Audit API",
    version="0.2.0",
)


@app.get("/")
async def root():
    return {
        "service": "ShadowAudit",
        "message": "Forensic API is online. Visit /docs to explore endpoints.",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "stage": "step-5-twin-wiretap",
    }


@app.post("/api/v1/probe")
async def trigger_twin_probe(
    target_url: str = Query(
        default="http://127.0.0.1:8001/product/SM-HEADPHONES-01",
        description="Target product or ride URL to audit with twin personas",
    ),
    dark_mode: bool = Query(
        default=True,
        description="Toggle dark-pattern simulation on local ground-truth testbeds",
    ),
):
    """Launches Control & Treatment stealth browsers concurrently and returns intercepted telemetry."""
    try:
        return await run_twin_probe(target_url=target_url, dark_mode=dark_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Probe failed: {exc}")