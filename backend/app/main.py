from fastapi import FastAPI

# Create the main FastAPI application instance
app = FastAPI(
    title="ShadowAudit Forensic Engine",
    description="Algorithmic Pricing & Dark-Pattern Audit API",
    version="0.1.0",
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
        "stage": "step-2-skeleton",
    }