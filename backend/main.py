"""
AI-Powered SOC Platform - FastAPI Application Entrypoint
--------------------------------------------------------
Exposes RESTful endpoints for:
- Health and model readiness (/api/v1/health)
- Direct threat detection inference (/api/v1/threat/predict)
- Security log telemetry analysis (/api/v1/logs/analyze)
- Interactive OpenAPI documentation (/docs and /redoc)
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from backend.routers import health, threat, logs, incidents, mitre, bia, strategies, simulation, risk, dashboard, audit, auth, ingestion
from services.auth_service import AuthService
from services.log_ingestion import get_log_collector
from backend.database.connection import db_manager
from src.common.logger import get_logger

logger = get_logger("FastAPIApp")

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initializes ML model and database connections on startup, and cleans up on shutdown."""
    logger.info("Initializing AI-Powered SOC API...")
    try:
        engine = health.get_engine()
        logger.info(f"ML Model verified: {type(engine.model).__name__} (version: {engine.model_version})")
    except Exception as e:
        logger.error(f"Failed to load ML model on startup: {e}")
    
    # Initialize MongoDB connection & indexes
    db_manager.connect()

    # Seed default demonstration analyst/admin accounts
    AuthService.seed_default_users()

    yield

    logger.info("Shutting down AI-Powered SOC API...")
    await get_log_collector().stop()
    db_manager.close()

app = FastAPI(
    title="AI-Powered SOC Platform API",
    description=(
        "**Intelligent Threat Detection and Incident Response Platform**\n\n"
        "Features:\n"
        "- Real-time network flow telemetry analysis\n"
        "- XGBoost-driven multi-class threat classification (BENIGN, DoS, PortScan, BruteForce, Botnet)\n"
        "- MITRE ATT&CK Context Enrichment (Module 4)\n"
        "- Business Impact Analysis (Module 5)\n"
        "- Response Strategy Generation (Module 6 - Simulated Only)\n"
        "- MongoDB-backed Incident & Telemetry Persistence\n"
        "- SOC Analyst Approval and Incident Lifecycle Management\n"
        "- Privacy-preserving structured logging\n"
        "- Interactive OpenAPI documentation"
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# Enable CORS for local testing and future React frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register modular routers
app.include_router(health.router)
app.include_router(threat.router)
app.include_router(logs.router)
app.include_router(incidents.router)
app.include_router(mitre.router)
app.include_router(bia.router)
app.include_router(strategies.router)
app.include_router(simulation.router)
app.include_router(risk.router)
app.include_router(dashboard.router)
app.include_router(audit.router)
app.include_router(auth.router)
app.include_router(ingestion.router)

@app.get("/", tags=["General"])
async def root():
    """Root landing route linking to API documentation."""
    return {
        "project": "AI-Powered SOC: Intelligent Threat Detection Platform",
        "status": "operational",
        "version": "1.0.0",
        "docs": "/docs",
        "redoc": "/redoc",
        "endpoints": {
            "health": "/api/v1/health",
            "auth_login": "/api/v1/auth/login",
            "auth_register": "/api/v1/auth/register",
            "auth_me": "/api/v1/auth/me",
            "threat_predict": "/api/v1/threat/predict",
            "threat_explain": "/api/v1/threat/explain",
            "logs_analyze": "/api/v1/logs/analyze",
            "incidents": "/api/v1/incidents",
            "mitre_mappings": "/api/v1/mitre/mappings",
            "bia_calculate": "/api/v1/bia/calculate",
            "bia_assets": "/api/v1/bia/assets",
            "strategies": "/api/v1/strategies",
            "simulation_simulate": "/api/v1/simulation/simulate",
            "simulation_config": "/api/v1/simulation/config",
            "risk_calculate": "/api/v1/risk/calculate",
            "risk_config": "/api/v1/risk/config"
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=True)
