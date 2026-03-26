import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from db.session import init_db
from api.routers import domains, findings, scan

logging.basicConfig(
    level  = logging.INFO,
    format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title       = "Silmaril API",
    description = "Agentless website security monitoring",
    version     = "0.1.0",
    lifespan    = lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins  = ["*"],
    allow_methods  = ["*"],
    allow_headers  = ["*"],
)

app.include_router(domains.router,  prefix="/domains",  tags=["domains"])
app.include_router(findings.router, prefix="/findings", tags=["findings"])
app.include_router(scan.router,     prefix="/scan",     tags=["scan"])


@app.get("/health")
async def health():
    return {"status": "ok", "service": "silmaril-api"}
