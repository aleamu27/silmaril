from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from arq import create_pool
from arq.connections import RedisSettings

from config import settings
from db.session import AsyncSessionLocal
from db.models import Domain
from scanners import SCANNER_MAP

router = APIRouter()


class ScanRequest(BaseModel):
    scanners: list[str] | None = None  # None = run all


class ScanResponse(BaseModel):
    domain_id: int
    hostname:  str
    enqueued:  list[str]


@router.post("/{domain_id}", response_model=ScanResponse)
async def trigger_scan(domain_id: int, body: ScanRequest = ScanRequest()):
    """Trigger an immediate scan for a domain. Domain must be verified."""
    async with AsyncSessionLocal() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(status_code=404, detail="Domain not found")
        if not domain.verified:
            raise HTTPException(
                status_code=400,
                detail="Domain must be verified before scanning"
            )

    scanners_to_run = body.scanners or list(SCANNER_MAP.keys())

    # Validate scanner names
    invalid = [s for s in scanners_to_run if s not in SCANNER_MAP]
    if invalid:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scanners: {invalid}. Valid: {list(SCANNER_MAP.keys())}"
        )

    redis = await create_pool(RedisSettings.from_dsn(settings.REDIS_URL))
    for scanner in scanners_to_run:
        await redis.enqueue_job("run_scan", domain_id, scanner)
    await redis.aclose()

    return ScanResponse(
        domain_id = domain_id,
        hostname  = domain.hostname,
        enqueued  = scanners_to_run,
    )


@router.post("/direct/{domain_id}", response_model=dict)
async def run_scan_direct(domain_id: int, scanner_name: str):
    """
    Run a single scanner directly (bypasses queue).
    Useful for testing and PoC demos.
    """
    async with AsyncSessionLocal() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(status_code=404, detail="Domain not found")

    if scanner_name not in SCANNER_MAP:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scanner. Valid: {list(SCANNER_MAP.keys())}"
        )

    scanner_class = SCANNER_MAP[scanner_name]
    scanner       = scanner_class(domain.hostname)
    findings      = await scanner.run()

    return {
        "domain":   domain.hostname,
        "scanner":  scanner_name,
        "findings": [
            {
                "title":       f.title,
                "severity":    f.severity.value,
                "description": f.description,
                "evidence":    f.evidence,
            }
            for f in findings
        ],
    }
