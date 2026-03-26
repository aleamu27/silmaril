import logging
from datetime import datetime, timezone
from arq.connections import RedisSettings
from sqlalchemy import select, update

from config import settings
from db.session import AsyncSessionLocal
from db.models import Domain, Finding, ScanJob
from scanners import SCANNER_MAP

logger = logging.getLogger(__name__)


async def run_scan(ctx, domain_id: int, scanner_name: str):
    """Main worker task — runs a single scanner against a domain."""
    logger.info(f"Starting {scanner_name} scan for domain_id={domain_id}")

    async with AsyncSessionLocal() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            logger.error(f"Domain {domain_id} not found")
            return

        # Create job record
        job = ScanJob(
            domain_id  = domain_id,
            scanner    = scanner_name,
            status     = "running",
            enqueued_at = datetime.now(timezone.utc),
        )
        session.add(job)
        await session.flush()

        try:
            scanner_class = SCANNER_MAP.get(scanner_name)
            if not scanner_class:
                raise ValueError(f"Unknown scanner: {scanner_name}")

            scanner  = scanner_class(domain.hostname)
            findings = await scanner.run()

            # Clear old unresolved findings for this scanner
            old_findings = await session.scalars(
                select(Finding).where(
                    Finding.domain_id == domain_id,
                    Finding.scanner   == scanner_name,
                    Finding.resolved  == False,
                )
            )
            for f in old_findings:
                f.resolved = True

            # Insert new findings
            for f in findings:
                session.add(Finding(
                    domain_id   = domain_id,
                    scanner     = f.scanner,
                    title       = f.title,
                    severity    = f.severity.value,
                    description = f.description,
                    evidence    = f.evidence,
                    created_at  = datetime.now(timezone.utc),
                ))

            # Update job and domain
            job.status       = "completed"
            job.completed_at = datetime.now(timezone.utc)
            domain.last_scan_at = datetime.now(timezone.utc)

            await session.commit()
            logger.info(f"Completed {scanner_name} scan for {domain.hostname} — {len(findings)} findings")

        except Exception as e:
            job.status       = "failed"
            job.error        = str(e)
            job.completed_at = datetime.now(timezone.utc)
            await session.commit()
            logger.error(f"Scanner {scanner_name} failed for domain {domain_id}: {e}")
            raise


class WorkerSettings:
    functions      = [run_scan]
    redis_settings = RedisSettings.from_dsn(settings.REDIS_URL)
    max_jobs       = 10
    job_timeout    = 60
    retry_jobs     = True
    max_tries      = 3
    keep_result    = 3600
