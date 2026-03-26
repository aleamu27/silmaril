import asyncio
import logging
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from arq import create_pool
from arq.connections import RedisSettings
from sqlalchemy import select

from config import settings
from db.session import AsyncSessionLocal
from db.models import Domain

logger = logging.getLogger(__name__)

DAILY_SCANNERS  = ["headers", "ssl", "uptime"]
WEEKLY_SCANNERS = ["endpoints", "dns"]


async def enqueue_daily_scans():
    logger.info("Enqueueing daily scans")
    redis = await create_pool(RedisSettings.from_dsn(settings.REDIS_URL))
    async with AsyncSessionLocal() as session:
        result  = await session.scalars(select(Domain).where(Domain.verified == True))
        domains = result.all()
        count   = 0
        for domain in domains:
            for scanner in DAILY_SCANNERS:
                await redis.enqueue_job("run_scan", domain.id, scanner)
                count += 1
    await redis.aclose()
    logger.info(f"Enqueued {count} daily scan jobs for {len(domains)} domains")


async def enqueue_weekly_scans():
    logger.info("Enqueueing weekly scans")
    redis = await create_pool(RedisSettings.from_dsn(settings.REDIS_URL))
    async with AsyncSessionLocal() as session:
        result  = await session.scalars(select(Domain).where(Domain.verified == True))
        domains = result.all()
        count   = 0
        for domain in domains:
            for scanner in WEEKLY_SCANNERS:
                await redis.enqueue_job("run_scan", domain.id, scanner)
                count += 1
    await redis.aclose()
    logger.info(f"Enqueued {count} weekly scan jobs for {len(domains)} domains")


async def main():
    logging.basicConfig(
        level  = logging.INFO,
        format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    scheduler = AsyncIOScheduler()
    scheduler.add_job(enqueue_daily_scans,  "interval", hours=24,   id="daily_scans")
    scheduler.add_job(enqueue_weekly_scans, "interval", hours=168,  id="weekly_scans")

    # Also run immediately on startup for PoC demo
    scheduler.add_job(enqueue_daily_scans,  "date", id="startup_daily")
    scheduler.add_job(enqueue_weekly_scans, "date", id="startup_weekly")

    scheduler.start()
    logger.info("Scheduler started")

    try:
        await asyncio.Event().wait()
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
