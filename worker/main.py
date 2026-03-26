import asyncio
import logging
from arq import run_worker
from worker.tasks import WorkerSettings

logging.basicConfig(
    level  = logging.INFO,
    format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

if __name__ == "__main__":
    run_worker(WorkerSettings)
