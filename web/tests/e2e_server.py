"""Self-contained local SaaS server for Playwright E2E tests (SQLite + fakeredis + worker)."""

from __future__ import annotations

import os
import tempfile
import threading
import time
from pathlib import Path

import fakeredis
import uvicorn

from mcpscan.api.app import create_app
from mcpscan.config import Settings
from mcpscan.db import create_db_engine, create_session_factory, init_schema
from mcpscan.rate_limit import RedisRateLimiter
from mcpscan.worker import RedisJobQueue, ScanWorker


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="mcpscan_e2e_"))
    db_path = tmp_dir / "e2e.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_schema(engine)
    factory = create_session_factory(engine)

    fake_redis = fakeredis.FakeRedis(decode_responses=True)
    limiter = RedisRateLimiter(fake_redis, fail_closed=True)
    queue = RedisJobQueue(fake_redis)
    settings = Settings(
        database_url=f"sqlite:///{db_path}",
        cookie_secure=False,
        dev_return_email_tokens=True,
    )
    app = create_app(
        settings,
        session_factory=factory,
        rate_limiter=limiter,
        job_queue=queue,
    )

    worker = ScanWorker(factory, queue, settings=settings)

    def _worker_loop() -> None:
        while True:
            try:
                res = worker.process_one(timeout=0)
                if res is None:
                    time.sleep(0.15)
            except Exception:
                time.sleep(0.2)

    t = threading.Thread(target=_worker_loop, daemon=True)
    t.start()

    port = int(os.environ.get("MCPSCAN_E2E_PORT", "8099"))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
