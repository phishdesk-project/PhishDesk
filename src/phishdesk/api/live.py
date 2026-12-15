"""Live case API: `uvicorn phishdesk.api.live:app --host 127.0.0.1 --port 8000`.

Reads PHISHDESK_API_TOKEN (at least 32 characters), PHISHDESK_DATABASE_URL and
PHISHDESK_REDIS_URL from the environment and fails at startup if any is missing.
Never put these values in tracked files. Bind to loopback: the token is interim
authentication until SEC01, and TLS is SEC04. Until C08 (retention) and SEC05
(encryption at rest) are done, submit synthetic messages only.
"""

import os
import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from phishdesk.api.app import create_app
from phishdesk.api.auth import validate_token
from phishdesk.api.backend import LiveBackend
from phishdesk.worker.actors import make_broker, make_parse_actor


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is not set")
    return value


try:
    token = validate_token(_required("PHISHDESK_API_TOKEN"))
except ValueError as exc:
    raise SystemExit(str(exc)) from None

# hide_parameters: SQLAlchemy errors otherwise embed bound values (message content).
engine = create_engine(
    _required("PHISHDESK_DATABASE_URL"), pool_pre_ping=True, hide_parameters=True
)
sessions = sessionmaker(engine)
parse_case = make_parse_actor(make_broker(_required("PHISHDESK_REDIS_URL")), sessions)


def enqueue(job_id: uuid.UUID) -> None:
    parse_case.send(str(job_id))


app = create_app(LiveBackend(sessions, enqueue), token=token, mode="live")
