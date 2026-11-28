"""Shared fixtures and helpers."""

from __future__ import annotations

import json
import stat
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from janassan.config import Config
from janassan.database import Database
from janassan.models import (
    MEDIUM,
    EvidenceRecord,
    SourceResult,
    SubdomainRecord,
)
from janassan.sources import Source

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def config(tmp_path: Path) -> Config:
    return Config(
        home=tmp_path,
        db_path=tmp_path / "data" / "janassan.db",
        exports_dir=tmp_path / "exports",
        backups_dir=tmp_path / "backups",
        http_timeout=5,
        http_retries=1,
        http_backoff=0,
        subfinder_timeout=10,
    )


@pytest.fixture
def db(tmp_path: Path):
    database = Database(tmp_path / "test.db")
    yield database
    database.close()


class FakeSource(Source):
    """Source returning canned results (or raising) for tracker/CLI tests."""

    def __init__(self, name: str, hostnames=(), evidence=(), error: Exception | None = None):
        super().__init__(config=None)  # type: ignore[arg-type]
        self.name = name
        self.description = f"fake {name}"
        self._hostnames = set(hostnames)
        self._evidence = list(evidence)
        self._error = error

    def collect(self, domain: str) -> SourceResult:
        if self._error:
            raise self._error
        return SourceResult(self.name, set(self._hostnames), list(self._evidence))


def evidence(host: str, when: datetime, source: str = "crtsh",
             etype: str = "ct_log_entry_timestamp", confidence: str = MEDIUM) -> EvidenceRecord:
    return EvidenceRecord(host, when, source, etype, confidence, T0)


def make_record(name: str, first=T0, last=None, creation=None, is_new=False,
                status="active", sources=("subfinder",)) -> SubdomainRecord:
    ev = [creation] if creation else []
    return SubdomainRecord(
        root_domain="example.com", name=name, first_seen=first, last_seen=last or first,
        status=status, is_new=is_new, discovery_sources=list(sources),
        evidence=ev, creation=creation,
    )


def days(n: int) -> datetime:
    return T0 + timedelta(days=n)


class _Handler(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, bytes]] = {}
    requests: list[tuple[str, dict[str, str]]] = []

    def do_GET(self):  # noqa: N802
        type(self).requests.append((self.path, dict(self.headers)))
        path = self.path.split("?")[0]
        status, body = type(self).routes.get(path, (404, b"not found"))
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence
        pass


class LocalServer:
    def __init__(self):
        handler = type("Handler", (_Handler,), {"routes": {}, "requests": []})
        self.handler = handler
        self.httpd = HTTPServer(("127.0.0.1", 0), handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def route(self, path: str, body, status: int = 200):
        data = body if isinstance(body, bytes) else (
            body.encode() if isinstance(body, str) else json.dumps(body).encode()
        )
        self.handler.routes[path] = (status, data)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server():
    srv = LocalServer()
    yield srv
    srv.close()


@pytest.fixture
def fake_subfinder(tmp_path: Path):
    """Create an executable that mimics subfinder's JSON-lines output."""

    def create(stdout: str = "", exit_code: int = 0, stderr: str = "", sleep: float = 0) -> str:
        script = tmp_path / "fake-subfinder"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import sys, time, json\n"
            f"time.sleep({sleep})\n"
            "json.dump(sys.argv[1:], open(__file__ + '.args', 'w'))\n"
            f"sys.stdout.write({stdout!r})\n"
            f"sys.stderr.write({stderr!r})\n"
            f"sys.exit({exit_code})\n"
        )
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        return str(script)

    return create
