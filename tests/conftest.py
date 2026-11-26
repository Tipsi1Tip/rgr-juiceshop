"""Shared fixtures for the variant-7 regression suite.

The suite runs as a black-box HTTP client against a deployed Juice Shop target.
The base URL is taken from the TARGET environment variable, so the identical
tests run against the vulnerable copy (expected: failures) and the fixed copy
(expected: all pass):

    TARGET=http://127.0.0.1:4281 pytest -q      # vulnerable baseline
    TARGET=http://127.0.0.1:4280 pytest -q      # fixed build
"""
import datetime
import os
import pathlib

import pytest
import requests

BASE = os.environ.get("TARGET", "http://127.0.0.1:4280").rstrip("/")
ADMIN_EMAIL = "admin@juice-sh.op"
ADMIN_PASSWORD = "admin123"
EVIDENCE = (pathlib.Path(__file__).resolve().parent.parent / "evidence"
            / os.environ.get("EVIDENCE_TAG", "run"))


def admin_token():
    """Log in with the legitimate admin credentials (works on both copies)."""
    r = requests.post(f"{BASE}/rest/user/login",
                      json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}, timeout=30)
    r.raise_for_status()
    return r.json()["authentication"]["token"]


def record(name, resp, note=""):
    """Persist a request/response transcript as reproducible evidence."""
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    req = resp.request
    body = req.body if isinstance(req.body, (bytes, type(None))) else req.body.encode()
    body = (body or b"")[:1500].decode("latin-1")
    text = resp.text[:2500]
    (EVIDENCE / f"{name}.txt").write_text(
        f"# {datetime.datetime.now(datetime.UTC).isoformat()}  target={BASE}\n"
        f"# {note}\n"
        f"> {req.method} {req.url}\n"
        + "".join(f"> {k}: {v}\n" for k, v in req.headers.items() if k.lower() != "authorization")
        + (f">\n{body}\n" if body else "")
        + f"\n< HTTP {resp.status_code}  ({resp.elapsed.total_seconds():.3f}s)\n"
        + f"<\n{text}\n", encoding="utf-8")


@pytest.fixture(scope="session")
def base():
    return BASE


@pytest.fixture(scope="session")
def token():
    return admin_token()
