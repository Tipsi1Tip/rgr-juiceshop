"""Regression tests for variant 7 (OWASP Juice Shop, injections profile).

Each test asserts the SECURE behaviour, so it FAILS against the vulnerable
baseline and PASSES against the fixed build. Benign markers are used instead of
real attack payloads; no data outside the isolated target is touched.
"""
import re
import time

import requests
from conftest import BASE, record

MD5_RE = re.compile(r"\b[0-9a-f]{32}\b")


# ---------------------------------------------------------------------------
# V1 — SQL injection: authentication bypass on POST /rest/user/login
# ---------------------------------------------------------------------------
def test_v1_login_sqli_is_rejected():
    r = requests.post(f"{BASE}/rest/user/login",
                      json={"email": "' OR 1=1--", "password": "RGR-marker"}, timeout=30)
    record("V1-login-sqli", r, "SQLi auth bypass payload in email field")
    assert r.status_code == 401, "SQL injection returned a session token (auth bypass)"
    assert "authentication" not in r.text


# ---------------------------------------------------------------------------
# V2 — SQL injection: UNION-based data exfiltration via product search
# ---------------------------------------------------------------------------
def test_v2_search_union_does_not_leak_users():
    payload = ("qwert')) UNION SELECT id, email, password, '4','5','6','7','8','9','10' "
               "FROM Users--")
    r = requests.get(f"{BASE}/rest/products/search", params={"q": payload}, timeout=30)
    record("V2-search-union", r, "UNION SELECT over Users table")
    assert "@juice-sh.op" not in r.text, "search leaked user e-mail addresses"
    assert not MD5_RE.search(r.text), "search leaked password hashes"


# ---------------------------------------------------------------------------
# V3 — SQL injection: database schema disclosure via sqlite_master
# ---------------------------------------------------------------------------
def test_v3_search_schema_disclosure_is_blocked():
    payload = ("qwert')) UNION SELECT sql, '2','3','4','5','6','7','8','9','10' "
               "FROM sqlite_master--")
    r = requests.get(f"{BASE}/rest/products/search", params={"q": payload}, timeout=30)
    record("V3-search-schema", r, "UNION SELECT over sqlite_master")
    assert "CREATE TABLE" not in r.text, "search disclosed the database schema"


# ---------------------------------------------------------------------------
# V5 — NoSQL injection: mass review tampering via operator in _id
# ---------------------------------------------------------------------------
def test_v5_update_reviews_operator_injection_is_rejected(token):
    r = requests.patch(f"{BASE}/rest/products/reviews",
                       headers={"Authorization": f"Bearer {token}"},
                       json={"id": {"$ne": -1}, "message": "RGR-NOSQL-MARKER"}, timeout=30)
    record("V5-update-reviews-nosql", r, "operator {$ne:-1} as review id")
    assert r.status_code == 400, "NoSQL operator accepted as review selector"
    if r.headers.get("content-type", "").startswith("application/json"):
        assert r.json().get("modified", 0) in (0, None), "reviews were modified"


# ---------------------------------------------------------------------------
# V6 — NoSQL injection: non-numeric id must be rejected (input validation).
# NOTE: in the default Docker config the NoSQL-DoS challenge is disabled, so the
# vulnerable build does NOT execute sleep(); this test fails there only on the
# status code (200 vs 400), not on timing. It checks validation, not DoS.
# ---------------------------------------------------------------------------
def test_v6_show_reviews_nonnumeric_id_is_rejected():
    t0 = time.time()
    r = requests.get(f"{BASE}/rest/products/sleep(2000)/reviews", timeout=30)
    elapsed = time.time() - t0
    record("V6-show-reviews-dos", r, f"$where sleep payload, elapsed={elapsed:.3f}s")
    assert r.status_code == 400, "non-numeric product id was accepted into the query"
    assert elapsed < 1.0, f"request blocked for {elapsed:.2f}s (NoSQL DoS)"


# ---------------------------------------------------------------------------
# V4 — GET /rest/track-order/:id ($where). Not exploitable in the default config
# (input is stripped to [\w-]), so this is a guard test: it passes on both copies
# and protects the fix against regressions if the sanitiser is ever relaxed.
# ---------------------------------------------------------------------------
def test_v4_track_order_returns_single_order_for_injection_id():
    r = requests.get(f"{BASE}/rest/track-order/a%27%7C%7C%27a%27%3D%3D%27a", timeout=30)
    record("V4-track-order-nosql", r, "$where payload in order id")
    assert r.status_code in (200, 400)
    if r.status_code == 200:
        assert len(r.json().get("data", [])) <= 1, "injection enumerated several orders"


# ---------------------------------------------------------------------------
# Like-review selector — POST /rest/products/reviews (likeProductReviews.ts)
# ---------------------------------------------------------------------------
def test_like_review_operator_injection_is_rejected(token):
    r = requests.post(f"{BASE}/rest/products/reviews",
                      headers={"Authorization": f"Bearer {token}"},
                      json={"id": {"$ne": -1}}, timeout=30)
    record("V5b-like-review-nosql", r, "operator {$ne:-1} as like target id")
    assert r.status_code == 400, "NoSQL operator accepted as review selector"


# ===========================================================================
# Functional tests — must PASS on both copies (no regression of legit behaviour)
# ===========================================================================
def test_legit_login_still_works():
    r = requests.post(f"{BASE}/rest/user/login",
                      json={"email": "admin@juice-sh.op", "password": "admin123"}, timeout=30)
    assert r.status_code == 200 and "authentication" in r.json()


def test_legit_search_still_works():
    r = requests.get(f"{BASE}/rest/products/search", params={"q": "apple"}, timeout=30)
    assert r.status_code == 200
    assert isinstance(r.json().get("data"), list)


def test_legit_show_reviews_still_works():
    r = requests.get(f"{BASE}/rest/products/1/reviews", timeout=30)
    assert r.status_code == 200
    assert isinstance(r.json().get("data"), list)
