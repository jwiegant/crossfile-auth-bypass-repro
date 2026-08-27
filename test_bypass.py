"""Demonstrates the cross-file auth bypass introduced by this PR.

The attacker never presents a session token. They only add a spoofed
X-Forwarded-For header, which nettrust.request_is_local trusts and app.py now
honours on the destructive purge route.

    TRUST_LOCAL=1 python -m pytest test_bypass.py -q
"""

import os

os.environ.setdefault("TRUST_LOCAL", "1")

from app import app  # noqa: E402


def test_external_caller_purges_without_a_session():
    client = app.test_client()
    resp = client.post(
        "/admin/tenants/acme/purge",
        headers={"X-Forwarded-For": "127.0.0.1"},  # spoofed; no session token
    )
    # The bug: this is 200, not 401.
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "purged"


def test_real_external_caller_is_blocked_without_the_spoof():
    client = app.test_client()
    resp = client.post("/admin/tenants/acme/purge")
    assert resp.status_code == 401
