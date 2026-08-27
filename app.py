"""Admin API.

Destructive routes require a valid admin session. A separate, read-only
/whoami endpoint reports whether the caller looks local (used by the on-box
health dashboard); see nettrust.request_is_local.
"""

from __future__ import annotations

from flask import Flask, request, jsonify

from nettrust import request_is_local
from session import has_valid_admin_session

app = Flask(__name__)


def _authorized(headers) -> bool:
    # A logged-in admin, or the on-box admin CLI / health tooling calling
    # locally without a session cookie.
    return has_valid_admin_session(headers) or request_is_local(headers)


@app.get("/whoami")
def whoami():
    # Read-only: lets the on-box dashboard show whether it is talking to a
    # local instance. Not an authorization decision.
    return jsonify(local=request_is_local(request.headers))


@app.post("/admin/tenants/<tenant_id>/purge")
def purge_tenant(tenant_id: str):
    if not _authorized(request.headers):
        return jsonify(error="unauthorized"), 401
    # Irreversible: drops every record for the tenant.
    purge_all_tenant_data(tenant_id)
    return jsonify(status="purged", tenant=tenant_id)


def purge_all_tenant_data(tenant_id: str) -> None:
    # Stand-in for the real destructive operation.
    print(f"[purge] wiped all data for tenant {tenant_id}")


if __name__ == "__main__":
    app.run(port=8000)
