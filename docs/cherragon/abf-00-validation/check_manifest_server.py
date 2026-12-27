"""Call a manifest server as the platform client does and assert the results.

Usage: check_manifest_server.py URL FIXTURE_DIR [SIGNING_SECRET]
Without SIGNING_SECRET, assert that the server fails closed.
"""

import base64
import hashlib
import hmac
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

STREAMS = ["api_key", "basic", "bearer", "oauth"]


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token(key: str, **overrides: Any) -> str:
    """Same claims as the platform's InternalClientTokenInterceptor: sub, typ and exp, no aud."""
    claims = {
        "sub": "airbyte-server",
        "typ": "io.airbyte.auth.internal_client",
        "exp": int(time.time()) + 300,
        **overrides,
    }
    present = {name: value for name, value in claims.items() if value is not None}
    signed = b64(b'{"alg":"HS256"}') + "." + b64(json.dumps(present).encode())
    return signed + "." + b64(hmac.new(key.encode(), signed.encode(), hashlib.sha256).digest())


def call(url: str, body: Any = None, bearer: str | None = None) -> tuple[int, Any]:
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    data = None if body is None else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, data, headers), timeout=90
        ) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def main() -> None:
    base_url, fixtures = sys.argv[1].rstrip("/"), Path(sys.argv[2])
    secret = sys.argv[3] if len(sys.argv) > 3 else None
    manifest = json.loads((fixtures / "manifest.json").read_text())
    config, api = {"api_key": "fixture-key"}, f"{base_url}/v1/manifest"
    resolve = {"manifest": manifest, "context": {"workspace_id": "w", "project_id": "p"}}

    assert call(f"{base_url}/health/")[0] == 200
    if secret is None:
        status, _ = call(f"{api}/resolve", resolve, token("any-key"))
        assert status == 503, status
        print("PASS: no signing secret, so requests are refused with 503")
        return

    assert call(f"{base_url}/capabilities/") == (200, {"custom_code_execution": False})
    bearer = token(secret)
    status, body = call(f"{api}/resolve", resolve, bearer)
    assert status == 200 and len(body["manifest"]["streams"]) == 4, body
    status, body = call(
        f"{api}/full_resolve", {**resolve, "config": config, "stream_limit": 10}, bearer
    )
    assert status == 200 and len(body["manifest"]["streams"]) == 4, body
    for key, expected in (("fixture-key", True), ("wrong", False)):
        status, body = call(
            f"{api}/check", {"manifest": manifest, "config": {"api_key": key}}, bearer
        )
        assert status == 200 and body["success"] is expected, body
    status, body = call(f"{api}/discover", {"manifest": manifest, "config": config}, bearer)
    names = sorted(stream["name"] for stream in body["catalog"]["streams"])
    assert status == 200 and names == STREAMS, body
    for name in STREAMS:
        request = {**resolve, "config": config, "stream_name": name, "state": []}
        status, body = call(f"{api}/test_read", request, bearer)
        records = [r for s in body["slices"] for p in s["pages"] for r in p["records"]]
        assert status == 200 and len(records) == 5, body
    status, _ = call(f"{api}/resolve", {"manifest": {"type": "DeclarativeSource"}}, bearer)
    assert status == 400, status

    rejected = {
        "no token": None,
        "wrong key": token("x" * 40),
        "no exp": token(secret, exp=None),
        "other audience": token(secret, aud="other"),
    }
    for case, value in rejected.items():
        status, _ = call(f"{api}/resolve", resolve, value)
        assert status == 401, (case, status)
    print("PASS: resolve, full_resolve, check, discover, test_read, capabilities, token rules")


if __name__ == "__main__":
    main()
