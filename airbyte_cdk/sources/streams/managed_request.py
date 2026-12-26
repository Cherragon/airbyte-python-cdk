# Copyright (c) 2026 Airbyte, Inc., all rights reserved.

"""Transport capability for workload-scoped authentication (no HTTP client imports)."""

from typing import Protocol, runtime_checkable

import requests
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url


@runtime_checkable
class ManagedRequestAuthenticator(Protocol):
    """A workload-scoped credential must still be valid when bytes are sent.

    Transport calls this after rate-limit admission, including redirect hops, not
    only when a request is constructed. The returned duration bounds waiting.
    """

    def credential_time_remaining(self) -> float:
        pass

    def authorize_for_send(self, request: requests.PreparedRequest) -> None:
        pass


def managed_origin(url: str) -> tuple[str, str, int] | None:
    """An absolute HTTP origin without userinfo or unresolved host templates."""
    try:
        parsed = parse_url(url)
    except (LocationParseError, ValueError):
        return None
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.host
        or parsed.auth is not None
        or any(char in parsed.host for char in "{}%\\ \t\r\n")
    ):
        return None
    return (
        parsed.scheme,
        parsed.host,
        parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80),
    )
