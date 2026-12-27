# Copyright (c) 2026 Airbyte, Inc., all rights reserved.

"""Transport capability for workload-scoped authentication (no HTTP client imports)."""

from abc import ABC, abstractmethod

import requests
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

from airbyte_cdk.models import FailureType
from airbyte_cdk.utils.traced_exception import AirbyteTracedException


class ManagedRequestAuthenticator(ABC):
    """A workload-scoped credential must still be valid when bytes are sent.

    Transport calls this after rate-limit admission, including redirect hops, not
    only when a request is constructed. The returned duration bounds waiting.

    This is a base class and not a protocol, because it turns restrictions on. Before Python 3.12
    a protocol also matches an unmanaged authenticator that forwards unknown attributes.
    """

    @abstractmethod
    def credential_time_remaining(self) -> float:
        pass

    @abstractmethod
    def authorize_for_send(self, request: requests.PreparedRequest) -> None:
        pass


def access_ends_before_retry() -> AirbyteTracedException:
    return AirbyteTracedException(
        message="This job's access to the connected account will end before the next retry. Run the job again.",
        internal_message="Managed credential retry would exceed the operation lease.",
        failure_type=FailureType.transient_error,
    )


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
