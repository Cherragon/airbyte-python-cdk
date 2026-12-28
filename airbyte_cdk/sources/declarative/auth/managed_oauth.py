#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

"""OAuth access tokens issued by an external account service instead of the API provider."""

import json
import logging
import math
import os
import random
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit
from uuid import UUID

import requests

from airbyte_cdk.models import FailureType
from airbyte_cdk.sources.declarative.auth.declarative_authenticator import DeclarativeAuthenticator
from airbyte_cdk.sources.streams.http.requests_native_auth.abstract_oauth import (
    AbstractOauth2Authenticator,
)
from airbyte_cdk.sources.streams.managed_request import (
    ManagedRequestAuthenticator,
    access_ends_before_retry,
)
from airbyte_cdk.utils.airbyte_secrets_utils import add_to_secrets
from airbyte_cdk.utils.datetime_helpers import AirbyteDateTime, ab_datetime_now
from airbyte_cdk.utils.traced_exception import AirbyteTracedException

logger = logging.getLogger("airbyte")

MANAGED_CREDENTIALS_FILE_ENV = "AIRBYTE_MANAGED_CREDENTIALS_FILE"

_SUPPORTED_VERSION = 2
_CLIENT_SECRET_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
_REQUEST_TIMEOUT_SECONDS = (10, 30)
_RETRY_BUDGET_SECONDS = 300.0
_MAX_BACKOFF_SECONDS = 30.0
_FAILURE_REUSE_SECONDS = 60.0
# How long to wait for a newer token each time the service returns the one the API rejected.
_REJECTED_TOKEN_WAITS_SECONDS = (1.0, 2.0, 4.0)
# The account service issues no new token when a job's access is about to end, and refuses with the
# same code as for a disconnected account. Its limit is configurable, and must stay below this one.
_ACCESS_ENDING_SECONDS = 120.0
_RETRYABLE_CLIENT_ERRORS = frozenset({408, 429})
_REFUSAL_STATUS_CODES = frozenset({400, 401, 403})
_REFUSAL_ERROR_CODES = frozenset({"invalid_client", "access_denied"})
_KNOWN_ERROR_CODES = frozenset(
    {"invalid_request", "invalid_client", "access_denied", "temporarily_unavailable"}
)


class ManagedCredentialsError(AirbyteTracedException):
    """A managed job that cannot start or go on.

    Its `internal_message` never holds a secret, so it can be reported before secrets are filtered.
    """


@dataclass(frozen=True)
class CredentialAttemptReceipt:
    """Account attempt identity supplied in the platform credential file."""

    operation_id: str
    connection_id: str
    attempt_id: str
    tenant_id: str
    workspace_id: str

    @classmethod
    def from_document(cls, document: Any) -> "CredentialAttemptReceipt":
        fields = {"operation_id", "connection_id", "attempt_id", "tenant_id", "workspace_id"}
        if not isinstance(document, dict) or set(document) != fields:
            raise _invalid_file("its Account attempt receipt is missing or invalid")
        values = {name: _required_uuid(document, name) for name in fields}
        if any(UUID(value).int == 0 or document[name] != value for name, value in values.items()):
            raise _invalid_file("its Account attempt UUIDs are not canonical and nonzero")
        return cls(**values)


@dataclass(frozen=True)
class ManagedOperation:
    """Non-secret, platform-owned identity and resolved authenticator approvals."""

    operation: str
    workload_id: str
    airbyte_workspace_id: str
    source_id: str
    definition_id: str
    definition_version_id: str
    runtime_release_id: str
    runtime_version: str
    manifest_sha256: str
    credential_ref: str
    authenticators: Tuple[Tuple[str, str], ...]
    attempt_receipt: CredentialAttemptReceipt

    @classmethod
    def from_document(cls, scope: Any) -> "ManagedOperation":
        if not isinstance(scope, dict) or scope.get("mode") != "delegated_token":
            raise _invalid_file("its operation scope is missing or invalid")
        # Version 2 names the receipt "admission" regardless of which service opened the attempt.
        receipt = CredentialAttemptReceipt.from_document(scope.get("admission"))
        operation = scope.get("operation")
        if operation not in ("CHECK", "DISCOVER", "READ"):
            raise _invalid_file("its operation is not supported")
        source = scope.get("source_id")
        if source is None:
            raise _invalid_file("its source identity is missing")
        version = _required_string(scope, "runtime_version")
        if not re.fullmatch(r"7\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
            raise _invalid_file("its runtime version is invalid")
        digest = _required_string(scope, "manifest_sha256")
        if not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise _invalid_file("its manifest digest is invalid")
        approvals = scope.get("authenticators")
        supported = {
            "OAuthAuthenticator",
            "SessionTokenAuthenticator",
            "BearerAuthenticator",
            "ApiKeyAuthenticator",
        }
        if (
            not isinstance(approvals, dict)
            or not approvals
            or any(
                not isinstance(path, str)
                or not re.fullmatch(
                    r"/streams/(?:[^/~]|~[01])+(?:/(?:[^/~]|~[01])+)*"
                    r"/authenticator(?:/authenticators/(?:[^/~]|~[01])+)?",
                    path,
                )
                or not isinstance(kind, str)
                or kind not in supported
                for path, kind in approvals.items()
            )
        ):
            raise _invalid_file("its authenticator approvals are missing or invalid")
        return cls(
            operation=operation,
            workload_id=_required_string(scope, "workload_id"),
            airbyte_workspace_id=_required_uuid(scope, "airbyte_workspace_id"),
            source_id=_required_uuid(scope, "source_id"),
            definition_id=_required_uuid(scope, "definition_id"),
            definition_version_id=_required_uuid(scope, "definition_version_id"),
            runtime_release_id=_required_string(scope, "runtime_release_id"),
            runtime_version=version,
            manifest_sha256=digest,
            credential_ref=_required_uuid(scope, "credential_ref"),
            authenticators=tuple(sorted(approvals.items())),
            attempt_receipt=receipt,
        )


@dataclass(frozen=True)
class ManagedCredentials:
    """One job's permission to ask the account service for access tokens."""

    token_url: str
    tenant_id: str
    workspace_id: str
    client_id: str
    client_secret: str = field(repr=False)
    expires_at: AirbyteDateTime
    ca_file: Optional[str] = None

    scope: Optional[ManagedOperation] = None

    @classmethod
    def from_environment(cls) -> Optional["ManagedCredentials"]:
        """Read the attempt file, or return None when this job has no managed credential.

        The platform sets the variable only for managed jobs. A missing or invalid file is
        therefore an error, never a signal to use a connector's native login.
        """
        path = os.environ.get(MANAGED_CREDENTIALS_FILE_ENV)
        if not path:
            return None
        try:
            with open(path, encoding="utf-8") as file:
                content = file.read()
        except (OSError, UnicodeDecodeError) as e:
            raise _invalid_file(f"it cannot be read ({type(e).__name__})") from None
        try:

            def unique_object(pairs: Any) -> Dict[str, Any]:
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate key")
                    result[key] = value
                return result

            document = json.loads(content, object_pairs_hook=unique_object)
        except ValueError:
            # The decoder's exception keeps the whole document, which holds the attempt secret.
            raise _invalid_file("it is not valid JSON") from None
        return cls._from_document(document)

    @classmethod
    def _from_document(cls, document: Any) -> "ManagedCredentials":
        if not isinstance(document, dict):
            raise _invalid_file("it is not a JSON object")
        version = document.get("version")
        if type(version) is not int or version != _SUPPORTED_VERSION:
            raise _invalid_file("its version is not supported")
        oauth = document.get("oauth")
        if not isinstance(oauth, dict):
            raise _invalid_file("'oauth' is not an object")

        client_secret = _required_string(oauth, "client_secret")
        if not _CLIENT_SECRET_PATTERN.fullmatch(client_secret):
            raise _invalid_file("'client_secret' has the wrong format")

        ca_file = oauth.get("ca_file")
        if ca_file is not None and not (isinstance(ca_file, str) and os.path.isfile(ca_file)):
            raise _invalid_file("'ca_file' does not name an existing file")
        allow_http = oauth.get("allow_http", False)
        if not isinstance(allow_http, bool):
            raise _invalid_file("'allow_http' is not true or false")

        scope = ManagedOperation.from_document(document.get("scope"))
        tenant_id = _required_uuid(oauth, "tenant_id")
        workspace_id = _required_uuid(oauth, "workspace_id")
        client_id = _required_uuid(oauth, "client_id")
        receipt = scope.attempt_receipt
        if (receipt.tenant_id, receipt.workspace_id, receipt.attempt_id) != (
            tenant_id,
            workspace_id,
            client_id,
        ):
            raise _invalid_file(
                "its access-token identity differs from the Account attempt receipt"
            )

        return cls(
            token_url=_valid_token_url(_required_string(oauth, "token_url"), allow_http),
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            client_id=client_id,
            client_secret=client_secret,
            expires_at=_valid_expiry(_required_string(oauth, "expires_at")),
            ca_file=ca_file,
            scope=scope,
        )


def _invalid_file(reason: str) -> ManagedCredentialsError:
    # `reason` never includes a value from the file, because the file holds the attempt secret.
    return ManagedCredentialsError(
        message="The managed credentials supplied to this job are invalid. This is a platform error, not a problem with the connector's settings.",
        internal_message=f"The file named by {MANAGED_CREDENTIALS_FILE_ENV} was rejected: {reason}.",
        failure_type=FailureType.system_error,
    )


def _required_string(oauth: Mapping[str, Any], name: str) -> str:
    value = oauth.get(name)
    if not isinstance(value, str) or not value:
        raise _invalid_file(f"'{name}' is missing or is not text")
    return value


def _required_uuid(oauth: Mapping[str, Any], name: str) -> str:
    value = _required_string(oauth, name)
    try:
        return str(UUID(value))
    except ValueError:
        raise _invalid_file(f"'{name}' is not a UUID") from None


def _valid_expiry(value: str) -> AirbyteDateTime:
    try:
        expires_at = datetime.fromisoformat(value)
    except ValueError:
        raise _invalid_file("'expires_at' is not a timestamp") from None
    if expires_at.tzinfo is None:
        raise _invalid_file("'expires_at' has no time zone")
    return AirbyteDateTime.from_datetime(expires_at)


def _valid_token_url(url: str, allow_http: bool) -> str:
    try:
        parts = urlsplit(url)
        parts.port  # Parsed on access, so this is what rejects an invalid port.
    except ValueError:
        raise _invalid_file("'token_url' is not a URL") from None
    if parts.scheme != "https" and not (parts.scheme == "http" and allow_http):
        raise _invalid_file("'token_url' does not use HTTPS")
    if not parts.hostname or parts.username is not None or "?" in url or "#" in url:
        raise _invalid_file(
            "'token_url' must be a plain address without a login, query or fragment"
        )
    return url


class _RetryableTokenError(Exception):
    def __init__(self, reason: str, retry_after: float = 0.0) -> None:
        super().__init__(reason)
        self.retry_after = retry_after


@dataclass
class _TokenState:
    """The current token for one attempt, shared by every authenticator in the process.

    `renewal_lock` allows one renewal at a time. It is held while the account service is asked,
    which can take minutes, and guards every field. `token_lock` is only held to read or write the
    token together with its expiry, so that streams can use a valid token during a renewal.
    """

    renewal_lock: Any = field(default_factory=threading.RLock, repr=False)
    token_lock: Any = field(default_factory=threading.Lock, repr=False)
    access_token: Optional[str] = field(default=None, repr=False)
    # The token that the API rejected while the account service still had no newer one.
    unreplaced_token: Optional[str] = field(default=None, repr=False)
    unreplaced_until: float = 0.0
    expiry_date: AirbyteDateTime = field(
        default_factory=lambda: AirbyteDateTime.from_datetime(datetime.min)
    )
    failure: Optional[AirbyteTracedException] = None
    failure_reused_until: float = 0.0


class ManagedOauth2Authenticator(
    AbstractOauth2Authenticator, DeclarativeAuthenticator, ManagedRequestAuthenticator
):
    """
    Gets access tokens from an account service that holds the user's OAuth login.

    It replaces the provider's refresh-token flow of an `OAuthAuthenticator` when the platform supplies
    `ManagedCredentials`. Nothing from the manifest's authenticator or the connector's config is used,
    and no updated config is ever emitted.
    """

    # Every stream builds its own authenticator, but they all act for the same attempt. Sharing the
    # state avoids one call to the account service per stream, for a token and for a failure.
    _states: ClassVar[Dict[ManagedCredentials, _TokenState]] = {}
    _states_lock: ClassVar[threading.Lock] = threading.Lock()

    def __init__(self, credentials: ManagedCredentials) -> None:
        super().__init__()
        self._credentials = credentials
        with self._states_lock:
            self._state = self._states.setdefault(credentials, _TokenState())
        # A slow authority call for one account must not serialize unrelated accounts or
        # ordinary OAuth authenticators. Streams sharing this scope share this lock.
        self._token_refresh_lock = self._state.renewal_lock

    def get_access_token(self) -> str:
        self._ensure_access_has_not_ended()
        token = self._valid_token()
        if token is None:
            with self._token_refresh_lock:
                # Another stream may have renewed it while this one waited.
                token = self._valid_token()
                if token is None:
                    self.refresh_and_set_access_token()
                    token = self.access_token
        self._ensure_access_has_not_ended()
        return token

    def _valid_token(self) -> Optional[str]:
        with self._state.token_lock:
            if self._state.access_token is None or self.token_has_expired():
                return None
            return self.access_token

    def refresh_and_set_access_token(self) -> None:
        with self._token_refresh_lock:
            self._set_token(*self.refresh_access_token())

    def _set_token(self, token: str, expires_at: AirbyteDateTime) -> None:
        with self._state.token_lock:
            self.access_token = token
            self.set_token_expiry_date(expires_at)

    def token_has_expired(self) -> bool:
        return ab_datetime_now() >= self.get_token_expiry_date()

    def _remaining_access_seconds(self) -> float:
        return (self._credentials.expires_at - ab_datetime_now()).total_seconds()

    def _ensure_access_has_not_ended(self) -> None:
        if self._remaining_access_seconds() <= 0:
            raise self._access_ended()

    def _access_ended(self) -> ManagedCredentialsError:
        # Not a config error, because running the job again gives it new access.
        return ManagedCredentialsError(
            message="This job's access to the connected account has ended. Run the job again.",
            internal_message=f"The managed credentials expire at {self._credentials.expires_at}.",
            failure_type=FailureType.transient_error,
        )

    def credential_time_remaining(self) -> float:
        self._ensure_access_has_not_ended()
        return self._remaining_access_seconds()

    def authorize_for_send(self, request: requests.PreparedRequest) -> None:
        self(request)
        self._ensure_access_has_not_ended()

    def replace_rejected_token(self, request: requests.PreparedRequest) -> None:
        self.replace_rejected_value(
            lambda value: request.headers.get("Authorization") == f"Bearer {value}"
        )

    def replace_rejected_value(self, sent: Any) -> None:
        """Replace the exact rejected token, never an unrelated stream's newer token.

        One endpoint can answer 401 for a reason of its own. The other streams therefore keep the
        token until there is a newer one, and only the rejected request fails without one.
        """
        current = self._valid_token()
        if current is not None and not sent(current):
            return
        with self._token_refresh_lock:
            self._ensure_access_has_not_ended()
            state = self._state
            rejected = state.access_token
            if rejected is None:
                # Another stream may have failed renewal. Propagate a cached failure or
                # obtain a fresh token before allowing the HTTP client to retry.
                self.get_access_token()
                return
            if not sent(rejected):
                return
            if rejected == state.unreplaced_token and time.monotonic() < state.unreplaced_until:
                raise self._no_newer_token()
            token, expires_at = self._renew(rejected)
            if token == rejected:
                state.unreplaced_token = rejected
                state.unreplaced_until = time.monotonic() + _FAILURE_REUSE_SECONDS
                raise self._no_newer_token()
            self._set_token(token, expires_at)

    @staticmethod
    def _no_newer_token() -> AirbyteTracedException:
        return AirbyteTracedException(
            message="The connected account's access token was rejected and no newer one is available yet. Try again later.",
            internal_message="The account service kept returning the access token that the API rejected.",
            failure_type=FailureType.transient_error,
        )

    def _reuse_failure(self, failure: AirbyteTracedException) -> None:
        state = self._state
        state.failure = failure
        state.failure_reused_until = time.monotonic() + _FAILURE_REUSE_SECONDS
        if failure.failure_type == FailureType.config_error:
            # Refused access is final, also for the streams that still have a token.
            state.failure_reused_until = math.inf
            with state.token_lock:
                state.access_token = None
                state.expiry_date = ab_datetime_now()

    def refresh_access_token(self) -> Tuple[str, AirbyteDateTime]:
        """Ask the account service for a token. The caller holds the refresh lock.

        A failure is reused, because the CDK goes on to every remaining request of the job. Each one
        would otherwise ask again, and wait through its own retries while the service is down. Refused
        access is final for the job. Other failures are reused for a short time.
        """
        return self._renew()

    def _renew(self, rejected: Optional[str] = None) -> Tuple[str, AirbyteDateTime]:
        """Get a token, waiting a few seconds for another one than `rejected`."""
        self._ensure_access_has_not_ended()
        state = self._state
        if state.failure and time.monotonic() < state.failure_reused_until:
            raise AirbyteTracedException(
                message=state.failure.message,
                internal_message=state.failure.internal_message,
                failure_type=state.failure.failure_type,
            )
        try:
            deadline = time.monotonic() + _RETRY_BUDGET_SECONDS
            token, expires_at = self._request_token_with_retries(deadline)
            for wait in _REJECTED_TOKEN_WAITS_SECONDS:
                if token != rejected:
                    break
                if time.monotonic() + wait >= deadline:
                    raise AirbyteTracedException(
                        message="The account service retry deadline has ended. Try again later.",
                        failure_type=FailureType.transient_error,
                    )
                self._wait_within_access(wait)
                token, expires_at = self._request_token_with_retries(deadline)
        except AirbyteTracedException as failure:
            self._reuse_failure(failure)
            raise
        state.failure = None
        return token, expires_at

    def _wait_within_access(self, wait: float) -> None:
        self._ensure_access_has_not_ended()
        if wait >= self._remaining_access_seconds():
            raise access_ends_before_retry()
        time.sleep(wait)

    def _request_token_with_retries(self, deadline: float) -> Tuple[str, AirbyteDateTime]:
        tries = 0
        while True:
            self._ensure_access_has_not_ended()
            remaining = min(deadline - time.monotonic(), self._remaining_access_seconds())
            if remaining <= 0:
                raise AirbyteTracedException(
                    message="The account service retry deadline has ended. Try again later.",
                    failure_type=FailureType.transient_error,
                )
            try:
                token, expires_at = self._request_token(remaining)
                self._ensure_access_has_not_ended()
                if time.monotonic() >= deadline:
                    raise AirbyteTracedException(
                        message="The account service retry deadline has ended. Try again later.",
                        failure_type=FailureType.transient_error,
                    )
                return token, expires_at
            except _RetryableTokenError as error:
                backoff = min(2.0**tries, _MAX_BACKOFF_SECONDS) * random.uniform(0.5, 1.0)
                wait = max(backoff, error.retry_after)
                if time.monotonic() + wait >= deadline:
                    raise AirbyteTracedException(
                        message="The account service is temporarily unavailable, so this job could not get access to the connected account. Try again later.",
                        internal_message=f"Managed access token request failed after retries: {error}",
                        failure_type=FailureType.transient_error,
                    ) from error
                logger.info(
                    f"Managed access token request failed ({error}). Retrying in {wait:.1f} seconds."
                )
            tries += 1
            self._wait_within_access(wait)

    def _request_token(self, remaining: float) -> Tuple[str, AirbyteDateTime]:
        self._ensure_access_has_not_ended()
        credentials = self._credentials
        started_at = ab_datetime_now()
        # Requests' connect/read timeouts are separate socket limits. Split the remaining
        # budget, and reject a response that arrives after the absolute deadline regardless.
        timeout = (
            min(_REQUEST_TIMEOUT_SECONDS[0], remaining / 2),
            min(_REQUEST_TIMEOUT_SECONDS[1], remaining / 2),
        )
        # The entrypoint replaces the list of secrets after the authenticators are built, so secrets
        # are registered when they are used and not when they are loaded.
        add_to_secrets(credentials.client_secret)
        try:
            response = requests.post(
                credentials.token_url,
                data=self.build_refresh_request_body(),
                headers={"Accept": "application/json"},
                # An explicit `auth` stops `requests` from adding a login found in a .netrc file.
                auth=lambda request: request,
                allow_redirects=False,
                timeout=timeout,
                verify=credentials.ca_file or True,
            )
        except (
            requests.exceptions.ConnectionError,
            requests.exceptions.Timeout,
            requests.exceptions.ChunkedEncodingError,
        ) as e:
            raise _RetryableTokenError(f"network error: {type(e).__name__}") from None
        except (requests.RequestException, OSError) as e:
            # Such as a CA file that is gone, or content that cannot be decoded. The exception's text
            # can hold a path, an address or content, so only its type is reported.
            raise AirbyteTracedException(
                message="This job could not ask for access to the connected account. This is a platform error, not a problem with the connector's settings.",
                internal_message=f"Managed access token request failed: {type(e).__name__}",
                failure_type=FailureType.system_error,
            ) from None

        self._ensure_access_has_not_ended()
        if response.status_code == 200:
            token, lifetime = self._parse_token(response)
            expires_at = min(started_at + lifetime, credentials.expires_at)
            if expires_at <= ab_datetime_now():
                raise _RetryableTokenError("The issued token expired before it was received")
            return token, expires_at

        status, code = response.status_code, self._error_code(response)
        reason = f"HTTP {status}, {code}"
        if status in _REFUSAL_STATUS_CODES and code in _REFUSAL_ERROR_CODES:
            if self._remaining_access_seconds() <= _ACCESS_ENDING_SECONDS:
                # If the account was in fact disconnected, the next job's Account attempt will reflect it.
                raise self._access_ended()
            raise AirbyteTracedException(
                message="Access to the connected account was refused. Reconnect the account, or run the job again if its access has ended.",
                internal_message=f"The account service refused a managed access token: {reason}",
                failure_type=FailureType.config_error,
            )
        # Without the contract's error code, a refusal can come from a proxy in front of the service.
        is_stray_refusal = status in _REFUSAL_STATUS_CODES and code != "invalid_request"
        if status in _RETRYABLE_CLIENT_ERRORS or status >= 500 or is_stray_refusal:
            raise _RetryableTokenError(reason, self._retry_after(response))
        raise self._unexpected_response(reason)

    @classmethod
    def _parse_token(cls, response: requests.Response) -> Tuple[str, timedelta]:
        try:
            body = response.json()
        except ValueError:
            raise cls._unexpected_response("HTTP 200 without valid JSON") from None
        if not isinstance(body, dict):
            raise cls._unexpected_response("HTTP 200 without a JSON object")
        token = body.get("access_token")
        if not isinstance(token, str) or not token:
            raise cls._unexpected_response("HTTP 200 without an access token")
        add_to_secrets(token)
        if str(body.get("token_type")).lower() != "bearer":
            raise cls._unexpected_response("HTTP 200 with a token type other than Bearer")
        expires_in = body.get("expires_in")
        if type(expires_in) is not int or expires_in <= 0:
            raise cls._unexpected_response("HTTP 200 with an invalid 'expires_in'")
        return token, timedelta(seconds=min(expires_in, timedelta(days=365).total_seconds()))

    @staticmethod
    def _unexpected_response(reason: str) -> AirbyteTracedException:
        return AirbyteTracedException(
            message="The account service returned an unexpected response, so this job could not get access to the connected account.",
            internal_message=f"Unexpected response to a managed access token request: {reason}",
            failure_type=FailureType.system_error,
        )

    @staticmethod
    def _error_code(response: requests.Response) -> str:
        """The contract's error code. Other content is not reported, as it could hold anything."""
        try:
            code = response.json()["error"]
        except (ValueError, KeyError, TypeError):
            return "no error code"
        return (
            code if isinstance(code, str) and code in _KNOWN_ERROR_CODES else "unknown error code"
        )

    @staticmethod
    def _retry_after(response: requests.Response) -> float:
        value = response.headers.get("Retry-After", "").strip()
        if value.isdecimal():
            return float(value)
        try:
            retry_at = parsedate_to_datetime(value)
        except ValueError:
            return 0.0
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())

    def build_refresh_request_body(self) -> Mapping[str, Any]:
        # The account service rejects any field it does not know.
        return {
            "tenant_id": self._credentials.tenant_id,
            "workspace_id": self._credentials.workspace_id,
            self.get_grant_type_name(): self.get_grant_type(),
            self.get_client_id_name(): self.get_client_id(),
            self.get_client_secret_name(): self.get_client_secret(),
        }

    @property
    def auth_header(self) -> str:
        return "Authorization"

    @property
    def token(self) -> str:
        return f"Bearer {self.get_access_token()}"

    @property
    def access_token(self) -> str:
        if self._state.access_token is None:
            raise ValueError("access_token is not set")
        add_to_secrets(self._state.access_token)
        return self._state.access_token

    @access_token.setter
    def access_token(self, value: str) -> None:
        self._state.access_token = value

    def get_token_expiry_date(self) -> AirbyteDateTime:
        return self._state.expiry_date

    def set_token_expiry_date(self, value: AirbyteDateTime) -> None:
        self._state.expiry_date = min(value, self._credentials.expires_at)

    def get_token_refresh_endpoint(self) -> str:
        return self._credentials.token_url

    def get_client_id_name(self) -> str:
        return "client_id"

    def get_client_id(self) -> str:
        return self._credentials.client_id

    def get_client_secret_name(self) -> str:
        return "client_secret"

    def get_client_secret(self) -> str:
        return self._credentials.client_secret

    def get_refresh_token_name(self) -> str:
        return "refresh_token"

    def get_refresh_token(self) -> Optional[str]:
        return None

    def get_scopes(self) -> List[str]:
        return []

    def get_access_token_name(self) -> str:
        return "access_token"

    def get_expires_in_name(self) -> str:
        return "expires_in"

    def get_refresh_request_body(self) -> Mapping[str, Any]:
        return {}

    def get_refresh_request_headers(self) -> Mapping[str, Any]:
        return {}

    def get_grant_type_name(self) -> str:
        return "grant_type"

    def get_grant_type(self) -> str:
        return "client_credentials"
