#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

import json
import logging
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl
from uuid import UUID

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from freezegun import freeze_time

from airbyte_cdk.logger import AirbyteLogFormatter
from airbyte_cdk.models import FailureType
from airbyte_cdk.sources.declarative.auth import managed_oauth
from airbyte_cdk.sources.declarative.auth.managed_auth_policy import ManagedAuthPolicy
from airbyte_cdk.sources.declarative.auth.managed_oauth import (
    MANAGED_CREDENTIALS_FILE_ENV,
    ManagedCredentials,
    ManagedOauth2Authenticator,
    ManagedOperation,
)
from airbyte_cdk.sources.declarative.auth.oauth import (
    DeclarativeOauth2Authenticator,
    DeclarativeSingleUseRefreshTokenOauth2Authenticator,
)
from airbyte_cdk.sources.declarative.concurrent_declarative_source import (
    ConcurrentDeclarativeSource,
)
from airbyte_cdk.sources.declarative.models import (
    CustomAuthenticator as CustomAuthenticatorModel,
)
from airbyte_cdk.sources.declarative.models import (
    OAuthAuthenticator as OAuthAuthenticatorModel,
)
from airbyte_cdk.sources.declarative.parsers.model_to_component_factory import (
    ModelToComponentFactory,
)
from airbyte_cdk.sources.streams.http import HttpClient
from airbyte_cdk.sources.streams.http.error_handlers import HttpStatusErrorHandler
from airbyte_cdk.sources.streams.http.error_handlers.default_error_mapping import (
    DEFAULT_ERROR_MAPPING,
)
from airbyte_cdk.sources.streams.http.error_handlers.response_models import (
    ErrorResolution,
    ResponseAction,
)
from airbyte_cdk.sources.streams.http.requests_native_auth import Oauth2Authenticator
from airbyte_cdk.sources.streams.http.requests_native_auth.abstract_oauth import (
    MANAGED_CREDENTIAL_PLACEHOLDER,
)
from airbyte_cdk.sources.streams.managed_request import ManagedRequestAuthenticator
from airbyte_cdk.test.catalog_builder import CatalogBuilder, ConfiguredAirbyteStreamBuilder
from airbyte_cdk.test.entrypoint_wrapper import read
from airbyte_cdk.utils import AirbyteTracedException
from airbyte_cdk.utils.airbyte_secrets_utils import filter_secrets, update_secrets
from airbyte_cdk.utils.datetime_helpers import ab_datetime_now, ab_datetime_parse

TENANT = "7d1b6a30-2f43-4a0c-8a1e-5a1f6f0d1001"
WORKSPACE = "7d1b6a30-2f43-4a0c-8a1e-5a1f6f0d2001"
ATTEMPT = "0b9f5a52-6c0e-4a39-9a53-0c1f4b7f1a02"
SECRET = "attempt_secret-0123456789ABCDEFGHIJKLMNOPQR"
API_PATH = "/api"


class AccountService:
    """A local HTTP server that answers with queued responses, repeating the last one."""

    def __init__(self, tls_context=None):
        self.responses = []
        self.requests = []
        self.api_requests = []
        self.accepted = set()
        self.refused_paths = set()
        self.refusal = {"error": "expired"}
        self.asked, self.may_answer = threading.Event(), threading.Event()
        self.may_answer.set()
        self._lock = threading.Lock()
        service = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                with service._lock:
                    service.requests.append(
                        SimpleNamespace(path=self.path, headers=dict(self.headers), body=body)
                    )
                service.asked.set()
                service.may_answer.wait(10)
                with service._lock:
                    many = len(service.responses) > 1
                    response = service.responses.pop(0) if many else service.responses[0]
                if response is None:
                    self.close_connection = True
                    return
                status, content, headers = response
                self.reply(status, content, headers)

            def do_GET(self):
                header = self.headers.get("Authorization") or self.headers.get("x-access-token")
                service.api_requests.append(header)
                if header in service.accepted and self.path not in service.refused_paths:
                    self.reply(200, {"items": [{"id": 1}]}, {})
                else:
                    self.reply(401, service.refusal, {})

            def reply(self, status, content, headers):
                raw = content if isinstance(content, bytes) else json.dumps(content).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        # TLS refusals are expected in some tests and would print a traceback.
        self._server.handle_error = lambda *args: None
        if tls_context:
            self._server.socket = tls_context.wrap_socket(self._server.socket, server_side=True)
        scheme = "https" if tls_context else "http"
        self.url = f"{scheme}://localhost:{self._server.server_address[1]}"
        self.token_url = f"{self.url}/v1/credentials/token"
        threading.Thread(target=self._server.serve_forever, args=(0.01,), daemon=True).start()

    def answer(self, *responses):
        self.responses = [
            response if response is None else (*response, {})[:3] for response in responses
        ]

    def close(self):
        self._server.shutdown()
        self._server.server_close()


def token(value="token-1", **changes):
    return 200, {"access_token": value, "token_type": "Bearer", "expires_in": 60, **changes}


@pytest.fixture
def service():
    service = AccountService()
    service.answer(token())
    yield service
    service.close()


@pytest.fixture
def provider():
    """The OAuth provider's own token endpoint."""
    provider = AccountService()
    provider.answer(token("provider-token"))
    yield provider
    provider.close()


@pytest.fixture(autouse=True)
def isolated_state(monkeypatch):
    monkeypatch.setattr(ManagedOauth2Authenticator, "_states", {})
    monkeypatch.delenv(MANAGED_CREDENTIALS_FILE_ENV, raising=False)
    update_secrets([])
    yield
    update_secrets([])


@pytest.fixture
def clock(monkeypatch):
    """Replace waiting with a clock that moves by the requested time."""
    clock = SimpleNamespace(now=1000.0, waits=[])

    def sleep(seconds):
        clock.waits.append(seconds)
        clock.now += seconds

    monkeypatch.setattr(
        managed_oauth, "time", SimpleNamespace(sleep=sleep, monotonic=lambda: clock.now)
    )
    return clock


def attempt_document(token_url, /, **changes):
    oauth = {
        "token_url": token_url,
        "tenant_id": TENANT,
        "workspace_id": WORKSPACE,
        "client_id": ATTEMPT,
        "client_secret": SECRET,
        "expires_at": "2030-01-01T00:00:00Z",
        "allow_http": True,
        **changes,
    }
    return {
        "version": 2,
        "scope": {
            "operation": "READ",
            "workload_id": "workload",
            "airbyte_workspace_id": WORKSPACE,
            "source_id": TENANT,
            "definition_id": TENANT,
            "definition_version_id": ATTEMPT,
            "runtime_release_id": "release-1",
            "runtime_version": "7.53.0",
            "manifest_sha256": "a" * 64,
            "credential_ref": TENANT,
            "mode": "delegated_token",
            "admission": {
                "operation_id": TENANT,
                "connection_id": WORKSPACE,
                "attempt_id": ATTEMPT,
                "tenant_id": TENANT,
                "workspace_id": WORKSPACE,
            },
            "authenticators": {
                "/streams/0/retriever/requester/authenticator": "OAuthAuthenticator"
            },
        },
        "oauth": {k: v for k, v in oauth.items() if v is not ...},
    }


def delegated_document(token_url):
    return attempt_document(token_url)


def test_delegated_receipt_uses_the_existing_data_plane(service):
    credentials = ManagedCredentials._from_document(delegated_document(service.token_url))
    authenticator = ManagedOauth2Authenticator(credentials)
    assert authenticator.get_access_token() == "token-1"
    assert credentials.scope.attempt_receipt.attempt_id == ATTEMPT


@pytest.mark.parametrize("field", ["attempt_id", "tenant_id", "workspace_id"])
def test_delegated_receipt_rejects_another_attempt_or_scope(service, field):
    document = delegated_document(service.token_url)
    document["scope"]["admission"][field] = "11111111-1111-4111-8111-111111111111"
    with pytest.raises(AirbyteTracedException):
        ManagedCredentials._from_document(document)


@pytest.mark.parametrize(
    "field", ["operation_id", "connection_id", "attempt_id", "tenant_id", "workspace_id"]
)
@pytest.mark.parametrize(
    "value", [..., None, "", 5, "not a uuid", str(UUID(int=0)), TENANT.upper(), f"{{{TENANT}}}"]
)
def test_delegated_receipt_requires_every_canonical_id(service, field, value):
    document = delegated_document(service.token_url)
    # One identity everywhere, so that only the spelling of the changed field can be refused.
    document["oauth"].update(tenant_id=TENANT, workspace_id=TENANT, client_id=TENANT)
    admission = dict.fromkeys(document["scope"]["admission"], TENANT)
    document["scope"]["admission"] = admission
    assert ManagedCredentials._from_document(document)

    admission[field] = value
    if value is ...:
        del admission[field]
    with pytest.raises(AirbyteTracedException, match="managed credentials") as error:
        ManagedCredentials._from_document(document)
    assert error.value.failure_type == FailureType.system_error


@pytest.mark.parametrize("mode", [..., None, "", "token", "renewable_token", "DELEGATED_TOKEN"])
def test_only_the_delegated_mode_is_accepted(service, mode):
    document = delegated_document(service.token_url)
    document["scope"]["mode"] = mode
    if mode is ...:
        del document["scope"]["mode"]
    with pytest.raises(AirbyteTracedException, match="managed credentials"):
        ManagedCredentials._from_document(document)


@pytest.mark.parametrize("change", ["missing", "extra", "downgrade", "missing_source"])
def test_delegated_receipt_requires_the_complete_connection_scope(service, change):
    document = delegated_document(service.token_url)
    if change == "missing":
        document["scope"].pop("admission")
    elif change == "extra":
        document["scope"]["admission"]["unexpected"] = "value"
    elif change == "downgrade":
        document["scope"]["mode"] = "token"
    else:
        document["scope"]["source_id"] = None
        document["scope"]["operation"] = "CHECK"
    with pytest.raises(AirbyteTracedException):
        ManagedCredentials._from_document(document)


@pytest.fixture
def attempt_file(tmp_path, monkeypatch, service):
    path = tmp_path / "managedCredentials.json"
    monkeypatch.setenv(MANAGED_CREDENTIALS_FILE_ENV, str(path))
    path.write_text(json.dumps(attempt_document(service.token_url)))
    return path


@pytest.fixture
def authenticator(attempt_file):
    return ManagedOauth2Authenticator(ManagedCredentials.from_environment())


CONFIG = {
    "client_id": "provider-id",
    "client_secret": MANAGED_CREDENTIAL_PLACEHOLDER,
    "refresh_token": MANAGED_CREDENTIAL_PLACEHOLDER,
    "access_token": "saved-access-token",
    "token_expiry_date": "2099-01-01T00:00:00Z",
}


def build(config=CONFIG, *, managed=True, **changes):
    definition = {
        "type": "OAuthAuthenticator",
        "token_refresh_endpoint": "http://127.0.0.1:1/provider-token",
        "client_id": "{{ config['client_id'] }}",
        "client_secret": "{{ config['client_secret'] }}",
        "refresh_token": "{{ config['refresh_token'] }}",
        **changes,
    }
    definition = {name: value for name, value in definition.items() if value is not ...}
    factory = ModelToComponentFactory()
    credentials = ManagedCredentials.from_environment() if managed else None
    if credentials:
        manifest = {
            "streams": [
                {"retriever": {"requester": {"type": "HttpRequester", "authenticator": definition}}}
            ]
        }
        factory.install_managed_authentication(ManagedAuthPolicy(credentials, manifest))
    return factory.create_component(OAuthAuthenticatorModel, definition, dict(config))


REAL_CONFIG = {**CONFIG, "client_secret": "real-secret", "refresh_token": "real-refresh"}

UPDATER = {
    "refresh_token_updater": {
        "refresh_token_config_path": ["refresh_token"],
        "access_token_config_path": ["access_token"],
        "token_expiry_date_config_path": ["token_expiry_date"],
    }
}


class TestSelection:
    def test_explicit_approval_is_required(self, attempt_file):
        assert isinstance(build(), ManagedOauth2Authenticator)
        assert type(build(managed=False)) is DeclarativeOauth2Authenticator
        assert isinstance(build(REAL_CONFIG), ManagedOauth2Authenticator)

    @pytest.mark.parametrize(
        "changes",
        [
            UPDATER,
            {"refresh_token": ..., "grant_type": "client_credentials"},
            {"access_token_value": "saved"},
        ],
    )
    def test_unsupported_grants_are_refused(self, attempt_file, changes):
        with pytest.raises(AirbyteTracedException):
            build(**changes)

    def test_ordinary_updater_is_unchanged(self, attempt_file):
        assert (
            type(build(REAL_CONFIG, managed=False, **UPDATER))
            is DeclarativeSingleUseRefreshTokenOauth2Authenticator
        )

    def test_invalid_scope_and_duplicate_json_keys_fail_closed(self, attempt_file, service):
        doc = attempt_document(service.token_url)
        doc["scope"]["operation"] = "SPEC"
        attempt_file.write_text(json.dumps(doc))
        with pytest.raises(AirbyteTracedException):
            ManagedCredentials.from_environment()
        attempt_file.write_text('{"version":2,"version":2}')
        with pytest.raises(AirbyteTracedException):
            ManagedCredentials.from_environment()

    def test_two_logins_in_one_manifest(self, service, provider, attempt_file):
        """Only the login that holds the placeholder may get the managed account's token."""
        provider.answer((200, {"access_token": "provider-token", "expires_in": 3600}))
        config = {
            "mail": {"id": "id", "secret": "secret", "token": MANAGED_CREDENTIAL_PLACEHOLDER},
            "ads": {"id": "ads-id", "secret": "ads-secret", "token": "ads-refresh"},
        }
        prefix = "Bearer "
        service.accepted = {f"{prefix}token-1", f"{prefix}provider-token"}

        def stream(name):
            login = {
                "type": "OAuthAuthenticator",
                "token_refresh_endpoint": provider.token_url,
                "client_id": f"{{{{ config['{name}']['id'] }}}}",
                "client_secret": f"{{{{ config['{name}']['secret'] }}}}",
                "refresh_token": f"{{{{ config['{name}']['token'] }}}}",
            }
            return {
                "type": "DeclarativeStream",
                "name": name,
                "schema_loader": {
                    "type": "InlineSchemaLoader",
                    "schema": {"type": "object", "properties": {"id": {"type": "integer"}}},
                },
                "retriever": {
                    "type": "SimpleRetriever",
                    "requester": {
                        "type": "HttpRequester",
                        "url_base": service.url,
                        "path": f"/{name}",
                        "authenticator": login,
                    },
                    "record_selector": {
                        "type": "RecordSelector",
                        "extractor": {"type": "DpathExtractor", "field_path": ["items"]},
                    },
                },
            }

        manifest = {
            "version": "6.0.0",
            "type": "DeclarativeSource",
            "check": {"type": "CheckStream", "stream_names": ["mail"]},
            "streams": [stream("mail"), stream("ads")],
            "spec": {"type": "Spec", "connection_specification": {"type": "object"}},
        }
        catalog = CatalogBuilder()
        for name in ("mail", "ads"):
            catalog.with_stream(ConfiguredAirbyteStreamBuilder().with_name(name))
        source = ConcurrentDeclarativeSource(
            catalog=catalog.build(),
            config=config,
            state=None,
            source_config=manifest,
            managed_credentials=ManagedCredentials.from_environment(),
        )
        output = read(source, config, catalog.build())

        assert output.errors == []
        assert {r.record.stream for r in output.records} == {"mail", "ads"}
        assert sorted(service.api_requests) == [f"{prefix}provider-token", f"{prefix}token-1"]
        assert len(service.requests) == 1
        (request,) = provider.requests
        assert dict(parse_qsl(request.body))["refresh_token"] == "ads-refresh"

    @pytest.mark.parametrize("environment", ["unset", "empty"])
    @pytest.mark.parametrize(
        "changes, expected",
        [
            ({}, DeclarativeOauth2Authenticator),
            (UPDATER, DeclarativeSingleUseRefreshTokenOauth2Authenticator),
        ],
    )
    def test_without_an_attempt_file_nothing_changes(
        self, monkeypatch, tmp_path, environment, changes, expected
    ):
        if environment != "unset":
            path = "" if environment == "empty" else str(tmp_path / "absent" / "file.json")
            monkeypatch.setenv(MANAGED_CREDENTIALS_FILE_ENV, path)
        assert type(build(**changes)) is expected

    def test_a_bad_attempt_file_never_falls_back(self, attempt_file):
        attempt_file.write_text("{")
        with pytest.raises(
            AirbyteTracedException, match="managed credentials supplied to this job are invalid"
        ):
            build()


class TestAttemptFile:
    def test_reads_every_field(self, attempt_file, service, tmp_path):
        ca_file = tmp_path / "ca.pem"
        ca_file.write_text("certificate")
        attempt_file.write_text(
            json.dumps(attempt_document(service.token_url, ca_file=str(ca_file)))
        )
        assert ManagedCredentials.from_environment() == ManagedCredentials(
            token_url=service.token_url,
            tenant_id=TENANT,
            workspace_id=WORKSPACE,
            client_id=ATTEMPT,
            client_secret=SECRET,
            expires_at=ab_datetime_parse("2030-01-01T00:00:00Z"),
            ca_file=str(ca_file),
            scope=ManagedOperation.from_document(attempt_document(service.token_url)["scope"]),
        )

    def test_secret_is_not_in_the_representation(self, attempt_file):
        assert SECRET not in repr(ManagedCredentials.from_environment())

    @pytest.mark.parametrize(
        "content",
        [
            pytest.param(b"", id="empty"),
            pytest.param(b'{"version": 1, "client_secret": "' + SECRET.encode(), id="cut_short"),
            pytest.param(b"\xff\xfe", id="not_text"),
            pytest.param(b"[]", id="not_an_object"),
            pytest.param(b'{"version": 1}', id="no_oauth"),
            pytest.param(b'{"version": 1, "oauth": []}', id="oauth_not_an_object"),
        ],
    )
    def test_malformed_files_fail(self, attempt_file, content):
        attempt_file.write_bytes(content)
        self.assert_rejected()

    @pytest.mark.parametrize("version", [0, 1, 3, "2", 2.0, True, None])
    def test_unknown_versions_fail(self, attempt_file, service, version):
        document = {**attempt_document(service.token_url), "version": version}
        attempt_file.write_text(json.dumps(document))
        self.assert_rejected()

    def test_a_missing_version_fails(self, attempt_file, service):
        document = attempt_document(service.token_url)
        del document["version"]
        attempt_file.write_text(json.dumps(document))
        self.assert_rejected()

    def test_an_unreadable_path_fails(self, monkeypatch, tmp_path):
        monkeypatch.setenv(MANAGED_CREDENTIALS_FILE_ENV, str(tmp_path))
        self.assert_rejected()

    @pytest.mark.parametrize(
        "field", ["token_url", "tenant_id", "workspace_id", "client_id", "client_secret"]
    )
    @pytest.mark.parametrize("value", [..., None, "", 5, "not valid"])
    def test_required_fields(self, attempt_file, service, field, value):
        attempt_file.write_text(json.dumps(attempt_document(service.token_url, **{field: value})))
        self.assert_rejected()

    @pytest.mark.parametrize(
        "changes",
        [
            {"expires_at": ...},
            {"expires_at": "soon"},
            {"expires_at": "2030-01-01T00:00:00"},
            {"client_secret": SECRET + "x"},
            {"client_secret": SECRET[:-1]},
            {"client_secret": SECRET[:-1] + "!"},
            {"ca_file": "/does/not/exist.pem"},
            {"ca_file": 5},
            {"allow_http": "true"},
            {"allow_http": 1},
            {"allow_http": False},
            {"allow_http": ...},
            {"token_url": "ftp://accounts.test/token"},
            {"token_url": "https:///token"},
            {"token_url": "https://accounts.test:port/token"},
            {"token_url": "https://user:password@accounts.test/token"},
            {"token_url": "https://accounts.test/token?tenant=1"},
            {"token_url": "https://accounts.test/token#part"},
        ],
        ids=str,
    )
    def test_invalid_values(self, attempt_file, service, changes):
        attempt_file.write_text(json.dumps(attempt_document(service.token_url, **changes)))
        self.assert_rejected()

    def test_https_needs_no_permission(self, attempt_file):
        url = "https://accounts.test/v1/credentials/token"
        attempt_file.write_text(json.dumps(attempt_document(url, allow_http=...)))
        assert ManagedCredentials.from_environment().token_url == url

    def test_nanosecond_timestamps_are_accepted(self, attempt_file, service):
        document = attempt_document(service.token_url, expires_at="2030-01-01T00:00:00.123456789Z")
        attempt_file.write_text(json.dumps(document))
        assert ManagedCredentials.from_environment()

    @staticmethod
    def assert_rejected():
        with pytest.raises(AirbyteTracedException) as error:
            ManagedCredentials.from_environment()
        assert error.value.failure_type == FailureType.system_error
        assert SECRET not in str(error.value) + str(error.value.message)
        assert error.value.__cause__ is None


class TestRequest:
    def test_sends_exactly_the_contract_fields(self, service, authenticator):
        assert authenticator.get_auth_header() == {"Authorization": "Bearer token-1"}

        (request,) = service.requests
        assert request.path == "/v1/credentials/token"
        assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"
        assert sorted(parse_qsl(request.body, strict_parsing=True)) == [
            ("client_id", ATTEMPT),
            ("client_secret", SECRET),
            ("grant_type", "client_credentials"),
            ("tenant_id", TENANT),
            ("workspace_id", WORKSPACE),
        ]

    def test_ignores_the_manifest_and_saved_tokens(self, service, attempt_file):
        authenticator = build(
            access_token_name="custom_token",
            expires_in_name="custom_expiry",
            scopes=["everything"],
            refresh_request_body={"extra": "field"},
            refresh_request_headers={"Authorization": "Basic manifest", "X-Extra": "1"},
            send_refresh_request_as_query_params=True,
        )
        assert authenticator.get_auth_header() == {"Authorization": "Bearer token-1"}
        (request,) = service.requests
        assert len(parse_qsl(request.body)) == 5
        assert "Authorization" not in request.headers and "X-Extra" not in request.headers
        assert "?" not in request.path

    def test_never_emits_a_config_message(self, service, attempt_file, capsys):
        build().get_auth_header()
        assert "CONNECTOR_CONFIG" not in capsys.readouterr().out

    def test_a_netrc_login_is_not_sent(self, service, authenticator, tmp_path, monkeypatch):
        netrc = tmp_path / "netrc"
        netrc.write_text("machine localhost login user password secret\n")
        netrc.chmod(0o600)
        monkeypatch.setenv("NETRC", str(netrc))
        requests.post(service.token_url)
        assert "Authorization" in service.requests.pop().headers  # The file is in effect.

        authenticator.get_auth_header()
        assert "Authorization" not in service.requests[0].headers

    @pytest.mark.parametrize("status", [301, 302, 307, 308])
    def test_redirects_are_not_followed(self, service, authenticator, clock, status):
        service.answer((status, {}, {"Location": f"{service.url}/elsewhere"}))
        assert_failure(authenticator, FailureType.system_error)
        assert [request.path for request in service.requests] == ["/v1/credentials/token"]


class TestTokenLifetime:
    def test_a_token_is_reused_until_it_expires(self, service, authenticator):
        service.answer(token("token-1"), token("token-2"))
        assert [authenticator.get_access_token() for _ in range(3)] == ["token-1"] * 3
        authenticator.set_token_expiry_date(ab_datetime_now() - timedelta(seconds=1))
        assert authenticator.get_access_token() == "token-2"
        assert len(service.requests) == 2

    def test_lifetime(self, service, authenticator):
        service.answer(token(expires_in=90))
        self.assert_lifetime(authenticator, 90)

    def test_a_missing_lifetime_is_refused(self, service, authenticator):
        service.answer((200, {"access_token": "token-1", "token_type": "Bearer"}))
        assert_failure(authenticator, FailureType.system_error)

    def test_a_huge_lifetime_is_limited(self, service, authenticator):
        service.answer(token(expires_in=10**30))
        self.assert_lifetime(authenticator, 365 * 24 * 3600)

    @staticmethod
    def assert_lifetime(authenticator, seconds):
        before = ab_datetime_now()
        authenticator.get_access_token()
        lifetime = authenticator.get_token_expiry_date() - before
        assert timedelta(seconds=seconds) <= lifetime < timedelta(seconds=seconds + 5)

    @pytest.mark.parametrize(
        "response",
        [
            (200, b"not json"),
            (200, []),
            (200, {"token_type": "Bearer"}),
            token(value=""),
            token(value=5),
            token(token_type="mac"),
            token(token_type=None),
            token(expires_in=None),
            token(expires_in=0),
            token(expires_in=-1),
            token(expires_in="60"),
            token(expires_in=True),
        ],
        ids=str,
    )
    def test_invalid_success_responses_fail(self, service, authenticator, clock, response):
        service.answer(response)
        assert_failure(authenticator, FailureType.system_error)
        assert len(service.requests) == 1


class TestAccessDeadline:
    """The attempt file gives access until 2030-01-01."""

    @pytest.mark.parametrize("build_login", [build])
    def test_no_token_is_requested_after_it(self, service, attempt_file, build_login):
        with freeze_time("2030-01-01T00:00:00Z"):
            self.assert_ended(build_login())
        assert service.requests == []

    @pytest.mark.parametrize("build_login", [build])
    def test_a_cached_token_is_not_used_after_it(self, service, attempt_file, build_login):
        authenticator = build_login()
        with freeze_time("2029-12-31T23:59:50Z"):
            authenticator.get_auth_header()
        with freeze_time("2030-01-01T00:00:00Z"):
            self.assert_ended(authenticator)
            with pytest.raises(AirbyteTracedException, match="access .* has ended"):
                authenticator.get_auth_header()
        assert len(service.requests) == 1

    def test_a_token_never_outlives_it(self, service, authenticator):
        service.answer(token(expires_in=3600))
        with freeze_time("2029-12-31T23:59:00Z"):
            authenticator.get_access_token()
            assert authenticator.get_token_expiry_date() == ab_datetime_parse(
                "2030-01-01T00:00:00Z"
            )
            authenticator.set_token_expiry_date(ab_datetime_parse("2031-01-01T00:00:00Z"))
            assert authenticator.get_token_expiry_date() == ab_datetime_parse(
                "2030-01-01T00:00:00Z"
            )

    def test_retries_stop_when_it_passes(self, service, authenticator, monkeypatch):
        service.answer((503, {}))
        with freeze_time("2029-12-31T23:59:58Z") as frozen:
            monkeypatch.setattr(
                managed_oauth,
                "time",
                SimpleNamespace(sleep=lambda s: frozen.tick(s), monotonic=lambda: 0.0),
            )
            error = assert_failure(authenticator, FailureType.transient_error)
            assert "connected account" in error.message
        assert 1 <= len(service.requests) < 5

    def test_late_success_is_not_returned_or_cached(self, service, authenticator, monkeypatch):
        post = requests.post
        with freeze_time("2029-12-31T23:59:59Z") as frozen:

            def delayed_post(*args, **kwargs):
                assert sum(kwargs["timeout"]) <= 1
                response = post(*args, **kwargs)
                frozen.tick(2)
                return response

            monkeypatch.setattr(requests, "post", delayed_post)
            self.assert_ended(authenticator)
            assert authenticator._state.access_token is None
        assert len(service.requests) == 1

    @pytest.mark.parametrize("status, code", [(403, "access_denied"), (401, "invalid_client")])
    def test_a_refusal_just_before_it_does_not_blame_the_account(
        self, service, authenticator, clock, status, code
    ):
        """Account caps a token's lifetime a few seconds before access ends, and then refuses the
        renewal, because too little time is left for another token."""
        service.answer(token(expires_in=95), (status, {"error": code}))
        with freeze_time("2029-12-31T23:58:20Z"):
            assert authenticator.get_access_token() == "token-1"
        with freeze_time("2029-12-31T23:59:55Z"):
            self.assert_ended(authenticator)
        assert len(service.requests) == 2

    @pytest.mark.parametrize("status, code", [(403, "access_denied"), (401, "invalid_client")])
    def test_an_earlier_refusal_is_about_the_account(
        self, service, authenticator, clock, status, code
    ):
        service.answer((status, {"error": code}))
        with freeze_time("2029-12-31T23:55:00Z"):
            error = assert_failure(authenticator, FailureType.config_error)
        assert "Reconnect the account" in error.message

    def test_it_comes_before_an_earlier_failure(self, service, authenticator, clock):
        service.answer((401, {"error": "invalid_client"}))
        with freeze_time("2029-12-31T23:55:00Z"):
            assert_failure(authenticator, FailureType.config_error)
        with freeze_time("2030-01-01T00:00:00Z"):
            self.assert_ended(authenticator)

    @staticmethod
    def assert_ended(authenticator):
        error = assert_failure(authenticator, FailureType.transient_error)
        assert "This job's access to the connected account has ended" in error.message


class TestErrors:
    @pytest.mark.parametrize(
        "status, code",
        [
            (status, code)
            for status in (400, 401, 403)
            for code in ("invalid_client", "access_denied")
        ],
    )
    def test_refused_access_is_not_retried(self, service, authenticator, clock, status, code):
        service.answer((status, {"error": code}))
        error = assert_failure(authenticator, FailureType.config_error)
        assert "Reconnect the account" in error.message
        assert error.internal_message.endswith(f"HTTP {status}, {code}")
        assert len(service.requests) == 1 and clock.waits == []

    @pytest.mark.parametrize("status", [400, 401, 403])
    def test_an_invalid_request_is_a_platform_error(self, service, authenticator, clock, status):
        service.answer((status, {"error": "invalid_request"}))
        assert_failure(authenticator, FailureType.system_error)
        assert len(service.requests) == 1 and clock.waits == []

    @pytest.mark.parametrize("status", [400, 401, 403])
    @pytest.mark.parametrize(
        "body",
        [b"<html>proxy</html>", b"", [], {}, {"error": "other"}, {"error": ["access_denied"]}],
    )
    def test_a_refusal_without_a_known_code_is_temporary(
        self, service, authenticator, clock, status, body
    ):
        service.answer((status, body), token())
        assert authenticator.get_access_token() == "token-1"
        assert len(service.requests) == 2 and len(clock.waits) == 1

    def test_a_lasting_refusal_without_a_known_code_fails_as_temporary(
        self, service, authenticator, clock
    ):
        service.answer((403, b"<html>proxy</html>"))
        assert_failure(authenticator, FailureType.transient_error)
        assert 240 < sum(clock.waits) <= 300

    def test_other_error_content_is_not_reported(self, service, authenticator, clock):
        service.answer((401, {"error": "leaked-value", "detail": "leaked-value"}))
        error = assert_failure(authenticator, FailureType.transient_error)
        assert "leaked-value" not in error.internal_message

    @pytest.mark.parametrize(
        "failure",
        [
            (408, b"<html>proxy</html>"),
            (429, {"error": "temporarily_unavailable"}),
            (503, {"error": "temporarily_unavailable"}),
            (504, b"<html>gateway</html>"),
            None,
        ],
        ids=["408", "429", "503", "504", "dropped_connection"],
    )
    def test_temporary_failures_are_retried(self, service, authenticator, clock, failure):
        service.answer(failure, failure, token())
        assert authenticator.get_access_token() == "token-1"
        assert len(service.requests) == 3 and len(clock.waits) == 2

    def test_retries_stop_after_five_minutes(self, service, authenticator, clock):
        service.answer((503, {"error": "temporarily_unavailable"}))
        error = assert_failure(authenticator, FailureType.transient_error)
        assert "Try again later" in error.message
        assert 240 < sum(clock.waits) <= 300

    def test_an_unreachable_service_is_a_temporary_failure(self, service, authenticator, clock):
        service.close()
        assert_failure(authenticator, FailureType.transient_error)
        assert len(clock.waits) > 1

    @pytest.mark.parametrize(
        "status, body", [(401, {"error": "invalid_client"}), (404, {}), (503, {})]
    )
    def test_streams_share_a_failure(self, service, attempt_file, clock, status, body):
        service.answer((status, body))
        first, *others = [build() for _ in range(5)]
        error = assert_failure(first)
        requested, waited = len(service.requests), list(clock.waits)

        for other in others:
            repeated = assert_failure(other)
            assert repeated is not error
            assert (repeated.message, repeated.internal_message, repeated.failure_type) == (
                error.message,
                error.internal_message,
                error.failure_type,
            )
        assert len(service.requests) == requested and clock.waits == waited

    def test_a_job_can_recover_after_an_outage(self, service, authenticator, clock):
        service.answer((503, {}))
        assert_failure(authenticator, FailureType.transient_error)
        clock.now += 60
        service.answer((503, {}), (503, {}), token())
        assert authenticator.get_access_token() == "token-1"

        authenticator.set_token_expiry_date(ab_datetime_now() - timedelta(seconds=1))
        service.answer((503, {}), token("token-2"))
        assert authenticator.get_access_token() == "token-2"

    def test_refused_access_is_final(self, service, authenticator, clock):
        service.answer((401, {"error": "invalid_client"}))
        assert_failure(authenticator, FailureType.config_error)
        clock.now += 10**6
        service.answer(token())
        assert_failure(authenticator, FailureType.config_error)
        assert len(service.requests) == 1

    def test_retry_after_seconds(self, service, authenticator, clock):
        service.answer((429, {}, {"Retry-After": "120"}), token())
        authenticator.get_access_token()
        assert clock.waits == [120]

    def test_retry_after_date(self, service, authenticator, clock):
        retry_at = datetime.now(timezone.utc) + timedelta(seconds=100)
        header = {"Retry-After": format_datetime(retry_at, usegmt=True)}
        service.answer((503, {}, header), token())
        authenticator.get_access_token()
        assert 90 < clock.waits[0] <= 100

    @pytest.mark.parametrize("value", ["soon", "-5", "Wed, 01 Jan 2020 00:00:00 GMT", ""])
    def test_unusable_retry_after_uses_the_backoff(self, service, authenticator, clock, value):
        service.answer((429, {}, {"Retry-After": value}), token())
        authenticator.get_access_token()
        assert 0 < clock.waits[0] <= 1

    def test_a_retry_after_past_the_limit_fails_at_once(self, service, authenticator, clock):
        service.answer((429, {}, {"Retry-After": "301"}))
        assert_failure(authenticator, FailureType.transient_error)
        assert clock.waits == [] and len(service.requests) == 1

    @pytest.mark.parametrize("status", [404, 405, 418])
    def test_other_statuses_fail_without_a_retry(self, service, authenticator, clock, status):
        service.answer((status, {}))
        assert_failure(authenticator, FailureType.system_error)
        assert len(service.requests) == 1

    def test_undecodable_content_is_a_platform_error(self, service, authenticator, clock):
        service.answer((200, b"leaked-value", {"Content-Encoding": "gzip"}))
        error = assert_failure(authenticator, FailureType.system_error)
        assert error.internal_message.endswith(": ContentDecodingError")
        assert "leaked-value" not in error.as_airbyte_message().trace.error.stack_trace
        assert len(service.requests) == 1 and clock.waits == []


class TestSharing:
    def test_streams_share_one_token(self, service, attempt_file):
        assert {build().get_access_token() for _ in range(5)} == {"token-1"}
        assert len(service.requests) == 1

    def test_concurrent_streams_renew_once(self, service, attempt_file):
        service.answer(token("token-1"), token("token-2"), token("token-3"))
        streams = [build() for _ in range(8)]
        barrier = threading.Barrier(len(streams))

        def read(stream):
            barrier.wait()
            return stream.get_access_token()

        with ThreadPoolExecutor(len(streams)) as pool:
            assert set(pool.map(read, streams)) == {"token-1"}
            streams[0].set_token_expiry_date(ab_datetime_now() - timedelta(seconds=1))
            assert set(pool.map(read, streams)) == {"token-2"}
        assert len(service.requests) == 2

    def test_another_attempt_gets_its_own_token(self, service, attempt_file):
        service.answer(token("token-1"), token("token-2"))
        first = build()
        document = attempt_document(service.token_url, client_id=WORKSPACE)
        document["scope"]["admission"]["attempt_id"] = WORKSPACE
        attempt_file.write_text(json.dumps(document))
        assert [first.get_access_token(), build().get_access_token()] == ["token-1", "token-2"]


@dataclass
class HeaderAuthenticator(DeclarativeOauth2Authenticator):
    """Sends the token in its own header, like Amazon Seller Partner."""

    def get_auth_header(self):
        return {"x-access-token": self.get_access_token()}

    def refresh_access_token(self):
        raise AssertionError("the connector's own token request was used")


@dataclass
class PlainHeader(DeclarativeOauth2Authenticator):
    def get_auth_header(self):
        return {"x-access-token": self.get_access_token()}


@dataclass
class ConfigAuthenticator(DeclarativeSingleUseRefreshTokenOauth2Authenticator):
    """Never runs its base constructor and reads the token from the config, like Salesloft."""

    config: dict

    def __post_init__(self):
        self._connector_config = self.config
        self._access_token_config_path = "access_token"
        self._token_expiry_date_config_path = "token_expiry_date"


def build_custom(authenticator_class, config=CONFIG, **changes):
    definition = {
        "type": "CustomAuthenticator",
        "class_name": f"{__name__}.{authenticator_class.__name__}",
        "token_refresh_endpoint": "http://127.0.0.1:1/provider-token",
        "client_id": "{{ config['client_id'] }}",
        "client_secret": "{{ config['client_secret'] }}",
        "refresh_token": "{{ config['refresh_token'] }}",
        **changes,
    }
    definition = {name: value for name, value in definition.items() if value is not ...}
    return ModelToComponentFactory().create_component(
        CustomAuthenticatorModel, definition, dict(config)
    )


class TestCustomAuthenticators:
    def test_custom_component_remains_stock_without_managed_policy(self, attempt_file):
        assert type(build_custom(HeaderAuthenticator, REAL_CONFIG)) is HeaderAuthenticator

    def test_custom_component_refused_when_managed(self, attempt_file):
        with pytest.raises(AirbyteTracedException):
            ManagedAuthPolicy(
                ManagedCredentials.from_environment(),
                {
                    "streams": [
                        {
                            "retriever": {
                                "requester": {
                                    "type": "HttpRequester",
                                    "authenticator": {
                                        "type": "CustomAuthenticator",
                                        "class_name": f"{__name__}.HeaderAuthenticator",
                                    },
                                }
                            }
                        }
                    ]
                },
            )


class TestRejectedToken:
    """The API answers 401 to every token that the service does not list as accepted."""

    @pytest.fixture(autouse=True)
    def no_wait_between_retries(self, monkeypatch):
        monkeypatch.setattr("time.sleep", lambda seconds: None)

    @staticmethod
    def send(service, authenticator, error_mapping=None, path=API_PATH, **options):
        logger = logging.getLogger("airbyte")
        client = HttpClient(
            name="stream",
            logger=logger,
            authenticator=authenticator,
            error_handler=HttpStatusErrorHandler(
                logger, error_mapping=error_mapping or DEFAULT_ERROR_MAPPING, max_retries=5
            ),
            **options,
        )
        return client.send_request("GET", service.url + path, request_kwargs={})[1]

    @pytest.mark.parametrize(
        "error_mapping",
        [
            None,
            {
                401: ErrorResolution(
                    ResponseAction.REFRESH_TOKEN_THEN_RETRY, FailureType.transient_error, "expired"
                )
            },
        ],
        ids=["default", "refresh_then_retry"],
    )
    def test_a_newer_token_is_used(self, service, authenticator, clock, error_mapping):
        service.answer(token("token-1"), token("token-2"))
        service.accepted = {"Bearer token-2"}
        assert self.send(service, authenticator, error_mapping).status_code == 200
        assert service.api_requests == ["Bearer token-1", "Bearer token-2"]
        assert len(service.requests) == 2 and clock.waits == []

    def test_explicit_oauth_authenticators_are_covered(self, service, attempt_file, clock):
        service.answer(token("token-1"), token("token-2"))
        service.accepted = {"Bearer token-2"}
        assert self.send(service, build()).status_code == 200
        assert service.api_requests == ["Bearer token-1", "Bearer token-2"]
        assert len(service.requests) == 2

    @pytest.mark.parametrize(
        "kind, definition, prefix",
        [
            ("BearerAuthenticator", {"api_token": "{{ config['token'] }}"}, "Bearer "),
            (
                "ApiKeyAuthenticator",
                {
                    "api_token": "Key {{ config['token'] }}",
                    "inject_into": {
                        "type": "RequestOption",
                        "inject_into": "header",
                        "field_name": "x-access-token",
                    },
                },
                "Key ",
            ),
            (
                "SessionTokenAuthenticator",
                {"request_authentication": {"type": "Bearer"}},
                "Bearer ",
            ),
            (
                "SessionTokenAuthenticator",
                {
                    "request_authentication": {
                        "type": "ApiKey",
                        "inject_into": {
                            "type": "RequestOption",
                            "inject_into": "header",
                            "field_name": "x-access-token",
                        },
                        "api_token": "Token {{ session_token }}",
                    }
                },
                "Token ",
            ),
        ],
    )
    def test_supported_token_shapes_rotate_without_provider_login(
        self, service, provider, attempt_file, kind, definition, prefix
    ):
        from airbyte_cdk.sources.declarative.models import declarative_component_schema as models

        if kind == "SessionTokenAuthenticator":
            definition = {
                **definition,
                "session_token_path": ["access_token"],
                "login_requester": {
                    "type": "HttpRequester",
                    "url_base": provider.url,
                    "path": "/login",
                    "http_method": "POST",
                },
            }
        definition = {"type": kind, **definition}
        doc = attempt_document(service.token_url)
        doc["scope"]["authenticators"]["/streams/0/retriever/requester/authenticator"] = kind
        attempt_file.write_text(json.dumps(doc))
        factory = ModelToComponentFactory()
        factory.install_managed_authentication(
            ManagedAuthPolicy(
                ManagedCredentials.from_environment(),
                {
                    "streams": [
                        {
                            "retriever": {
                                "requester": {"type": "HttpRequester", "authenticator": definition}
                            }
                        }
                    ]
                },
            )
        )
        auth = factory.create_component(
            getattr(models, kind), definition, {"token": MANAGED_CREDENTIAL_PLACEHOLDER}
        )
        service.answer(token("token-1"), token("token-2"))
        service.accepted = {prefix + "token-2"}
        assert self.send(service, auth).status_code == 200
        assert service.api_requests == [prefix + "token-1", prefix + "token-2"]
        assert len(service.requests) == 2
        assert provider.requests == []

    def test_partial_approval_of_identical_components_refused(self, attempt_file):
        definition = {
            "type": "OAuthAuthenticator",
            "refresh_token": "{{ config['refresh_token'] }}",
        }
        stream = {
            "retriever": {"requester": {"type": "HttpRequester", "authenticator": definition}}
        }
        with pytest.raises(AirbyteTracedException):
            ManagedAuthPolicy(ManagedCredentials.from_environment(), {"streams": [stream, stream]})

    def test_query_key_injection_is_refused(self, attempt_file, service):
        doc = attempt_document(service.token_url)
        doc["scope"]["authenticators"]["/streams/0/retriever/requester/authenticator"] = (
            "ApiKeyAuthenticator"
        )
        attempt_file.write_text(json.dumps(doc))
        definition = {
            "type": "ApiKeyAuthenticator",
            "api_token": "{{ config['token'] }}",
            "inject_into": {
                "type": "RequestOption",
                "inject_into": "request_parameter",
                "field_name": "token",
            },
        }
        with pytest.raises(AirbyteTracedException):
            ManagedAuthPolicy(
                ManagedCredentials.from_environment(),
                {
                    "streams": [
                        {
                            "retriever": {
                                "requester": {"type": "HttpRequester", "authenticator": definition}
                            }
                        }
                    ]
                },
            )

    def test_a_second_rejection_is_the_connectors_own_error(self, service, authenticator, clock):
        service.answer(token("token-1"), token("token-2"), token("token-3"))
        with pytest.raises(AirbyteTracedException, match="Unauthorized") as error:
            self.send(service, authenticator)
        assert error.value.failure_type == FailureType.config_error
        assert service.api_requests == ["Bearer token-1", "Bearer token-2"]
        assert len(service.requests) == 2

    def test_the_service_is_asked_again_while_it_returns_the_rejected_token(
        self, service, authenticator, clock
    ):
        service.answer(token("token-1"), token("token-1"), token("token-1"), token("token-2"))
        service.accepted = {"Bearer token-2"}
        assert self.send(service, authenticator).status_code == 200
        assert service.api_requests == ["Bearer token-1", "Bearer token-2"]
        assert len(service.requests) == 4 and len(clock.waits) == 2

    def test_the_same_token_is_a_temporary_failure(self, service, attempt_file, clock):
        first, second = build(), build()
        with pytest.raises(AirbyteTracedException, match="rejected") as error:
            self.send(service, first)
        assert error.value.failure_type == FailureType.transient_error
        assert service.api_requests == ["Bearer token-1"]
        requested = len(service.requests)
        assert 2 < requested < 10 and 0 < sum(clock.waits) <= 30

        # Another stream whose request is rejected does not wait for the same answer again.
        with pytest.raises(AirbyteTracedException, match="rejected") as error:
            self.send(service, second)
        assert error.value.failure_type == FailureType.transient_error
        assert len(service.requests) == requested
        assert service.api_requests == ["Bearer token-1"] * 2

        # Later the service may have a newer token.
        clock.now += 60
        service.answer(token("token-2"))
        service.accepted = {"Bearer token-2"}
        assert self.send(service, second).status_code == 200
        assert len(service.requests) == requested + 1

    def test_only_the_rejected_stream_fails_while_the_token_is_good(
        self, service, attempt_file, clock
    ):
        """One endpoint answers 401 for a reason of its own. The other accepts the same token."""
        service.accepted, service.refused_paths = {"Bearer token-1"}, {"/forbidden"}
        refused, healthy = build(), build()
        assert self.send(service, healthy).status_code == 200
        expiry = healthy.get_token_expiry_date()

        with pytest.raises(AirbyteTracedException, match="rejected"):
            self.send(service, refused, path="/forbidden")
        requested = len(service.requests)
        assert healthy.get_token_expiry_date() == expiry
        assert self.send(service, healthy).status_code == 200
        assert len(service.requests) == requested

        # The normal renewal may return the token that the one endpoint rejected.
        healthy.set_token_expiry_date(ab_datetime_now() - timedelta(seconds=1))
        assert self.send(service, healthy).status_code == 200
        assert len(service.requests) == requested + 1
        assert set(service.api_requests) == {"Bearer token-1"}

    def test_an_outage_after_a_rejection_leaves_the_token_to_the_others(
        self, service, attempt_file, clock
    ):
        service.answer(token("token-1"), (503, {}))
        service.accepted, service.refused_paths = {"Bearer token-1"}, {"/forbidden"}
        refused, healthy = build(), build()
        with pytest.raises(AirbyteTracedException, match="temporarily unavailable"):
            self.send(service, refused, path="/forbidden")
        requested = len(service.requests)
        assert self.send(service, healthy).status_code == 200
        assert len(service.requests) == requested

    def test_refused_access_after_a_rejection_stops_every_stream(
        self, service, attempt_file, clock
    ):
        service.answer(token("token-1"), (403, {"error": "access_denied"}))
        service.accepted, service.refused_paths = {"Bearer token-1"}, {"/forbidden"}
        refused, other = build(), build()
        with pytest.raises(AirbyteTracedException, match="Reconnect the account"):
            self.send(service, refused, path="/forbidden")
        with pytest.raises(AirbyteTracedException, match="Reconnect the account"):
            self.send(service, other)
        assert len(service.requests) == 2 and len(service.api_requests) == 1

    def test_streams_replace_a_rejected_token_once(self, service, attempt_file, clock, monkeypatch):
        service.answer(token("token-1"), token("token-2"), token("token-3"))
        service.accepted = {"Bearer token-2"}
        streams = [build() for _ in range(8)]
        streams[0].get_access_token()
        barrier = threading.Barrier(len(streams))
        sent_with_old_token = []

        from airbyte_cdk.sources.streams.call_rate import LimiterSession

        send = LimiterSession.send

        def together(session, request, **kwargs):
            response = send(session, request, **kwargs)
            if response.status_code == 401:
                sent_with_old_token.append(request)
                barrier.wait(10)
            return response

        monkeypatch.setattr(LimiterSession, "send", together)
        with ThreadPoolExecutor(len(streams)) as pool:
            responses = pool.map(lambda stream: self.send(service, stream), streams)
            assert [response.status_code for response in responses] == [200] * len(streams)
        assert len(sent_with_old_token) == len(streams)
        assert len(service.requests) == 2

    @pytest.fixture
    def renewing(self, service, attempt_file):
        """A stream whose rejected token is being renewed, until `may_answer` is set."""
        service.accepted, service.refused_paths = {"Bearer token-1"}, {"/forbidden"}
        build().get_access_token()
        service.asked.clear()
        service.may_answer.clear()
        with ThreadPoolExecutor(4) as pool:
            future = pool.submit(self.send, service, build(), path="/forbidden")
            try:
                assert service.asked.wait(10)
                yield SimpleNamespace(pool=pool, future=future)
            finally:
                service.may_answer.set()

    def test_a_valid_token_is_used_while_another_stream_renews(self, service, renewing):
        service.answer((403, {"error": "access_denied"}))
        healthy, late = build(), build()
        response = renewing.pool.submit(self.send, service, healthy).result(timeout=5)
        assert response.status_code == 200 and response.request.headers["Authorization"] == (
            "Bearer token-1"
        )
        # Rejected with a token that was already replaced: there is nothing to wait for.
        old = SimpleNamespace(headers={"Authorization": "Bearer token-0"})
        renewing.pool.submit(late.replace_rejected_token, old).result(timeout=5)
        assert not renewing.future.done() and len(service.requests) == 2

        # The refusal of that renewal is final for the healthy stream too.
        sent = len(service.api_requests)
        service.may_answer.set()
        with pytest.raises(AirbyteTracedException, match="Reconnect the account"):
            renewing.future.result(timeout=10)
        with pytest.raises(AirbyteTracedException, match="Reconnect the account") as error:
            self.send(service, healthy)
        assert error.value.failure_type == FailureType.config_error
        assert len(service.api_requests) == sent

    def test_an_expired_token_is_not_used_while_another_stream_renews(self, service, renewing):
        service.answer(token("token-2"))
        # The API would still accept the expired token, so only the stream itself can hold it back.
        service.accepted, service.refused_paths = {"Bearer token-1", "Bearer token-2"}, set()
        streams = [build() for _ in range(3)]
        streams[0].set_token_expiry_date(ab_datetime_now() - timedelta(seconds=1))
        at_the_lock = threading.Semaphore(0)

        class AnnouncedLock:
            def __init__(self, lock):
                self.lock = lock

            def __enter__(self):
                at_the_lock.release()
                return self.lock.__enter__()

            def __exit__(self, *args):
                return self.lock.__exit__(*args)

        for stream in streams:
            stream._token_refresh_lock = AnnouncedLock(stream._token_refresh_lock)
        waiting = [renewing.pool.submit(self.send, service, stream) for stream in streams]
        for _ in streams:
            assert at_the_lock.acquire(timeout=5), "a stream did not wait for the renewal"
        assert service.api_requests == ["Bearer token-1"]
        assert not any(future.done() for future in (renewing.future, *waiting))

        service.may_answer.set()
        for future in (renewing.future, *waiting):
            assert future.result(timeout=10).status_code == 200
        assert service.api_requests == ["Bearer token-1"] + ["Bearer token-2"] * 4
        assert len(service.requests) == 2

    @pytest.mark.parametrize("renewal", ["same token", "outage", "refused"])
    def test_the_apis_answer_is_logged_when_there_is_no_newer_token(
        self, service, authenticator, clock, caplog, renewal
    ):
        answers = {
            "same token": (token(), FailureType.transient_error),
            "outage": ((503, {}), FailureType.transient_error),
            "refused": ((403, {"error": "access_denied"}), FailureType.config_error),
        }
        answer, failure_type = answers[renewal]
        service.answer(token(), answer)
        service.refusal = {"error": {"message": "Delegation denied for token-1"}}
        with pytest.raises(AirbyteTracedException) as error:
            self.send(service, authenticator)
        assert error.value.failure_type == failure_type
        logged = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert len(logged) == 1
        assert "status code '401'" in logged[0] and "Delegation denied for ****" in logged[0]
        assert "token-1" not in caplog.text

    def test_a_refusal_ends_the_request(self, service, authenticator, clock):
        service.answer(token("token-1"), (403, {"error": "access_denied"}))
        with pytest.raises(AirbyteTracedException, match="Reconnect the account") as error:
            self.send(service, authenticator)
        assert error.value.failure_type == FailureType.config_error
        assert service.api_requests == ["Bearer token-1"]

    def test_an_ignored_rejection_stays_ignored(self, service, authenticator):
        ignore = {401: ErrorResolution(ResponseAction.IGNORE, None, "ignored")}
        assert self.send(service, authenticator, ignore).status_code == 401
        assert len(service.requests) == 1

    def test_no_refresh_when_retries_are_disabled(self, service, authenticator):
        with pytest.raises(AirbyteTracedException, match="Unauthorized"):
            self.send(service, authenticator, disable_retries=True)
        assert len(service.requests) == 1

    def test_unmanaged_logins_still_fail_at_once(self, service, provider, attempt_file):
        authenticator = build(REAL_CONFIG, managed=False, token_refresh_endpoint=provider.token_url)
        with pytest.raises(AirbyteTracedException, match="Unauthorized") as error:
            self.send(service, authenticator)
        assert error.value.failure_type == FailureType.config_error
        assert service.api_requests == ["Bearer provider-token"]
        assert len(provider.requests) == 1 and service.requests == []

    def test_an_unmanaged_login_may_get_the_same_token_again(self, service, provider, attempt_file):
        refresh = ErrorResolution(
            ResponseAction.REFRESH_TOKEN_THEN_RETRY, FailureType.transient_error, "expired"
        )
        authenticator = build(REAL_CONFIG, managed=False, token_refresh_endpoint=provider.token_url)
        with pytest.raises(AirbyteTracedException, match="Refreshed OAuth access token") as error:
            self.send(service, authenticator, {401: refresh})
        assert error.value.failure_type == FailureType.config_error
        assert len(provider.requests) == 2


class TestSecrets:
    def test_secrets_are_filtered_after_the_list_is_replaced(self, authenticator):
        update_secrets(["config-secret"])
        authenticator.get_auth_header()
        assert filter_secrets(f"{SECRET} token-1 config-secret") == "**** **** ****"

        update_secrets([])
        authenticator.get_auth_header()
        assert filter_secrets("token-1") == "****"

    def test_nothing_secret_is_logged(self, service, authenticator, clock, caplog):
        caplog.set_level(logging.DEBUG, logger="airbyte")
        service.answer((503, {}), token())
        authenticator.get_access_token()
        assert "Retrying in" in caplog.text
        assert SECRET not in caplog.text and "token-1" not in caplog.text
        assert "token-1" not in repr(authenticator._state)

    def test_a_failure_does_not_carry_the_secret(self, service, authenticator, clock):
        service.close()
        error = assert_failure(authenticator, FailureType.transient_error)
        assert SECRET not in error.as_airbyte_message().trace.error.stack_trace
        assert SECRET not in error.internal_message


class BodyAuthenticator(Oauth2Authenticator):
    def build_refresh_request_body(self):
        return self.body


class TestPlaceholder:
    @pytest.mark.parametrize("changes", [{}, UPDATER], ids=["refresh_token", "updater"])
    @pytest.mark.parametrize("in_query", [True, False])
    def test_declarative_logins_never_contact_the_provider(self, service, changes, in_query):
        config = {**CONFIG, "token_expiry_date": "2020-01-01T00:00:00Z"}
        authenticator = build(
            config,
            **changes,
            token_refresh_endpoint=service.token_url,
            send_refresh_request_as_query_params=in_query,
        )
        self.assert_refused(authenticator, service)

    def test_the_provider_is_not_contacted_when_the_file_is_missing(
        self, service, attempt_file, monkeypatch
    ):
        attempt_file.unlink()
        with pytest.raises(AirbyteTracedException):
            build(token_refresh_endpoint=service.token_url)

    @pytest.mark.parametrize("field", ["client_id", "client_secret", "refresh_token"])
    def test_python_connectors_are_covered(self, service, field):
        login = {"client_id": "id", "client_secret": "secret", "refresh_token": "refresh"}
        login[field] = MANAGED_CREDENTIAL_PLACEHOLDER
        self.assert_refused(Oauth2Authenticator(service.token_url, **login), service)

    def test_a_placeholder_in_a_header_is_refused(self, service):
        authenticator = Oauth2Authenticator(
            service.token_url,
            "id",
            "secret",
            "refresh",
            refresh_request_headers={"X-Secret": f"key {MANAGED_CREDENTIAL_PLACEHOLDER}"},
        )
        self.assert_refused(authenticator, service)

    @pytest.mark.parametrize("convert", [str, str.encode, lambda text: [("form", text)]])
    def test_a_body_can_be_text_or_bytes(self, service, convert):
        authenticator = BodyAuthenticator(service.token_url, "id", "secret", "refresh")
        authenticator.body = convert(f"grant=x&refresh_token={MANAGED_CREDENTIAL_PLACEHOLDER}")
        self.assert_refused(authenticator, service)

        authenticator.body = convert("grant=x&refresh_token=real")
        assert authenticator.get_access_token() == "token-1"
        assert "real" in service.requests[0].body

    def test_real_secrets_still_reach_the_provider(self, service):
        authenticator = Oauth2Authenticator(service.token_url, "id", "secret", "refresh")
        assert authenticator.get_access_token() == "token-1"

    @staticmethod
    def assert_refused(authenticator, service):
        with pytest.raises(AirbyteTracedException, match="uses a managed account") as error:
            authenticator.get_auth_header()
        assert error.value.failure_type == FailureType.config_error
        assert service.requests == []


class TestCertificates:
    @pytest.fixture
    def secure_service(self, tmp_path):
        """An HTTPS server for `localhost` whose certificate only `ca.pem` vouches for."""
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256())
        )
        ca_file, key_file = tmp_path / "ca.pem", tmp_path / "key.pem"
        ca_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(ca_file, key_file)
        service = AccountService(context)
        service.answer(token())
        yield SimpleNamespace(service=service, ca_file=str(ca_file))
        service.close()

    @pytest.mark.parametrize("trusted", [True, False])
    def test_only_a_trusted_certificate_is_accepted(
        self, secure_service, attempt_file, clock, trusted
    ):
        changes = {"ca_file": secure_service.ca_file} if trusted else {}
        document = attempt_document(secure_service.service.token_url, allow_http=False, **changes)
        attempt_file.write_text(json.dumps(document))
        authenticator = ManagedOauth2Authenticator(ManagedCredentials.from_environment())
        if trusted:
            assert authenticator.get_access_token() == "token-1"
        else:
            error = assert_failure(authenticator, FailureType.transient_error)
            assert "SSLError" in error.internal_message
            assert secure_service.service.requests == []

    def test_a_missing_ca_file_is_a_platform_error(self, secure_service, attempt_file, clock):
        document = attempt_document(
            secure_service.service.token_url, allow_http=False, ca_file=secure_service.ca_file
        )
        attempt_file.write_text(json.dumps(document))
        authenticator = ManagedOauth2Authenticator(ManagedCredentials.from_environment())
        Path(secure_service.ca_file).unlink()
        error = assert_failure(authenticator, FailureType.system_error)
        assert error.internal_message.endswith(": OSError")
        assert secure_service.ca_file not in error.as_airbyte_message().trace.error.stack_trace
        assert secure_service.service.requests == [] and clock.waits == []


def assert_failure(authenticator, failure_type=None):
    with pytest.raises(AirbyteTracedException) as error:
        authenticator.get_access_token()
    assert failure_type in (None, error.value.failure_type)
    return error.value


@pytest.mark.parametrize("operation", ["CHECK", "DISCOVER", "READ"])
def test_managed_sdm_uses_exact_manifest_and_operation(
    service, provider, attempt_file, tmp_path, monkeypatch, operation
):
    import hashlib

    from airbyte_cdk.cli.source_declarative_manifest import _run
    from airbyte_cdk.models import ConfiguredAirbyteCatalogSerializer

    manifest = {
        "version": "7.0.0",
        "type": "DeclarativeSource",
        "check": {"type": "CheckStream", "stream_names": ["records"]},
        "streams": [
            {
                "type": "DeclarativeStream",
                "name": "records",
                "schema_loader": {
                    "type": "InlineSchemaLoader",
                    "schema": {"type": "object", "properties": {"id": {"type": "integer"}}},
                },
                "retriever": {
                    "type": "SimpleRetriever",
                    "requester": {
                        "type": "HttpRequester",
                        "url_base": service.url,
                        "path": "/records",
                        "authenticator": {
                            "type": "SessionTokenAuthenticator",
                            "login_requester": {
                                "type": "HttpRequester",
                                "url_base": provider.url,
                                "path": "/login",
                                "http_method": "POST",
                            },
                            "session_token_path": ["access_token"],
                            "request_authentication": {"type": "Bearer"},
                        },
                    },
                    "record_selector": {
                        "type": "RecordSelector",
                        "extractor": {"type": "DpathExtractor", "field_path": ["items"]},
                    },
                },
            }
        ],
        "spec": {"type": "Spec", "connection_specification": {"type": "object"}},
    }
    path = tmp_path / "manifest.yaml"
    path.write_text(json.dumps(manifest))
    monkeypatch.setattr(_run, "LOCAL_MANIFEST_PATH", path)
    monkeypatch.setattr(_run, "installed_version", lambda _: "7.53.0+fixture")
    doc = attempt_document(service.token_url)
    doc["scope"].update(
        operation=operation, manifest_sha256=hashlib.sha256(path.read_bytes()).hexdigest()
    )
    doc["scope"]["authenticators"]["/streams/0/retriever/requester/authenticator"] = (
        "SessionTokenAuthenticator"
    )
    attempt_file.write_text(json.dumps(doc))
    config_path = tmp_path / "config.json"
    config_path.write_text("{}")
    args = [operation.lower(), "--config", str(config_path)]
    catalog = (
        CatalogBuilder().with_stream(ConfiguredAirbyteStreamBuilder().with_name("records")).build()
    )
    if operation == "READ":
        catalog_path = tmp_path / "catalog.json"
        catalog_path.write_text(json.dumps(ConfiguredAirbyteCatalogSerializer.dump(catalog)))
        args += ["--catalog", str(catalog_path)]
    source = _run._get_managed_source(args, ManagedCredentials.from_environment())
    service.accepted = {"Bearer token-1"}
    logger = logging.getLogger("managed-fixture")
    if operation == "CHECK":
        assert source.check(logger, {}).status.value == "SUCCEEDED"
    elif operation == "DISCOVER":
        assert [stream.name for stream in source.discover(logger, {}).streams] == ["records"]
        assert service.requests == []
    else:
        output = read(source, {}, catalog)
        assert not output.errors
        assert [record.record.data for record in output.records] == [{"id": 1}]
    assert not provider.requests
    path.write_text("{}")
    with pytest.raises(AirbyteTracedException):
        _run._get_managed_source(args, ManagedCredentials.from_environment())


def test_spec_never_opens_managed_descriptor(attempt_file, monkeypatch):
    from airbyte_cdk.cli.source_declarative_manifest import _run

    attempt_file.write_text("invalid")
    called = []
    monkeypatch.setattr(_run, "_is_local_manifest_command", lambda args: True)
    monkeypatch.setattr(_run, "handle_local_manifest_command", lambda args: called.append(args))
    _run.handle_command(["spec"])
    assert called == [["spec"]]


def test_managed_placeholder_without_trusted_operation_is_refused():
    with pytest.raises(AirbyteTracedException):
        ConcurrentDeclarativeSource(
            catalog=None,
            state=None,
            config={"credentials": {"token": MANAGED_CREDENTIAL_PLACEHOLDER}},
            source_config={"version": "7.0.0", "type": "DeclarativeSource", "streams": []},
        )


def _managed_requester(
    attempt_file, service, url, kind, *, use_cache=False, path=None, url_base=None
):
    from airbyte_cdk.sources.declarative.models.declarative_component_schema import HttpRequester

    key = {"type": "RequestOption", "inject_into": "header", "field_name": "x-access-token"}
    auth = {
        "oauth": {"type": "OAuthAuthenticator", "refresh_token": "{{ config['token'] }}"},
        "bearer": {"type": "BearerAuthenticator", "api_token": "{{ config['token'] }}"},
        "api-key": {
            "type": "ApiKeyAuthenticator",
            "api_token": "Key {{ config['token'] }}",
            "inject_into": key,
        },
        "session": {
            "type": "SessionTokenAuthenticator",
            "session_token_path": ["access_token"],
            "login_requester": {
                "type": "HttpRequester",
                "url": service.url + "/never-login",
                "http_method": "POST",
            },
            "request_authentication": {
                "type": "ApiKey",
                "api_token": "Token {{ session_token }}",
                "inject_into": key,
            },
        },
    }[kind]
    doc = json.loads(attempt_file.read_text())
    doc["scope"]["authenticators"]["/streams/0/retriever/requester/authenticator"] = auth["type"]
    attempt_file.write_text(json.dumps(doc))
    requester = {
        "type": "HttpRequester",
        "authenticator": auth,
        "http_method": "GET",
        "use_cache": use_cache,
    }
    if url is not None:
        requester["url"] = url
    if url_base is not None:
        requester["url_base"] = url_base
    if path is not None:
        requester["path"] = path
    factory = ModelToComponentFactory()
    factory.install_managed_authentication(
        ManagedAuthPolicy(
            ManagedCredentials.from_environment(),
            {"streams": [{"retriever": {"requester": requester}}]},
        )
    )
    return factory.create_component(
        HttpRequester, requester, {"token": MANAGED_CREDENTIAL_PLACEHOLDER}, name="managed-review"
    )


_MANAGED_KINDS = [
    ("oauth", "Bearer "),
    ("bearer", "Bearer "),
    ("api-key", "Key "),
    ("session", "Token "),
]


@pytest.mark.parametrize("kind,prefix", _MANAGED_KINDS)
def test_debug_logs_of_requests_and_renewals_hold_no_secret(
    attempt_file, service, kind, prefix, caplog, monkeypatch
):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="airbyte")
    # As in a job, format each record when it is logged, with the secrets known at that time.
    caplog.handler.setFormatter(AirbyteLogFormatter())
    service.answer(token("token-1"), (503, {}), token("token-2"))
    service.accepted = {f"{prefix}token-2"}
    requester = _managed_requester(attempt_file, service, service.url + API_PATH, kind)
    assert requester.send_request().status_code == 200
    assert service.api_requests == [f"{prefix}token-1", f"{prefix}token-2"]
    assert "Making outbound API request" in caplog.text
    assert "Managed access token request failed" in caplog.text
    assert not any(secret in caplog.text for secret in (SECRET, "token-1", "token-2"))


@pytest.mark.parametrize("kind,prefix", _MANAGED_KINDS)
@pytest.mark.parametrize("cross_origin", [True, False])
def test_managed_redirect_origin(attempt_file, service, provider, kind, prefix, cross_origin):
    # The first endpoint redirects to either itself or another local server.
    # Both redirect and destination are synthetic; no external provider is used.
    seen = []

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization") or self.headers.get("x-access-token"))
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", provider.url + API_PATH if cross_origin else "/target")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        requester = _managed_requester(
            attempt_file, service, f"http://127.0.0.1:{server.server_port}/redirect", kind
        )
        if cross_origin:
            with pytest.raises(AirbyteTracedException, match="different origin"):
                requester.send_request()
            assert seen == [prefix + "token-1"]
            assert not provider.api_requests
        else:
            assert requester.send_request().status_code == 200
            assert seen == [prefix + "token-1"] * 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("kind,prefix", _MANAGED_KINDS)
def test_managed_cache_does_not_persist_credentials(
    attempt_file, service, tmp_path, monkeypatch, kind, prefix
):
    monkeypatch.setenv("REQUEST_CACHE_PATH", str(tmp_path))
    requester = _managed_requester(
        attempt_file, service, service.url + API_PATH, kind, use_cache=True
    )
    service.accepted = {prefix + "token-1"}
    assert requester.send_request().status_code == 200
    assert requester.send_request().status_code == 200
    assert service.api_requests == [prefix + "token-1"] * 2
    assert not list(tmp_path.glob("*.sqlite*"))
    assert not list(tmp_path.glob("*.db*"))


@pytest.mark.parametrize("kind,prefix", _MANAGED_KINDS)
@pytest.mark.parametrize("lease_expired", [True, False])
def test_managed_credential_revalidated_after_rate_wait(
    attempt_file, service, kind, prefix, lease_expired
):
    with freeze_time("2026-12-26T12:00:00Z") as fake_clock:
        doc = json.loads(attempt_file.read_text())
        doc["oauth"]["expires_at"] = (
            "2026-12-26T12:01:00Z" if lease_expired else "2026-12-26T12:10:00Z"
        )
        attempt_file.write_text(json.dumps(doc))
        requester = _managed_requester(attempt_file, service, service.url + API_PATH, kind)
        service.answer(token("token-1", expires_in=30), token("token-2", expires_in=60))
        service.accepted = {prefix + "token-2"}

        class Budget:
            def acquire_call(self, request, block=True, timeout=None):
                assert timeout is not None and timeout > 0
                fake_clock.tick(delta=timedelta(seconds=61 if lease_expired else 31))

            def update_from_response(self, request, response):
                pass

        requester._http_client._session._api_budget = Budget()
        if lease_expired:
            with pytest.raises(AirbyteTracedException):
                requester.send_request()
            assert not service.api_requests
            assert len(service.requests) == 1
        else:
            assert requester.send_request().status_code == 200
            assert service.api_requests == [prefix + "token-2"]
            assert len(service.requests) == 2


def test_managed_absolute_pagination_cannot_change_origin(attempt_file, service, provider):
    requester = _managed_requester(
        attempt_file, service, None, "api-key", url_base=service.url, path="/first"
    )
    with pytest.raises(AirbyteTracedException, match="different HTTP origin"):
        requester.send_request(path=provider.url + API_PATH)
    assert not service.requests
    assert not provider.api_requests


@pytest.mark.parametrize("path", ["{url}/api?page=2", "/api?page=2"])
def test_managed_same_origin_pagination_is_allowed(attempt_file, service, path):
    requester = _managed_requester(
        attempt_file, service, None, "oauth", url_base=service.url, path="/first"
    )
    service.accepted = {"Bearer token-1"}
    assert requester.send_request(path=path.format(url=service.url)).status_code == 200


@pytest.mark.parametrize(
    "url, same",
    [
        ("https://api.example.com:443/next", True),
        ("HTTPS://API.EXAMPLE.COM/next", True),
        ("http://api.example.com/next", False),
        ("https://api.example.com:8443/next", False),
        ("https://api.example.com.evil.test/next", False),
        ("https://api.example.com@evil.test/next", False),
        ("https://evil.test\\@api.example.com/next", False),
        ("//evil.test/next", False),
    ],
)
def test_managed_pagination_origin_is_compared_exactly(attempt_file, service, url, same):
    requester = _managed_requester(
        attempt_file, service, None, "oauth", url_base="https://api.example.com/v1", path="/first"
    )
    if same:
        assert requester._get_url(path=url)
    else:
        # The path is what a response could supply as the next page.
        with pytest.raises(AirbyteTracedException, match="different HTTP origin"):
            requester._get_url(path=url)


def test_unmanaged_requests_may_change_origin(service, provider):
    from airbyte_cdk.sources.declarative.models.declarative_component_schema import HttpRequester

    requester = ModelToComponentFactory().create_component(
        HttpRequester,
        {
            "type": "HttpRequester",
            "url_base": service.url,
            "path": "/first",
            "authenticator": {"type": "BearerAuthenticator", "api_token": "own-token"},
        },
        {},
        name="unmanaged",
    )
    provider.accepted = {"Bearer own-token"}
    assert requester.send_request(path=provider.url + API_PATH).status_code == 200
    assert provider.api_requests == ["Bearer own-token"]


def test_an_authenticator_without_a_managed_login_is_never_treated_as_managed(service):
    """Structural checks match any object that answers to every name, such as a mock."""
    from unittest.mock import MagicMock

    from requests.auth import AuthBase

    class Delegating(AuthBase):
        def __init__(self, target):
            self.target = target

        def __getattr__(self, name):
            return getattr(self.target, name)

        def __call__(self, request):
            request.headers["Authorization"] = "Bearer own-token"
            return request

    service.accepted = {"Bearer own-token"}
    for authenticator in (Delegating(MagicMock()), MagicMock(spec=ManagedOauth2Authenticator)):
        is_managed = isinstance(authenticator, ManagedRequestAuthenticator)
        assert is_managed == (type(authenticator) is not Delegating)
    client = HttpClient(
        name="stream",
        logger=logging.getLogger("airbyte"),
        authenticator=Delegating(MagicMock()),
        use_cache=True,
    )
    assert client._use_cache
    response = client.send_request("GET", service.url + API_PATH, request_kwargs={})[1]
    assert response.status_code == 200


class TickingBudget:
    """A rate limit that makes every request wait for `seconds` on the frozen clock."""

    def __init__(self, clock, seconds):
        self.clock, self.seconds = clock, seconds

    def acquire_call(self, request, block=True, timeout=None):
        assert timeout is not None and timeout > 0
        self.clock.tick(delta=timedelta(seconds=self.seconds))

    def update_from_response(self, request, response):
        pass


def test_a_retry_that_waits_past_the_new_tokens_lifetime_renews_again(
    attempt_file, service, monkeypatch
):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    with freeze_time("2026-12-26T12:00:00Z") as clock:
        requester = _managed_requester(attempt_file, service, service.url + API_PATH, "oauth")
        requester._http_client._session._api_budget = TickingBudget(clock, 31)
        service.answer(
            token("token-1", expires_in=60),
            token("token-2", expires_in=30),
            token("token-3", expires_in=60),
        )
        service.accepted = {"Bearer token-3"}
        assert requester.send_request().status_code == 200
    assert service.api_requests == ["Bearer token-1", "Bearer token-3"]
    assert len(service.requests) == 3


def test_a_token_rejected_after_a_redirect_is_the_one_replaced(attempt_file, service, monkeypatch):
    """The token can change between the first request and the redirect target."""
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            sent = self.headers.get("Authorization")
            seen.append((self.path, sent))
            if self.path == "/first":
                self.send_response(302)
                self.send_header("Location", "/target")
            else:
                self.send_response(200 if sent == "Bearer token-3" else 401)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with freeze_time("2026-12-26T12:00:00Z") as clock:
            requester = _managed_requester(
                attempt_file, service, f"http://127.0.0.1:{server.server_port}/first", "oauth"
            )
            requester._http_client._session._api_budget = TickingBudget(clock, 31)
            service.answer(
                token("token-1", expires_in=40),
                token("token-2", expires_in=600),
                token("token-3", expires_in=600),
            )
            assert requester.send_request().status_code == 200
    finally:
        server.shutdown()
        server.server_close()
    assert seen == [
        ("/first", "Bearer token-1"),
        ("/target", "Bearer token-2"),
        ("/first", "Bearer token-3"),
        ("/target", "Bearer token-3"),
    ]


def test_concurrent_streams_renew_once_after_a_shared_rate_wait(attempt_file, service):
    """Real clock: every stream is admitted after the token that signed its request expired."""
    service.answer(token("token-1", expires_in=1), token("token-2", expires_in=600))
    service.accepted = {"Bearer token-2"}
    requesters = [
        _managed_requester(attempt_file, service, service.url + API_PATH, "oauth") for _ in range(8)
    ]
    admitted = threading.Barrier(len(requesters))

    class Budget:
        def acquire_call(self, request, block=True, timeout=None):
            assert request.headers["Authorization"] == "Bearer token-1"
            admitted.wait(10)
            time.sleep(1.2)

        def update_from_response(self, request, response):
            pass

    for requester in requesters:
        requester._http_client._session._api_budget = Budget()
    with ThreadPoolExecutor(len(requesters)) as pool:
        responses = list(pool.map(lambda requester: requester.send_request(), requesters))
    assert [response.status_code for response in responses] == [200] * len(requesters)
    assert service.api_requests == ["Bearer token-2"] * len(requesters)
    assert len(service.requests) == 2


@pytest.mark.parametrize("lease_seconds, waits", [(60, False), (7200, True)])
def test_a_retry_never_waits_past_the_end_of_access(
    attempt_file, service, monkeypatch, lease_seconds, waits
):
    slept = []
    monkeypatch.setattr("time.sleep", slept.append)
    doc = json.loads(attempt_file.read_text())
    doc["oauth"]["expires_at"] = (ab_datetime_now() + timedelta(seconds=lease_seconds)).isoformat()
    attempt_file.write_text(json.dumps(doc))

    class Hourly:
        def backoff_time(self, response_or_exception, attempt_count):
            return 3600

    logger = logging.getLogger("airbyte")
    client = HttpClient(
        name="stream",
        logger=logger,
        authenticator=ManagedOauth2Authenticator(ManagedCredentials.from_environment()),
        error_handler=HttpStatusErrorHandler(
            logger,
            error_mapping={
                401: ErrorResolution(ResponseAction.RETRY, FailureType.transient_error, "busy")
            },
            max_retries=1,
        ),
        backoff_strategy=Hourly(),
    )
    with pytest.raises(AirbyteTracedException) as error:
        client.send_request("GET", service.url + API_PATH, request_kwargs={})
    assert error.value.failure_type == FailureType.transient_error
    access_ends = "access to the connected account will end before the next retry"
    assert (access_ends in error.value.message) is not waits
    assert [seconds for seconds in slept if seconds] == ([3601] if waits else [])
    assert len(service.api_requests) == (2 if waits else 1)


@pytest.mark.parametrize(
    "problem, failure_type, reason",
    [
        ("invalid file", "system_error", "'token_url' is missing or is not text"),
        ("ended", "transient_error", "The managed credentials expire at 2020-01-01"),
        ("operation", "config_error", "scope does not match the connector command"),
        ("another version", "config_error", "installed CDK version differs"),
    ],
)
def test_managed_startup_failures_say_who_can_fix_them(
    attempt_file, monkeypatch, capsys, problem, failure_type, reason
):
    from airbyte_cdk.cli.source_declarative_manifest import _run

    doc = json.loads(attempt_file.read_text())
    if problem == "invalid file":
        del doc["oauth"]["token_url"]
    elif problem == "ended":
        doc["oauth"]["expires_at"] = "2020-01-01T00:00:00Z"
    elif problem == "another version":
        doc["scope"]["runtime_version"] = "7.0.1"
    args = ["discover" if problem == "operation" else "read", "--config", "c", "--catalog", "c"]
    attempt_file.write_text(json.dumps(doc))
    error, output = _failed_start(_run, args, capsys)
    assert error["failure_type"] == failure_type
    assert reason in error["internal_message"]
    assert SECRET not in output


@pytest.mark.parametrize(
    "failure, message",
    [
        (AirbyteTracedException(message="For users.", internal_message=SECRET), "For users."),
        (ValueError(SECRET), "Managed connector initialization failed."),
    ],
    ids=["traced", "other"],
)
def test_other_startup_failures_do_not_report_their_details(
    attempt_file, monkeypatch, capsys, failure, message
):
    from airbyte_cdk.cli.source_declarative_manifest import _run

    def fail(*args):
        raise failure

    monkeypatch.setattr(_run, "_get_managed_source", fail)
    error, output = _failed_start(_run, ["read"], capsys)
    assert error["message"] == message and not error.get("internal_message")
    assert SECRET not in output


def _failed_start(run, args, capsys):
    with pytest.raises(SystemExit) as stopped:
        run.handle_command(args)
    assert stopped.value.code == 1
    output = capsys.readouterr().out
    return json.loads(output.strip().splitlines()[-1])["trace"]["error"], output


@pytest.mark.parametrize("rule", ["config_migrations", "transformations"])
def test_manifests_that_rewrite_the_config_are_refused(attempt_file, rule):
    """The rules are nested in the spec, as in the published Gmail manifest."""
    login = {"type": "OAuthAuthenticator", "refresh_token": "{{ config['refresh_token'] }}"}
    manifest = {
        "streams": [
            {"retriever": {"requester": {"type": "HttpRequester", "authenticator": login}}}
        ],
        "spec": {
            "type": "Spec",
            "config_normalization_rules": {"type": "ConfigNormalizationRules", rule: [{}]},
        },
    }
    with pytest.raises(AirbyteTracedException) as error:
        ManagedAuthPolicy(ManagedCredentials.from_environment(), manifest)
    assert "Config migrations" in error.value.internal_message
    manifest["spec"]["config_normalization_rules"][rule] = []
    ManagedAuthPolicy(ManagedCredentials.from_environment(), manifest)


GMAIL_MANIFEST = Path(__file__).parent / "fixtures" / "source-gmail-1.0.2-manifest.yaml"
GMAIL_MANIFEST_SHA256 = "8df73145a5c1b0c6f1995fdabdc3a595cb90a849ecf82a5dd80ed46e0a716ef0"


@pytest.mark.parametrize("operation", ["CHECK", "DISCOVER", "READ"])
def test_gmail_1_0_2_explicit_client_uses_the_shared_runtime(
    operation, attempt_file, service, tmp_path, monkeypatch, requests_mock
):
    import hashlib

    from airbyte_cdk.cli.source_declarative_manifest import _run
    from airbyte_cdk.models import ConfiguredAirbyteCatalogSerializer

    assert hashlib.sha256(GMAIL_MANIFEST.read_bytes()).hexdigest() == GMAIL_MANIFEST_SHA256
    monkeypatch.setattr(_run, "LOCAL_MANIFEST_PATH", GMAIL_MANIFEST)
    monkeypatch.setattr(_run, "installed_version", lambda _: "7.53.0+fixture")
    config = {
        "credentials": {
            "auth_type": "Client",
            "client_id": "synthetic-client",
            "client_secret": MANAGED_CREDENTIAL_PLACEHOLDER,
            "client_refresh_token": MANAGED_CREDENTIAL_PLACEHOLDER,
        },
        "start_date": "2026-12-01T00:00:00Z",
        "include_spam_and_trash": False,
    }
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config))
    doc = attempt_document(service.token_url)
    doc["scope"].update(
        operation=operation,
        manifest_sha256=GMAIL_MANIFEST_SHA256,
        authenticators={
            f"/streams/{i}/retriever/requester/authenticator/authenticators/Client": "OAuthAuthenticator"
            for i in range(8)
        }
        | {
            f"/streams/{i}/retriever/partition_router/parent_stream_configs/0/stream/retriever/requester/authenticator/authenticators/Client": "OAuthAuthenticator"
            for i in (3, 5, 7)
        },
    )
    attempt_file.write_text(json.dumps(doc))
    catalog = (
        CatalogBuilder().with_stream(ConfiguredAirbyteStreamBuilder().with_name("messages")).build()
    )
    args = [operation.lower(), "--config", str(config_path)]
    if operation == "READ":
        catalog_path = tmp_path / "catalog.json"
        catalog_path.write_text(json.dumps(ConfiguredAirbyteCatalogSerializer.dump(catalog)))
        args += ["--catalog", str(catalog_path)]

    requests_mock.post(service.token_url, real_http=True)
    profile = {"emailAddress": "fixture@example.invalid", "messagesTotal": 7}
    provider = requests_mock.get(
        "https://gmail.googleapis.com/gmail/v1/users/me/profile",
        request_headers={"Authorization": "Bearer token-1"},
        json=profile,
    )
    if operation == "READ":
        service.answer(token("token-1"), token("token-2"))
        messages_url = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
        expired = requests_mock.get(
            messages_url,
            request_headers={"Authorization": "Bearer token-1"},
            status_code=401,
        )
        first = requests_mock.get(
            f"{messages_url}?maxResults=500",
            request_headers={"Authorization": "Bearer token-2"},
            json={"messages": [{"id": "id-1"}], "nextPageToken": "page-2"},
        )
        second = requests_mock.get(
            f"{messages_url}?pageToken=page-2&maxResults=500",
            request_headers={"Authorization": "Bearer token-2"},
            json={"messages": [{"id": "id-2"}]},
        )
    source = _run._get_managed_source(args, ManagedCredentials.from_environment())
    logger = logging.getLogger("gmail-1.0.2-fixture")
    if operation == "CHECK":
        assert source.check(logger, config).status.value == "SUCCEEDED"
    elif operation == "DISCOVER":
        assert {s.name for s in source.discover(logger, config).streams} == {
            "profile",
            "drafts",
            "labels",
            "labels_details",
            "messages",
            "messages_details",
            "threads",
            "threads_details",
        }
    else:
        output = read(source, config, catalog)
        assert not output.errors
        assert [record.record.data for record in output.records] == [{"id": "id-1"}, {"id": "id-2"}]
        assert expired.call_count == first.call_count == second.call_count == 1

    budget = source._constructor._api_budget
    assert budget._policies[0]._bucket.rates[0].limit == 15000
    assert source._concurrent_source._initial_number_partitions_to_generate == 2
    assert provider.call_count == (1 if operation == "CHECK" else 0)
    assert len(service.requests) == {"DISCOVER": 0, "CHECK": 1, "READ": 2}[operation]
    assert len(requests_mock.request_history) == {"DISCOVER": 0, "CHECK": 2, "READ": 5}[operation]
    assert json.loads(config_path.read_text()) == config


@pytest.fixture
def selected_oauth_requester(attempt_file, service, provider):
    login = {
        "type": "OAuthAuthenticator",
        "token_refresh_endpoint": provider.token_url,
        "client_id": "{{ config['client_id'] }}",
        "client_secret": "{{ config['client_secret'] }}",
        "refresh_token": "{{ config['refresh_token'] }}",
    }
    selector = {
        "type": "SelectiveAuthenticator",
        "authenticator_selection_path": ["login", "type"],
        "authenticators": {"Client/Auth": login, "Native": login},
    }
    requester = {
        "type": "HttpRequester",
        "url": service.url + API_PATH,
        "authenticator": selector,
    }
    manifest = {"streams": [{"retriever": {"requester": requester}}]}
    approval = "/streams/0/retriever/requester/authenticator/authenticators/Client~1Auth"
    doc = json.loads(attempt_file.read_text())
    doc["scope"]["authenticators"] = {approval: "OAuthAuthenticator"}
    attempt_file.write_text(json.dumps(doc))
    return manifest, requester


def test_selector_skips_inactive_matching_authenticator(
    service, selected_oauth_requester, provider
):
    from airbyte_cdk.sources.declarative.models import HttpRequester as RequesterModel

    manifest, requester = selected_oauth_requester
    config = {**CONFIG, "login": {"type": "Client/Auth"}}
    factory = ModelToComponentFactory()
    factory.install_managed_authentication(
        ManagedAuthPolicy(ManagedCredentials.from_environment(), manifest, config)
    )
    actual = factory.create_component(RequesterModel, requester, config, name="approved-client")

    service.accepted = {"Bearer token-1"}
    assert actual.send_request().status_code == 200
    assert len(service.requests) == 1
    assert not provider.requests


@pytest.mark.parametrize("selection", ["Native", "typo", None])
def test_selector_rejects_unapproved_or_missing_selection(
    selected_oauth_requester, service, selection
):
    manifest, _ = selected_oauth_requester
    config = {"login": {"type": selection}} if selection else {}
    with pytest.raises(AirbyteTracedException):
        ManagedAuthPolicy(ManagedCredentials.from_environment(), manifest, config)
    assert not service.requests


def test_selector_rejects_dpath_ambiguity(selected_oauth_requester, service):
    manifest, requester = selected_oauth_requester
    requester["authenticator"]["authenticator_selection_path"] = ["*", "type"]
    config = {"first": {"type": "Client/Auth"}, "second": {"type": "Native"}}
    with pytest.raises(AirbyteTracedException, match="cannot use") as error:
        ManagedAuthPolicy(ManagedCredentials.from_environment(), manifest, config)
    assert "ambiguous" in error.value.internal_message
    assert not service.requests


def test_factory_rejects_drift_after_selector_policy_is_compiled(selected_oauth_requester, service):
    from airbyte_cdk.sources.declarative.models import HttpRequester as RequesterModel

    manifest, requester = selected_oauth_requester
    config = {"login": {"type": "Client/Auth"}}
    factory = ModelToComponentFactory()
    factory.install_managed_authentication(
        ManagedAuthPolicy(ManagedCredentials.from_environment(), manifest, config)
    )
    config["login"]["type"] = "Native"
    with pytest.raises(AirbyteTracedException, match="cannot use") as error:
        factory.create_component(RequesterModel, requester, config, name="approved-client")
    assert "differs" in error.value.internal_message
    assert not service.requests


def test_selector_rejects_identical_active_authenticator_at_unapproved_requester(
    selected_oauth_requester, service
):
    manifest, requester = selected_oauth_requester
    manifest["streams"].append(
        {"retriever": {"requester": {**requester, "url": service.url + "/other"}}}
    )
    with pytest.raises(AirbyteTracedException, match="cannot use") as error:
        ManagedAuthPolicy(
            ManagedCredentials.from_environment(), manifest, {"login": {"type": "Client/Auth"}}
        )
    assert "unapproved component" in error.value.internal_message
    assert not service.requests


def test_managed_config_migration_cannot_change_credential_relevant_json_types():
    from airbyte_cdk.sources.declarative.auth.managed_auth_policy import unchanged_managed_config
    from airbyte_cdk.sources.declarative.models import Spec as SpecModel

    config = {"credentials": {"use_alternate_endpoint": True}}
    spec = ModelToComponentFactory().create_component(
        SpecModel,
        {
            "type": "Spec",
            "connection_specification": {"type": "object"},
            "config_normalization_rules": {
                "type": "ConfigNormalizationRules",
                "config_migrations": [
                    {
                        "type": "ConfigMigration",
                        "transformations": [
                            {
                                "type": "ConfigAddFields",
                                "fields": [
                                    {
                                        "type": "AddedFieldDefinition",
                                        "path": ["credentials", "use_alternate_endpoint"],
                                        "value": 1,
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        },
        {},
    )
    with pytest.raises(AirbyteTracedException, match="cannot use"):
        unchanged_managed_config(spec, config)
    assert config["credentials"]["use_alternate_endpoint"] is True
