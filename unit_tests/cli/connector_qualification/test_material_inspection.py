#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from copy import deepcopy

import pytest
from requests import Session

from airbyte_cdk.cli.connector_qualification.artifacts import InspectionError
from airbyte_cdk.cli.connector_qualification.material_inspection import (
    MaterialOption,
    inspect_material_profile,
)
from airbyte_cdk.cli.connector_qualification.schema import AuthOption


def _target(template="bearer_token"):
    return MaterialOption.parse_obj(
        {
            "sourceImage": "airbyte/source-fixture:1.0.0",
            "sourceDigest": "sha256:" + "0" * 64,
            "definitionId": "477b0083-8272-4c89-a6a3-fb74b674aef2",
            "specSha256": "1" * 64,
            "manifestSha256": "2" * 64,
            "provider": "fixture",
            "selectors": {"/auth_type": "token"},
            "template": template,
        }
    )


def _manifest():
    return {
        "streams": [
            {
                "retriever": {
                    "requester": {
                        "type": "HttpRequester",
                        "url_base": "https://example.com/",
                        "path": "/v1/{{ config['account'] }}",
                        "authenticator": {
                            "type": "SelectiveAuthenticator",
                            "authenticator_selection_path": ["auth_type"],
                            "authenticators": {
                                "token": {
                                    "type": "BearerAuthenticator",
                                    "api_token": "{{ config['token'] }}",
                                },
                                "inactive": {"type": "NoAuth"},
                            },
                        },
                    }
                }
            }
        ]
    }


def _option():
    return AuthOption(
        selectors={"/auth_type": "token"},
        fields={"/auth_type": {"type": "string"}, "/token": {"type": "string"}},
        secrets=frozenset({"/token"}),
    )


def _inspect(manifest, template="bearer_token"):
    return inspect_material_profile(
        target=_target(template),
        option=_option(),
        manifest=manifest,
        allowed_hosts={"example.com"},
        account_kinds={"bearer_token", "api_key", "username_password"},
    )


def test_native_authorization_only_profile_pins_selected_branch():
    profile = _inspect(_manifest())
    assert profile.mode == "MATERIAL"
    assert profile.kind == "bearer_token"
    assert profile.secret_fields == {"/token": "value"}
    assert profile.constant_fields == {"/auth_type": "token"}
    assert Session().should_strip_auth("https://example.com/", "https://example.org/")
    assert Session().should_strip_auth("https://example.com/", "http://example.com/")


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"path": "{{ config['account'] }}"}, "material_request_path_unverified"),
        ({"url_base": "https://other.example.com/"}, "provider_origin_outside_release_allowlist"),
        ({"request_headers": {"Host": "other.example.com"}}, "material_request_headers_unverified"),
        (
            {"request_headers": {"{% if true %}Host{% endif %}": "other.example.com"}},
            "material_request_headers_unverified",
        ),
        (
            {"request_parameters": {"{{ config['token'] }}": "value"}},
            "material_secret_used_outside_authenticator",
        ),
        (
            {
                "request_body_json": {
                    "spec": {"definitions": {"authenticator": "{{ config['token'] }}"}}
                }
            },
            "material_secret_used_outside_authenticator",
        ),
        (
            {"request_parameters": {"a": "{{ config.get('token') }}"}},
            "material_secret_used_outside_authenticator",
        ),
        (
            {"request_parameters": {"a": "{{ config[parameters.key] }}"}},
            "material_config_access_unverified",
        ),
        (
            {"request_parameters": {"a": "{{ config.get('region', *config['defaults']) }}"}},
            "material_config_access_unverified",
        ),
    ],
)
def test_material_generation_rejects_mutable_destination_or_extra_secret_use(change, reason):
    manifest = deepcopy(_manifest())
    manifest["streams"][0]["retriever"]["requester"].update(change)
    with pytest.raises(InspectionError, match=reason):
        _inspect(manifest)


def test_custom_api_key_header_requires_existing_redirect_protection():
    manifest = _manifest()
    requester = manifest["streams"][0]["retriever"]["requester"]
    requester["authenticator"] = {
        "type": "ApiKeyAuthenticator",
        "api_token": "{{ config['token'] }}",
        "header": "X-API-Key",
    }
    with pytest.raises(InspectionError, match="material_custom_header_redirect_unverified"):
        _inspect(manifest, "api_key")
    requester["authenticator"]["header"] = "Authorization"
    assert _inspect(manifest, "api_key").kind == "api_key"


def test_response_pagination_that_replaces_path_stays_unsupported():
    manifest = _manifest()
    manifest["streams"][0]["retriever"]["paginator"] = {
        "type": "DefaultPaginator",
        "page_token_option": {"type": "RequestPath"},
    }
    with pytest.raises(InspectionError, match="material_request_surface_unverified"):
        _inspect(manifest)


@pytest.mark.parametrize(
    ("header", "expected_kind"),
    [("Host", None), ("Authorization", None), ("X-Page", "bearer_token")],
)
def test_paginator_may_inject_only_safe_headers(header, expected_kind):
    manifest = _manifest()
    manifest["streams"][0]["retriever"]["paginator"] = {
        "type": "DefaultPaginator",
        "page_token_option": {
            "type": "RequestOption",
            "inject_into": "header",
            "field_name": header,
        },
    }
    if expected_kind:
        assert _inspect(manifest).kind == expected_kind
    else:
        with pytest.raises(InspectionError, match="material_request_headers_unverified"):
            _inspect(manifest)
