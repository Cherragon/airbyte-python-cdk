#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

import json
from pathlib import Path

import pytest

from airbyte_cdk.cli.connector_qualification.profiles import (
    CredentialProfile,
    RuntimeRelease,
    candidate,
    canonical_sha256,
)

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "platform_digest_vectors.json").read_text()
)


def test_platform_profile_defaults_and_typed_approval_digest():
    for vector in VECTORS["profiles"]:
        profile = CredentialProfile.parse_obj(vector["profile"])
        assert canonical_sha256(profile.document()) == vector["sha256"]

    expected = VECTORS["candidate"]
    connector = expected["connector"]
    result = candidate(
        CredentialProfile.parse_obj(expected["profile"]),
        connector["sourceImage"],
        connector["sourceDigest"],
        connector["specSha256"],
        RuntimeRelease.parse_obj(expected["runtime"]),
        connector["manifestSha256"],
        connector["authenticators"],
        expected["selectors"],
    )
    assert result == expected
    assert canonical_sha256(result["connector"]) == VECTORS["typedConnectorSha256"]


def test_evidence_identity_tracks_release_runtime_profile_and_selected_option():
    source = VECTORS["candidate"]
    profile = CredentialProfile.parse_obj(source["profile"])
    runtime = RuntimeRelease.parse_obj(source["runtime"])
    connector = source["connector"]

    def build(profile=profile, runtime=runtime, digest=connector["sourceDigest"], paths=None):
        return candidate(
            profile,
            connector["sourceImage"],
            digest,
            connector["specSha256"],
            runtime,
            connector["manifestSha256"],
            connector["authenticators"] if paths is None else paths,
            source["selectors"],
        )["connector"]["approvalId"]

    assert (
        len(
            {
                build(),
                build(profile=profile.copy(update={"required_scopes": ["different-scope"]})),
                build(
                    runtime=runtime.copy(
                        update={
                            "release_id": "cdk-7.53.100-bbbbbbbbbbbb",
                            "digest": "sha256:" + "b" * 64,
                        }
                    )
                ),
                build(digest="sha256:" + "c" * 64),
                build(
                    paths={
                        p.replace("/Client", "/Another"): t
                        for p, t in connector["authenticators"].items()
                    }
                ),
            }
        )
        == 5
    )


def test_native_reuses_explicit_tunnel_policy_without_replacing_tls_behavior():
    from airbyte_cdk.cli.connector_qualification.inspection import profile_matches
    from airbyte_cdk.cli.connector_qualification.schema import schema_options

    def option(field, value, **extra):
        return {"properties": {field: {"const": value}, **extra}}

    profile = CredentialProfile.parse_obj(
        {
            "id": "native-static",
            "sourceDefinitionId": "10000000-0000-4000-8000-000000000001",
            "provider": "fixture",
            "kind": "username_password",
            "mode": "MATERIAL",
            "secretFields": {"/password": "password"},
            "allowedValues": {"/tunnel/mode": ["direct"]},
        }
    )
    private_string = {"type": "string", "airbyte_secret": True}
    options = schema_options(
        {
            "type": "object",
            "properties": {
                "password": private_string,
                "ssl_mode": {
                    "oneOf": [
                        option("mode", "require"),
                        option("mode", "verify", client_key=private_string),
                    ]
                },
                "tunnel": {
                    "oneOf": [
                        option("mode", "direct"),
                        option("mode", "ssh", ssh_key=private_string),
                    ]
                },
            },
        }
    )
    assert [entry.selectors for entry in options if profile_matches(profile, entry)] == [
        {"/ssl_mode/mode": "require", "/tunnel/mode": "direct"}
    ]


def test_only_literal_or_profile_pinned_direct_origins_qualify():
    from airbyte_cdk.cli.connector_qualification.artifacts import InspectionError
    from airbyte_cdk.cli.connector_qualification.inspection import managed_paths

    profile = CredentialProfile.parse_obj(
        {
            "id": "oauth-origin",
            "sourceDefinitionId": "10000000-0000-4000-8000-000000000001",
            "provider": "synthetic",
            "kind": "oauth",
            "mode": "RENEWABLE_TOKEN",
            "secretFields": {"/refresh_token": "value"},
        }
    )
    requester = {
        "type": "HttpRequester",
        "url": "https://api.example.invalid/{{ stream_slice.path }}",
        "authenticator": {
            "type": "OAuthAuthenticator",
            "refresh_token": "{{ config['refresh_token'] }}",
        },
    }
    manifest = {"version": "6.5.0", "streams": [{"retriever": {"requester": requester}}]}
    assert managed_paths(manifest, profile, "7.53.100", {"api.example.invalid"})

    requester["url"] = "{{ config.get('endpoint', 'https://api.example.invalid') }}"
    with pytest.raises(InspectionError, match="provider_origin_unpinned"):
        managed_paths(manifest, profile, "7.53.100", {"api.example.invalid"})

    requester["url"] = "{{ config['endpoint'] }}/v1/{{ stream_slice.path }}"
    pinned = profile.copy(update={"constant_fields": {"/endpoint": "https://api.example.invalid"}})
    assert managed_paths(manifest, pinned, "7.53.100", {"api.example.invalid"})
    with pytest.raises(InspectionError, match="provider_origin_unpinned"):
        managed_paths(manifest, profile, "7.53.100", {"api.example.invalid"})

    requester["url"] = "https://api.example.invalid{{ config['suffix'] }}"
    with pytest.raises(InspectionError, match="provider_origin_unpinned"):
        managed_paths(manifest, profile, "7.53.100", {"api.example.invalid"})
