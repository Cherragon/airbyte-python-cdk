#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

import gzip
import io
import json
import tarfile
import time
from pathlib import Path
from uuid import UUID

import pytest

from airbyte_cdk.cli.connector_qualification import artifacts, catalogue
from airbyte_cdk.cli.connector_qualification.artifacts import (
    MANIFEST_PATH,
    ContentCache,
    DockerImage,
    InspectionError,
    _layer_member,
    sha256,
)
from airbyte_cdk.cli.connector_qualification.catalogue import inspect_catalogue
from airbyte_cdk.cli.connector_qualification.profiles import CredentialProfile, RuntimeRelease

FIXTURES = Path(__file__).parent / "fixtures"
GMAIL_MANIFEST = (
    Path(__file__).parents[2] / "sources/declarative/auth/fixtures/source-gmail-1.0.2-manifest.yaml"
)
GMAIL_SPEC = json.loads((FIXTURES / "source-gmail-1.0.2-spec.json").read_text())
GMAIL_METADATA = b"""data:
  connectorType: source
  definitionId: f7833dac-fc18-4feb-a2a9-94b22001edc6
  dockerRepository: airbyte/source-gmail
  dockerImageTag: 1.0.2
  releaseDate: 2024-10-09
  connectorBuildOptions:
    baseImage: docker.io/airbyte/source-declarative-manifest:7.45.0
"""
VECTOR = json.loads((FIXTURES / "platform_digest_vectors.json").read_text())["candidate"]


@pytest.fixture
def registry(httpserver, monkeypatch):
    metadata = httpserver.url_for("/public")
    docker = httpserver.url_for("/v2")
    token = httpserver.url_for("/token")
    monkeypatch.setattr(artifacts, "METADATA_URL", metadata)
    monkeypatch.setattr(catalogue, "METADATA_URL", metadata)
    monkeypatch.setattr(artifacts, "DOCKER_URL", docker)
    monkeypatch.setattr(artifacts, "DOCKER_TOKEN_URL", token)
    httpserver.expect_request("/token").respond_with_json({"token": "anonymous-pull-scope"})
    return httpserver


def _oci_layer(members):
    archive = io.BytesIO()
    with tarfile.open(mode="w", fileobj=archive) as layer:
        for name, data in members.items():
            entry = tarfile.TarInfo(name)
            if data is None:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "/somewhere-else"
                layer.addfile(entry)
            else:
                entry.size = len(data)
                layer.addfile(entry, io.BytesIO(data))
    return gzip.compress(archive.getvalue(), mtime=0)


def _image_blob(httpserver, repository, tag, layer):
    digest = f"sha256:{sha256(layer)}"
    document = {
        "schemaVersion": 2,
        "layers": [{"digest": digest, "size": len(layer)}],
    }
    raw = json.dumps(document).encode()
    image_digest = f"sha256:{sha256(raw)}"
    httpserver.expect_request(f"/v2/{repository}/manifests/{tag}", method="HEAD").respond_with_data(
        headers={"Docker-Content-Digest": image_digest},
        content_type="application/vnd.oci.image.manifest.v1+json",
    )
    httpserver.expect_request(
        f"/v2/{repository}/manifests/{image_digest}", method="GET"
    ).respond_with_data(raw)
    httpserver.expect_request(f"/v2/{repository}/blobs/{digest}").respond_with_data(layer)
    return f"sha256:{sha256(raw)}"


def test_gmail_candidates_match_exact_artifacts_and_report_service_auth(registry, tmp_path):
    repository = "airbyte/source-gmail"
    tag = "1.0.2"
    manifest = GMAIL_MANIFEST.read_bytes()
    registry.expect_request(f"/public/{repository}/{tag}/metadata.yaml").respond_with_data(
        GMAIL_METADATA
    )
    registry.expect_request(f"/public/{repository}/{tag}/manifest.yaml").respond_with_data(manifest)
    digest = _image_blob(registry, repository, tag, _oci_layer({MANIFEST_PATH: manifest}))
    entry = {
        "dockerRepository": repository,
        "dockerImageTag": tag,
        "sourceDefinitionId": VECTOR["connector"]["definitionId"],
        "language": "manifest-only",
        "allowedHosts": {"hosts": ["gmail.googleapis.com"]},
        "spec": GMAIL_SPEC,
    }
    request = {
        "catalogue": {"sources": [entry]},
        "profiles": [CredentialProfile.parse_obj(VECTOR["profile"])],
        "runtime": RuntimeRelease.parse_obj(VECTOR["runtime"]),
        "cache": tmp_path,
    }
    first = inspect_catalogue(**request)
    second = inspect_catalogue(**request, previous=first)
    assert second.pop("changes") == {"missing": [], "requalify": []}
    assert first == second
    (release,) = first["releases"]
    assert release["manifestEvidence"] == "oci_digest"
    assert release["metadataSha256"] == sha256(GMAIL_METADATA)
    assert release["baseCdkVersion"] == "7.45.0"
    assert release["manifestCdkVersion"] == "5.11.1"
    assert release["issues"] == []
    assert {
        option["selectors"]["/credentials/auth_type"]: (option["classification"], option["status"])
        for option in release["options"]
    } == {
        "Client": ("oauth", "candidate"),
        "Service": ("service_account_json_string", "unsupported"),
    }
    (result,) = first["candidates"]
    assert result["evidence"] == "inspected"
    assert result["status"] == "candidate"
    assert result["selectors"] == {"/credentials/auth_type": "Client"}
    assert result["connector"]["sourceDigest"] == digest
    for key in ("manifestSha256", "specSha256", "authenticators", "profileSha256"):
        assert result["connector"][key] == VECTOR["connector"][key]
    assert sum("/blobs/" in net_request.path for net_request, _ in registry.log) == 1

    pinned_mismatch = inspect_catalogue(**request, pins=[f"{repository}:{tag}@sha256:" + "f" * 64])
    assert pinned_mismatch["candidates"] == []
    assert "pinned_release_digest_mismatch" in pinned_mismatch["releases"][0]["issues"]


def test_unpinned_origin_has_no_managed_candidate(registry):
    from airbyte_cdk.cli.connector_qualification.artifacts import read_yaml

    repository = "airbyte/source-gmail"
    document = read_yaml(GMAIL_MANIFEST.read_bytes())
    document["definitions"]["base_requester"]["url_base"] = (
        "{{ config.get('endpoint', 'https://gmail.googleapis.com/gmail/v1/users/me/') }}"
    )
    manifest = json.dumps(document).encode()
    registry.expect_request(f"/public/{repository}/1.0.2/metadata.yaml").respond_with_data(
        GMAIL_METADATA
    )
    registry.expect_request(f"/public/{repository}/1.0.2/manifest.yaml").respond_with_data(manifest)
    _image_blob(registry, repository, "1.0.2", _oci_layer({MANIFEST_PATH: manifest}))
    entry = {
        "dockerRepository": repository,
        "dockerImageTag": "1.0.2",
        "sourceDefinitionId": VECTOR["connector"]["definitionId"],
        "language": "manifest-only",
        "allowedHosts": {"hosts": ["gmail.googleapis.com"]},
        "spec": GMAIL_SPEC,
    }
    result = inspect_catalogue(
        catalogue={"sources": [entry]},
        profiles=[CredentialProfile.parse_obj(VECTOR["profile"])],
        runtime=RuntimeRelease.parse_obj(VECTOR["runtime"]),
    )
    (release,) = result["releases"]
    assert release["manifestEvidence"] == "oci_digest"
    assert release["options"][0]["unsupported"] == ["provider_origin_unpinned"]
    assert result["candidates"] == []
    assert [
        request.method for request, _ in registry.log if request.path.endswith("/manifests/1.0.2")
    ] == ["HEAD"]


def test_unprofiled_oauth_connector_uses_explicit_account_capability(registry, tmp_path):
    from airbyte_cdk.cli.connector_qualification.artifacts import read_yaml
    from airbyte_cdk.cli.connector_qualification.inspection import derive_oauth_profile
    from airbyte_cdk.cli.connector_qualification.profiles import OAuthCapability
    from airbyte_cdk.cli.connector_qualification.schema import schema_options
    from airbyte_cdk.sources.declarative.concurrent_declarative_source import resolve_manifest

    repository = "airbyte/source-explicit-oauth-fixture"
    definition_id = str(UUID(int=994))
    manifest = GMAIL_MANIFEST.read_bytes()
    release_metadata = GMAIL_METADATA.replace(b"airbyte/source-gmail", repository.encode()).replace(
        VECTOR["connector"]["definitionId"].encode(), definition_id.encode()
    )
    registry.expect_request(f"/public/{repository}/1.0.2/metadata.yaml").respond_with_data(
        release_metadata
    )
    registry.expect_request(f"/public/{repository}/1.0.2/manifest.yaml").respond_with_data(manifest)
    _image_blob(registry, repository, "1.0.2", _oci_layer({MANIFEST_PATH: manifest}))
    entry = {
        "dockerRepository": repository,
        "dockerImageTag": "1.0.2",
        "sourceDefinitionId": definition_id,
        "language": "manifest-only",
        "allowedHosts": {"hosts": ["gmail.googleapis.com"]},
        "spec": GMAIL_SPEC,
    }
    capability = OAuthCapability.parse_obj(
        {
            "provider": "fixture-google",
            "kind": "oauth",
            "part": "value",
            "hosts": ["gmail.googleapis.com"],
            "tokenEndpoints": ["https://accounts.google.com/o/oauth2/token"],
            "allowedScopes": ["https://www.googleapis.com/auth/gmail.modify"],
        }
    )
    request = {
        "catalogue": {"sources": [entry]},
        "runtime": RuntimeRelease.parse_obj(VECTOR["runtime"]),
        "cache": tmp_path,
    }
    first = inspect_catalogue(**request, oauth_capabilities=[capability])
    assert first == inspect_catalogue(**request, oauth_capabilities=[capability])
    (derived,) = first["candidates"]
    assert derived["profile"]["provider"] == "fixture-google"
    assert derived["profile"]["sourceDefinitionId"] == definition_id
    assert derived["connector"]["sourceImage"] == f"{repository}:1.0.2"
    assert derived["profile"]["secretFields"] == VECTOR["profile"]["secretFields"]
    assert derived["profile"]["resetFields"] == ["/credentials"]
    assert derived["profile"]["requiredScopes"] == capability.allowed_scopes
    assert derived["connector"]["authenticators"] == VECTOR["connector"]["authenticators"]
    assert derived["selectors"] == {"/credentials/auth_type": "Client"}

    unknown = capability.copy(update={"hosts": ["other.example.invalid"]})
    assert inspect_catalogue(**request, oauth_capabilities=[unknown])["candidates"] == []
    ambiguous = capability.copy(update={"provider": "other-google"})
    assert (
        inspect_catalogue(**request, oauth_capabilities=[capability, ambiguous])["candidates"] == []
    )
    narrower = capability.copy(
        update={"allowed_scopes": ["https://www.googleapis.com/auth/gmail.readonly"]}
    )
    assert inspect_catalogue(**request, oauth_capabilities=[narrower])["candidates"] == []
    reviewed = CredentialProfile.parse_obj(VECTOR["profile"]).copy(
        update={"source_definition_id": definition_id}
    )
    with_reviewed = inspect_catalogue(
        **request, profiles=[reviewed], oauth_capabilities=[capability]
    )
    assert [record["profile"]["id"] for record in with_reviewed["candidates"]] == [reviewed.id]

    invalid = read_yaml(manifest)
    login = invalid["definitions"]["oauth_authenticator"]
    login["client_id"] = login["refresh_token"]
    with pytest.raises(InspectionError, match="oauth_authenticator_mapping_unproven"):
        derive_oauth_profile(
            definition_id=definition_id,
            manifest=resolve_manifest(invalid),
            option=schema_options(GMAIL_SPEC["connectionSpecification"])[0],
            advanced_auth=GMAIL_SPEC["advanced_auth"],
            capabilities=[capability],
            hosts={"gmail.googleapis.com"},
        )


def test_native_typed_material_candidates_and_unknown_connector_remain_visible(registry):
    profiles = []
    sources = []
    profile_shapes = [
        ("password", {"type": "string"}, "STRING", "static_material"),
        (
            "key_json",
            {"type": "string", "title": "Service Account Key"},
            "JSON_STRING",
            "service_account_json_string",
        ),
        (
            "key_object",
            {"type": "object", "title": "Service Account Key"},
            "OBJECT",
            "service_account_json_object",
        ),
    ]
    for index, (field, schema, material_type, _) in enumerate(profile_shapes, start=1):
        definition = str(UUID(int=index))
        repo = f"airbyte/source-native-{index}"
        entry = {
            "dockerRepository": repo,
            "dockerImageTag": "1.0.0",
            "sourceDefinitionId": definition,
            "language": "java",
            "spec": {
                "connectionSpecification": {
                    "type": "object",
                    "properties": {field: {**schema, "airbyte_secret": True}},
                    "required": [field],
                }
            },
        }
        sources.append(entry)
        profiles.append(
            CredentialProfile.parse_obj(
                {
                    "id": f"fixture-{index}",
                    "sourceDefinitionId": definition,
                    "provider": "synthetic",
                    "kind": "api_key",
                    "mode": "MATERIAL",
                    "secretFields": {"/" + field: "value"},
                    "materialFieldTypes": {"/" + field: material_type},
                    **(
                        {"materialValidationValues": {"/" + field: {"type": "service_account"}}}
                        if material_type == "OBJECT"
                        else {}
                    ),
                }
            )
        )
        registry.expect_request(f"/public/{repo}/1.0.0/metadata.yaml").respond_with_data(
            f"data:\n  definitionId: {definition}\n  dockerRepository: {repo}\n  dockerImageTag: 1.0.0\n"
        )
        _image_blob(registry, repo, "1.0.0", _oci_layer({}))
    sources.append({"dockerRepository": "airbyte/source-unknown", "dockerImageTag": "9.9.9"})
    registry.expect_request("/public/airbyte/source-unknown/9.9.9/metadata.yaml").respond_with_data(
        status=404
    )
    registry.expect_request("/v2/airbyte/source-unknown/manifests/9.9.9").respond_with_data(
        status=404
    )
    result = inspect_catalogue(catalogue={"sources": sources}, profiles=profiles)
    assert result["coverage"]["releasesDiscovered"] == 4
    assert result["coverage"]["releasesWithOptions"] == 3
    assert result["coverage"]["authenticationOptions"] == {"candidate": 3}
    assert {
        release["options"][0]["classification"]
        for release in result["releases"]
        if release["options"]
    } == {category for _, _, _, category in profile_shapes}
    assert "versioned_spec_unavailable" in result["releases"][-1]["issues"]
    for record in result["candidates"]:
        assert record["runtime"] is None
        assert "manifestSha256" not in record["connector"]
        assert "authenticators" not in record["connector"]

    profiles[-1] = profiles[-1].copy(update={"material_validation_values": {}})
    invalid = inspect_catalogue(catalogue={"sources": sources}, profiles=profiles)
    assert len(invalid["candidates"]) == 2
    assert (
        "profile_object_validation_value_required"
        in invalid["releases"][2]["options"][0]["unsupported"]
    )


def test_representative_catalogue_scale_preserves_every_unreachable_release(registry):
    import re

    scale = 300
    registry.expect_request(
        re.compile(r"/public/airbyte/source-native-[0-9]+/1.0.0/metadata.yaml")
    ).respond_with_data(status=404)
    registry.expect_request(
        re.compile(r"/v2/airbyte/source-native-[0-9]+/manifests/1.0.0")
    ).respond_with_data(status=429, headers={"Retry-After": "120"})
    records = [
        {
            "sourceDefinitionId": str(UUID(int=index + 1)),
            "dockerRepository": f"airbyte/source-native-{index}",
            "dockerImageTag": "1.0.0",
            "language": "python",
            "spec": {"connectionSpecification": {"type": "object"}},
        }
        for index in range(scale)
    ]
    reports = inspect_catalogue(catalogue={"sources": records}, workers=8)
    assert list(report["sourceImage"] for report in reports["releases"]) == sorted(
        f"airbyte/source-native-{index}:1.0.0" for index in range(scale)
    )
    assert reports["coverage"]["releasesWithOptions"] == scale
    assert reports["coverage"]["limitations"]["registry_rate_limited"] == scale
    assert reports["coverage"]["authenticationOptions"] == {"unmanaged": scale}
    assert reports["candidates"] == []


def test_archive_rejects_symlink_ancestors_and_corrupted_cached_blobs(tmp_path):
    malicious = _oci_layer({str(Path(MANIFEST_PATH).parent): None, MANIFEST_PATH: b"partial"})
    with pytest.raises(InspectionError, match="unsafe_archive_ancestor"):
        _layer_member(malicious, MANIFEST_PATH, time.monotonic() + 25)
    cache = ContentCache(tmp_path)
    original = b"release"
    cache.put(original)
    assert cache.get(f"sha256:{sha256(original)}", 100) == original
    (tmp_path / sha256(original)).write_bytes(b"changed")
    with pytest.raises(InspectionError, match="invalid_cached_digest"):
        cache.get(f"sha256:{sha256(original)}", 100)


def test_versioned_pin_uses_the_exact_older_native_spec(registry):
    repository = "airbyte/source-historical"
    definition = str(UUID(int=99))
    spec = {"connectionSpecification": {"type": "object", "required": ["legacy_name"]}}
    registry.expect_request(f"/public/{repository}/1.0.0/oss.json").respond_with_json(
        {
            "dockerRepository": repository,
            "dockerImageTag": "1.0.0",
            "sourceDefinitionId": definition,
            "language": "java",
            "spec": spec,
        }
    )
    registry.expect_request(f"/public/{repository}/1.0.0/metadata.yaml").respond_with_data(
        status=404
    )
    digest = _image_blob(registry, repository, "1.0.0", _oci_layer({}))
    result = inspect_catalogue(catalogue={"sources": []}, pins=[f"{repository}:1.0.0@{digest}"])
    (release,) = result["releases"]
    assert release["definitionId"] == definition
    assert release["sourceDigest"] == digest
    assert release["specSha256"] == catalogue.canonical_sha256(spec)


def test_malformed_discriminator_cannot_abort_catalogue_inspection(registry):
    sources = []
    for index in range(3):
        repository = f"airbyte/source-schema-{index}"
        schema = {
            "type": "object",
            "properties": {"token": {"type": "string", "airbyte_secret": True}},
        }
        if index == 1:
            schema["properties"]["auth"] = {
                "oneOf": [
                    {
                        "properties": {
                            "mode": {"type": "not-a-json-type", "const": "token"},
                            "secret": {"type": "string", "airbyte_secret": True},
                        }
                    }
                ]
            }
        sources.append(
            {
                "dockerRepository": repository,
                "dockerImageTag": "1.0.0",
                "sourceDefinitionId": str(UUID(int=index + 1)),
                "language": "python",
                "spec": {"connectionSpecification": schema},
            }
        )
        registry.expect_request(f"/public/{repository}/1.0.0/metadata.yaml").respond_with_data(
            status=404
        )
        _image_blob(registry, repository, "1.0.0", _oci_layer({}))
    result = inspect_catalogue(catalogue={"sources": sources})
    assert [bool(item["options"]) for item in result["releases"]] == [True, False, True]
    assert "spec_schema_invalid" in result["releases"][1]["issues"]
    assert result["candidates"] == []


def test_explicit_schema_dialects_are_validated_per_release(registry):
    standard = "http://json-schema.org/draft-07/schema#"
    unknown = "https://example.invalid/synthetic-schema"
    cases = [
        ("default", {"type": "object"}, None),
        ("array", {"$schema": []}, "spec_schema_dialect_invalid"),
        ("known", {"$schema": standard}, None),
        ("known-https", {"$schema": "https://json-schema.org/draft-07/schema#"}, None),
        ("object", {"$schema": {"dialect": standard}}, "spec_schema_dialect_invalid"),
        ("integer", {"$schema": 7}, "spec_schema_dialect_invalid"),
        ("null", {"$schema": None}, "spec_schema_dialect_invalid"),
        ("empty", {"$schema": ""}, "spec_schema_dialect_invalid"),
        ("malformed-uri", {"$schema": "https://[invalid"}, "spec_schema_dialect_invalid"),
        ("unknown", {"$schema": unknown}, "spec_schema_dialect_unsupported"),
        (
            "nested-known-dialect-invalid-keyword",
            {
                "$schema": standard,
                "properties": {
                    "credential": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "minContains": "not-an-integer",
                    }
                },
            },
            "spec_schema_invalid",
        ),
        ("nested-invalid", {"properties": {"mode": {"$schema": []}}}, "spec_schema_invalid"),
        (
            "nested-unknown",
            {
                "properties": {
                    "credential": {
                        "type": "object",
                        "airbyte_secret": True,
                        "allOf": [{"properties": {"part": {"$schema": unknown, "type": "string"}}}],
                    }
                }
            },
            "spec_schema_dialect_unsupported",
        ),
        (
            "schema-like-data",
            {"default": {"$schema": unknown}, "properties": {"mode": {"$schema": standard}}},
            None,
        ),
    ]
    sources = []
    for index, (name, schema, _) in enumerate(cases):
        repository = f"airbyte/source-dialect-{index:02d}-{name}"
        sources.append(
            {
                "dockerRepository": repository,
                "dockerImageTag": "1.0.0",
                "sourceDefinitionId": str(UUID(int=index + 1)),
                "language": "python",
                "spec": {"connectionSpecification": {"type": "object", **schema}},
            }
        )
        registry.expect_request(f"/public/{repository}/1.0.0/metadata.yaml").respond_with_data(
            status=404
        )
        _image_blob(registry, repository, "1.0.0", _oci_layer({}))

    result = inspect_catalogue(catalogue={"sources": sources})
    assert result["coverage"]["releasesDiscovered"] == len(cases)
    assert result["candidates"] == []
    assert unknown not in json.dumps(result)
    for release, source, (_, _, reason) in zip(result["releases"], sources, cases, strict=True):
        assert release["specSha256"] == catalogue.canonical_sha256(source["spec"])
        if reason is None:
            assert release["options"]
        else:
            assert reason in release["issues"]
            assert release["options"] == []


def test_registry_retries_temporary_responses_and_scopes_optional_credentials(
    registry, monkeypatch
):
    import base64

    monkeypatch.setenv("DOCKER_HUB_USERNAME", "fixture-user")
    monkeypatch.setenv("DOCKER_HUB_TOKEN", "fixture-token")
    repository = "airbyte/source-registry-retry"
    route = f"/v2/{repository}/manifests/1.0.0"
    registry.expect_ordered_request("/token").respond_with_json({"token": "anonymous-pull-scope"})
    registry.expect_ordered_request(route, method="HEAD").respond_with_data(
        status=503, headers={"Retry-After": "0"}
    )
    registry.expect_ordered_request(route, method="HEAD").respond_with_data(
        status=429, headers={"Retry-After": "0"}
    )
    digest = "sha256:" + "a" * 64
    registry.expect_ordered_request(route, method="HEAD").respond_with_data(
        headers={"Docker-Content-Digest": digest},
        content_type="application/vnd.oci.image.manifest.v1+json",
    )

    assert DockerImage(repository, ContentCache(None)).tag_digest("1.0.0") == digest
    token_request, *manifest_requests = [request for request, _ in registry.log]
    credential = base64.b64encode(b"fixture-user:fixture-token").decode()
    assert token_request.headers["Authorization"] == f"Basic {credential}"
    assert len(manifest_requests) == 3
    assert {request.headers["Authorization"] for request in manifest_requests} == {
        "Bearer anonymous-pull-scope"
    }


def test_inline_request_authorization_does_not_appear_as_no_auth(registry):
    repository = "airbyte/source-inline-auth"
    tag = "1.0.0"
    definition = str(UUID(int=42))
    source = artifacts.read_yaml(GMAIL_MANIFEST.read_bytes())

    def inline_auth(node):
        if isinstance(node, dict):
            if node.get("type") == "HttpRequester":
                node["authenticator"] = {"type": "NoAuth"}
                node["request_headers"] = {"authorization": "{{ config['api'] }}"}
            for value in node.values():
                inline_auth(value)
        elif isinstance(node, list):
            for value in node:
                inline_auth(value)

    inline_auth(source)
    manifest = json.dumps(source).encode()
    registry.expect_request(f"/public/{repository}/{tag}/metadata.yaml").respond_with_data(
        f"""data:
  definitionId: {definition}
  dockerRepository: {repository}
  dockerImageTag: {tag}
"""
    )
    registry.expect_request(f"/public/{repository}/{tag}/manifest.yaml").respond_with_data(manifest)
    _image_blob(registry, repository, tag, _oci_layer({MANIFEST_PATH: manifest}))
    entry = {
        "dockerRepository": repository,
        "dockerImageTag": tag,
        "sourceDefinitionId": definition,
        "language": "manifest-only",
        "spec": {
            "connectionSpecification": {"type": "object", "properties": {"api": {"type": "string"}}}
        },
    }
    report = inspect_catalogue(catalogue={"sources": [entry]})
    (option,) = report["releases"][0]["options"]
    assert option["classification"] == "custom_authentication"
    assert option["status"] == "unsupported"
    assert option["unsupported"] == ["request_authorization_header_unprofiled"]


@pytest.mark.parametrize(
    "base_image",
    [
        "docker.io/airbyte/source-declarative-manifest:7.49.0"
        "@sha256:349bbed19f7f62315db4f04d87e2b0b52f9fd4b1131d78d6a981db1681d627ad",
        "docker.io/airbyte/source-declarative-manifest:7.49.0",
        "docker.io/airbyte/source-declarative-manifest:7.49.0@sha256:" + "1" * 64,
        None,
    ],
)
def test_generated_material_candidate_requires_digest_verified_original_manifest(
    registry, tmp_path, base_image
):
    from airbyte_cdk.cli.connector_qualification.material_inspection import MaterialInventory
    from airbyte_cdk.cli.connector_qualification.profiles import canonical_sha256

    repository = "airbyte/source-material-fixture"
    definition_id = str(UUID(int=73))
    schema = {
        "type": "object",
        "properties": {"token": {"type": "string", "airbyte_secret": True}},
        "required": ["token"],
    }
    spec = {"connectionSpecification": schema}
    manifest = {
        "version": "7.53.0",
        "type": "DeclarativeSource",
        "check": {"type": "CheckStream", "stream_names": ["records"]},
        "streams": [
            {
                "type": "DeclarativeStream",
                "name": "records",
                "retriever": {
                    "type": "SimpleRetriever",
                    "requester": {
                        "type": "HttpRequester",
                        "url_base": "https://example.com/",
                        "path": "records",
                        "authenticator": {
                            "type": "BearerAuthenticator",
                            "api_token": "{{ config['token'] }}",
                        },
                    },
                    "record_selector": {
                        "type": "RecordSelector",
                        "extractor": {"type": "DpathExtractor", "field_path": []},
                    },
                },
                "schema_loader": {"type": "InlineSchemaLoader", "schema": {"type": "object"}},
            }
        ],
        "spec": {"type": "Spec", "connection_specification": schema},
    }
    raw = json.dumps(manifest).encode()
    registry.expect_request(f"/public/{repository}/1.0.0/metadata.yaml").respond_with_data(
        f"""data:
  definitionId: {definition_id}
  dockerRepository: {repository}
  dockerImageTag: 1.0.0
"""
        + (f"  connectorBuildOptions:\n    baseImage: {base_image}\n" if base_image else "")
    )
    registry.expect_request(f"/public/{repository}/1.0.0/manifest.yaml").respond_with_data(raw)
    digest = _image_blob(registry, repository, "1.0.0", _oci_layer({MANIFEST_PATH: raw}))
    entry = {
        "dockerRepository": repository,
        "dockerImageTag": "1.0.0",
        "sourceDefinitionId": definition_id,
        "language": "manifest-only",
        "allowedHosts": {"hosts": ["example.com"]},
        "spec": spec,
    }
    option = {
        "sourceImage": f"{repository}:1.0.0",
        "sourceDigest": digest,
        "definitionId": definition_id,
        "specSha256": canonical_sha256(spec),
        "manifestSha256": sha256(raw),
        "provider": "material_fixture",
        "selectors": {},
        "template": "bearer_token",
    }

    def inspect(previous=None, offline_oci=False):
        return inspect_catalogue(
            catalogue={"sources": [entry]},
            cache=tmp_path,
            previous=previous,
            offline_oci=offline_oci,
            material_inventory=MaterialInventory.parse_obj(
                {"schemaVersion": 1, "accountKinds": ["bearer_token"], "options": [option]}
            ),
        )

    result = inspect()
    from airbyte_cdk.cli.connector_qualification.material_inspection import (
        VERIFIED_MATERIAL_BASE_IMAGES,
    )

    if base_image not in VERIFIED_MATERIAL_BASE_IMAGES:
        assert result["candidates"] == []
        assert result["releases"][0]["options"][0]["unsupported"] == [
            "material_original_transport_unverified"
        ]
        return
    (candidate,) = result["candidates"]
    assert candidate["runtime"] is None
    assert candidate["profile"]["kind"] == "bearer_token"
    assert candidate["profile"]["mode"] == "MATERIAL"
    assert result["releases"][0]["manifestEvidence"] == "oci_digest"
    requests_before = len(
        [request for request, _ in registry.log if request.path.startswith("/v2/")]
    )
    replay = inspect(previous=result, offline_oci=True)
    assert replay["candidates"] == [candidate]
    assert replay["releases"][0]["sourceDigestEvidence"] == "previous_report"
    assert (
        len([request for request, _ in registry.log if request.path.startswith("/v2/")])
        == requests_before
    )

    (tmp_path / digest.removeprefix("sha256:")).write_bytes(b"corrupted")
    corrupted = inspect(previous=result, offline_oci=True)
    assert corrupted["candidates"] == []
    assert corrupted["releases"][0]["options"][0]["unsupported"] == ["invalid_cached_digest"]

    entry["spec"] = {**spec, "advanced_auth": {"auth_flow_type": "oauth2.0"}}
    option["specSha256"] = canonical_sha256(entry["spec"])
    renewable = inspect(previous=result, offline_oci=True)
    assert renewable["candidates"] == []
    assert renewable["releases"][0]["options"][0]["classification"] == "oauth"
    assert renewable["releases"][0]["options"][0]["unsupported"] == [
        "material_selected_branch_not_static"
    ]

    option["specSha256"] = "9" * 64
    mismatch = inspect(previous=result, offline_oci=True)
    assert mismatch["candidates"] == []
    assert mismatch["releases"][0]["options"][0]["unsupported"] == [
        "material_inventory_release_mismatch"
    ]
