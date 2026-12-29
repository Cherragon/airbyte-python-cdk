#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import Any, Literal

from jinja2 import Environment, nodes
from pydantic.v1 import BaseModel, Field, validator

from airbyte_cdk.cli.connector_qualification.artifacts import InspectionError
from airbyte_cdk.cli.connector_qualification.inspection import (
    _config_field,
    _direct_config_field,
    _inspect_origins,
    selector_config,
)
from airbyte_cdk.cli.connector_qualification.material_profiles import (
    ACCOUNT_PROVIDER_PATTERN,
    MaterialTemplate,
    derive_material_profile,
)
from airbyte_cdk.cli.connector_qualification.profiles import (
    CredentialProfile,
    Scalar,
    canonical_sha256,
    pointer,
)
from airbyte_cdk.cli.connector_qualification.schema import AuthOption
from airbyte_cdk.sources.declarative.auth.managed_auth_policy import ManagedAuthPolicy
from airbyte_cdk.sources.declarative.models.declarative_component_schema import (
    ApiKeyAuthenticator,
    BasicHttpAuthenticator,
    BearerAuthenticator,
    SelectiveAuthenticator,
)

Kind = Literal["api_key", "bearer_token", "username_password"]


class MaterialOption(BaseModel):
    source_image: str = Field(alias="sourceImage")
    source_digest: str = Field(alias="sourceDigest")
    definition_id: str = Field(alias="definitionId")
    spec_sha256: str = Field(alias="specSha256")
    manifest_sha256: str | None = Field(alias="manifestSha256", default=None)
    provider: str = Field(regex=f"^{ACCOUNT_PROVIDER_PATTERN.pattern}$")
    selectors: dict[str, Scalar]
    template: MaterialTemplate

    class Config:
        extra = "forbid"
        smart_union = True


class MaterialInventory(BaseModel):
    schema_version: Literal[1] = Field(alias="schemaVersion")
    account_kinds: set[Kind] = Field(alias="accountKinds")
    options: list[MaterialOption] = Field(max_items=10_000)

    @validator("options")
    def unique_branch(cls, options: list[MaterialOption]) -> list[MaterialOption]:
        keys = [(row.source_image, canonical_sha256(row.selectors)) for row in options]
        if len(keys) != len(set(keys)):
            raise ValueError("material_inventory_duplicate_branch")
        return options

    class Config:
        extra = "forbid"


_MODELS: dict[str, type[BaseModel]] = {
    "api_key": ApiKeyAuthenticator,
    "bearer_token": BearerAuthenticator,
    "basic": BasicHttpAuthenticator,
}
_AUTH_KIND: dict[str, Kind] = {
    "api_key": "api_key",
    "bearer_token": "bearer_token",
    "basic": "username_password",
    "json_string": "api_key",
    "json_object": "api_key",
}
# Exact upstream images whose tagged CDK HTTP client and Requests 2.32.5
# redirect behavior were verified. See docs/cherragon/connector-qualification.md.
_VERIFIED_BASE_DIGESTS = {
    "7.21.0": "e762a6b8a462460626e9ffc8fdf70914ebc2be494335345f10bfe38ae279545f",
    "7.23.5": "e18095bba3f7852bb7ae0a50d13fe532cee803cf8f273f5e8faf51fd93e401e4",
    "7.37.0": "d5f6ec97c5b4a13d5c8ac2d0bb783d3c85a98d0634386f901e4a601cb3abe1c7",
    "7.47.0": "b2ecb78040d4c4b42fa3537488d68a3b195f64b5fefcbc48ac0591479591a3f0",
    "7.49.0": "349bbed19f7f62315db4f04d87e2b0b52f9fd4b1131d78d6a981db1681d627ad",
    "7.52.0": "7c39c944ff5c04c60b2868d47c01ddd5d6f964d70da545002c6ae4cd42ffd0b6",
    "7.53.0": "822aa650fe143876f56bf4f5ad3d93526b9fe89c1016b3e3444f7951111f5e99",
}
VERIFIED_MATERIAL_BASE_IMAGES = frozenset(
    f"docker.io/airbyte/source-declarative-manifest:{version}@sha256:{digest}"
    for version, digest in _VERIFIED_BASE_DIGESTS.items()
)

_UNSAFE_COMPONENTS = {"DynamicDeclarativeStream", "RequestPath", "AsyncRetriever"}
_RELATIVE_PREFIX = re.compile(r"^/?[A-Za-z0-9_][A-Za-z0-9_.~-]*(?:/|$)")


_REQUEST_DATA = {
    "request_parameters",
    "request_headers",
    "request_body",
    "request_body_data",
    "request_body_json",
}
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def _is_requester(value: Mapping[str, Any], parts: tuple[str, ...]) -> bool:
    return (
        value.get("type") == "HttpRequester"
        and bool(parts)
        and parts[-1] == "requester"
        and not _REQUEST_DATA.intersection(parts)
    )


def _nodes(value: Any, parts: tuple[str, ...] = ()) -> Iterator[tuple[Any, tuple[str, ...]]]:
    yield value, parts
    if isinstance(value, dict):
        requester = _is_requester(value, parts)
        for key, child in value.items():
            if not isinstance(key, str):
                raise InspectionError("material_request_mapping_unverified")
            if (not parts and key in {"definitions", "spec"}) or (
                requester and key == "authenticator"
            ):
                continue
            location = (*parts, key)
            yield key, location
            yield from _nodes(child, location)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _nodes(child, (*parts, str(index)))


def _safe_request_header(name: Any) -> bool:
    return (
        isinstance(name, str)
        and _HEADER_NAME.fullmatch(name) is not None
        and name.lower() not in {"host", "authorization"}
    )


def _relative_path(value: Any) -> bool:
    if value is None or value == "":
        return True
    if not isinstance(value, str) or "\\" in value:
        return False
    # A literal first segment cannot turn into an authority or URL scheme.
    # Dynamic suffixes after that segment cannot change the URL's authority.
    return bool(_RELATIVE_PREFIX.match(value))


def _token_field(value: str | None, parser: Environment) -> str | None:
    if not value:
        return None
    body = parser.parse(value).body
    if len(body) != 1 or not isinstance(body[0], nodes.Output):
        return None
    expressions = [node for node in body[0].nodes if not isinstance(node, nodes.TemplateData)]
    if len(expressions) != 1:
        return None
    field = _config_field(expressions[0])
    return pointer(field) if field else None


def _configuration_reads(value: str, parser: Environment) -> Iterator[str]:
    if "{{" not in value and "{%" not in value:
        return
    pending: list[nodes.Node] = [parser.parse(value)]
    while pending:
        node = pending.pop()
        if isinstance(node, nodes.Call) and isinstance(node.node, nodes.Getattr):
            receiver = _config_field(node.node.node)
            if receiver is not None:
                if (
                    node.node.attr != "get"
                    or node.dyn_args is not None
                    or node.dyn_kwargs is not None
                    or not node.args
                    or not isinstance(node.args[0], nodes.Const)
                    or not isinstance(node.args[0].value, str)
                ):
                    raise InspectionError("material_config_access_unverified")
                yield pointer((*receiver, node.args[0].value))
                pending.extend(node.args[1:])
                pending.extend(node.kwargs)
                continue
        field = _config_field(node)
        if field:
            yield pointer(field)
            continue
        if field == ():
            raise InspectionError("material_config_access_unverified")
        pending.extend(node.iter_child_nodes())


def _field_mapping(node: Mapping[str, Any], template: str, parser: Environment) -> dict[str, str]:
    if template == "basic":
        username = _direct_config_field(str(node.get("username", "")), parser)
        password = _direct_config_field(str(node.get("password", "")), parser)
        if not username or not password or username == password:
            raise InspectionError("material_basic_pair_unverified")
        return {username: "username", password: "password"}
    if template == "api_key":
        injection = node.get("inject_into")
        header = node.get("header")
        if injection is not None:
            if (
                header
                or not isinstance(injection, dict)
                or injection.get("inject_into") != "header"
            ):
                raise InspectionError("material_api_key_not_header")
            header = injection.get("field_name")
        # The original Requests transport strips Authorization on a cross-origin
        # redirect. There is no equivalent guarantee for an arbitrary header.
        if not isinstance(header, str) or header.lower() != "authorization":
            raise InspectionError("material_custom_header_redirect_unverified")
    field = _token_field(node.get("api_token"), parser)
    if not field:
        raise InspectionError("material_secret_expression_unverified")
    return {field: "value"}


def inspect_material_profile(
    *,
    target: MaterialOption,
    option: AuthOption,
    manifest: dict[str, Any],
    allowed_hosts: set[str],
    account_kinds: set[Kind],
) -> CredentialProfile:
    template = target.template
    if _AUTH_KIND[template] not in account_kinds:
        raise InspectionError("material_account_kind_unverified")
    if template in {"json_string", "json_object"}:
        # A service-account document can choose a token service independently
        # of the connector config. The current manifest analysis does not
        # establish the original connector's behavior on those document fields.
        raise InspectionError("material_json_destination_unverified")
    if (
        manifest.get("dynamic_streams")
        or (manifest.get("spec") or {}).get("config_normalization_rules")
        or (manifest.get("check") or {}).get("config_overrides")
    ):
        raise InspectionError("material_dynamic_configuration_unverified")

    parser = Environment()
    config = selector_config(option.selectors)
    model_type = _MODELS[template]
    selected: dict[str, BaseModel] = {}
    mapping: dict[str, str] | None = None
    outside_auth: set[str] = set()
    for value, parts in _nodes(manifest):
        if isinstance(value, str):
            outside_auth.update(_configuration_reads(value, parser))
        if not isinstance(value, dict):
            continue
        kind = value.get("type", "")
        if isinstance(kind, str) and (kind.startswith("Custom") or kind in _UNSAFE_COMPONENTS):
            raise InspectionError("material_request_surface_unverified")
        if value.get("inject_into") == "header" and not _safe_request_header(
            value.get("field_name")
        ):
            raise InspectionError("material_request_headers_unverified")
        if not _is_requester(value, parts):
            continue
        if not _relative_path(value.get("path")):
            raise InspectionError("material_request_path_unverified")
        if value.get("request_options_provider"):
            raise InspectionError("material_request_options_unverified")
        headers = value.get("request_headers")
        if headers is not None and (
            not isinstance(headers, dict) or not all(_safe_request_header(key) for key in headers)
        ):
            raise InspectionError("material_request_headers_unverified")

        auth = value.get("authenticator") or {}
        auth_path = (*parts, "authenticator")
        while auth.get("type") == "SelectiveAuthenticator":
            choice = ManagedAuthPolicy._selected_key(SelectiveAuthenticator.parse_obj(auth), config)
            auth = auth["authenticators"][choice]
            auth_path = (*auth_path, "authenticators", choice)
        if auth.get("type", "NoAuth") == "NoAuth":
            continue
        model = model_type.parse_obj(auth)
        fields = _field_mapping(auth, template, parser)
        if mapping is not None and fields != mapping:
            raise InspectionError("material_authenticator_mapping_conflict")
        mapping = fields
        selected[pointer(auth_path)] = model
    if not mapping:
        raise InspectionError("material_authenticator_unverified")
    if any(
        read == secret or read.startswith(secret + "/") or secret.startswith(read + "/")
        for read in outside_auth
        for secret in mapping
    ):
        raise InspectionError("material_secret_used_outside_authenticator")

    _inspect_origins(manifest, selected, option.selectors, mapping, allowed_hosts)
    return derive_material_profile(
        definition_id=target.definition_id,
        source_image=target.source_image,
        source_digest=target.source_digest,
        provider=target.provider,
        template=template,
        option=option,
        secret_fields=mapping,
        expected_material_fields={
            path: part
            for path, part in mapping.items()
            if template == "basic" and path not in option.secrets and part == "username"
        },
    )
