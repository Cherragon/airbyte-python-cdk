#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from jinja2 import Environment, nodes
from jsonschema.validators import validator_for
from packaging.version import InvalidVersion, Version
from pydantic.v1 import BaseModel

from airbyte_cdk.cli.connector_qualification.artifacts import InspectionError
from airbyte_cdk.cli.connector_qualification.profiles import (
    CredentialProfile,
    OAuthCapability,
    ProfileValidationError,
    Scalar,
    canonical_sha256,
    pointer,
    pointer_parts,
)
from airbyte_cdk.cli.connector_qualification.schema import AuthOption
from airbyte_cdk.sources.declarative.auth.managed_auth_policy import (
    ManagedAuthPolicy,
    unchanged_managed_config,
)
from airbyte_cdk.sources.declarative.models.declarative_component_schema import (
    OAuthAuthenticator as OAuthModel,
)
from airbyte_cdk.sources.declarative.models.declarative_component_schema import Spec as SpecModel
from airbyte_cdk.sources.declarative.parsers.model_to_component_factory import (
    ModelToComponentFactory,
)
from airbyte_cdk.sources.streams.http.requests_native_auth.abstract_oauth import (
    MANAGED_CREDENTIAL_PLACEHOLDER,
)
from airbyte_cdk.sources.streams.managed_request import managed_origin
from airbyte_cdk.sources.utils.schema_helpers import NO_EXTERNAL_SCHEMA_RETRIEVAL


def classify(
    option: AuthOption,
    selected_types: set[str],
    advanced_auth: Mapping[str, Any],
) -> str:
    if option.ambiguous:
        return "ambiguous"
    if "CustomAuthenticator" in selected_types:
        return "custom_authentication"
    if any(
        any(
            "service account" in str(option.fields[field].get(key, "")).lower().replace("-", " ")
            for key in ("title", "description")
        )
        for field in option.secrets
    ):
        types = {
            option.fields[field].get("type")
            for field in option.secrets
            if isinstance(option.fields[field].get("type"), str)
        }
        if types == {"object"}:
            return "service_account_json_object"
        if types == {"string"}:
            return "service_account_json_string"
    if selected_types & {"SessionTokenAuthenticator", "LegacySessionTokenAuthenticator"}:
        return "session"
    if "OAuthAuthenticator" in selected_types:
        return "oauth"
    flow_type = advanced_auth.get("auth_flow_type")
    if isinstance(flow_type, str) and flow_type.startswith("oauth"):
        path = advanced_auth.get("predicate_key")
        if not path or (
            isinstance(path, list)
            and all(isinstance(segment, str) for segment in path)
            and option.selectors.get(pointer(path)) == advanced_auth.get("predicate_value")
        ):
            return "oauth"
    if (
        selected_types
        & {
            "BasicHttpAuthenticator",
            "ApiKeyAuthenticator",
            "BearerAuthenticator",
            "JwtAuthenticator",
            "RateLimitedMultipleTokenAuthenticator",
        }
        or option.secrets
    ):
        return "static_material"
    if selected_types == {"NoAuth"}:
        return "no_auth"
    return "native_unmanaged"


def _assign(config: dict[str, Any], location: str, value: Any) -> None:
    *parents, field = pointer_parts(location)
    node = config
    for key in parents:
        child = node.setdefault(key, {})
        if not isinstance(child, dict):
            raise InspectionError("conflicting_profile_fields")
        node = child
    node[field] = value


def selector_config(values: Mapping[str, Scalar]) -> dict[str, Any]:
    config: dict[str, Any] = {}
    for location, value in sorted(values.items()):
        _assign(config, location, value)
    return config


_MATERIAL_TYPES = {
    "STRING": "string",
    "JSON_STRING": "string",
    "OBJECT": "object",
    "ARRAY": "array",
    "INTEGER": "integer",
    "NUMBER": "number",
    "BOOLEAN": "boolean",
}


def profile_matches(profile: CredentialProfile, option: AuthOption) -> bool:
    selected = dict(profile.constant_fields)
    if profile.mode == "MATERIAL":
        for location, value in option.selectors.items():
            if location in selected:
                continue
            # Preserve native TLS choice for branches that need no additional
            # secret material. Enforce explicit profile constraints on tunnels.
            if location in profile.allowed_values:
                as_text = ("true" if value else "false") if isinstance(value, bool) else str(value)
                if as_text in profile.allowed_values[location]:
                    selected[location] = value
            elif any(
                part.lower().replace("-", "_") in {"ssl_mode", "tls_mode"}
                for part in pointer_parts(location)[:-1]
            ):
                selected[location] = value
    if not profile.secret_fields or not option.accepts(selected):
        return False
    for location in profile.constant_fields.keys() | profile.detail_fields.keys():
        if location not in option.fields:
            return False
    for location in option.secrets:
        if not any(
            location == bound or location.startswith(bound + "/") for bound in profile.secret_fields
        ):
            return False
    for location in profile.secret_fields:
        field = option.fields.get(location)
        if field is None:
            return False
        expected = _MATERIAL_TYPES[profile.material_field_types.get(location, "STRING")]
        kind = field.get("type")
        object_shape = "properties" in field or "oneOf" in field or "anyOf" in field
        if kind != expected and not (kind is None and expected == "object" and object_shape):
            return False
    profile.validate_contract()
    for location, example in profile.material_validation_values.items():
        constraints = option.fields[location]
        validator = validator_for(constraints)(constraints, registry=NO_EXTERNAL_SCHEMA_RETRIEVAL)
        if not validator.is_valid(example):
            raise ProfileValidationError("profile_object_validation_value_schema_mismatch")
    return True


def _config_field(node: nodes.Node) -> tuple[str, ...] | None:
    if isinstance(node, nodes.Name) and node.name == "config":
        return ()
    if isinstance(node, nodes.Getattr):
        parent, key = node.node, node.attr
    elif (
        isinstance(node, nodes.Getitem)
        and isinstance(node.arg, nodes.Const)
        and isinstance(node.arg.value, str)
    ):
        parent, key = node.node, node.arg.value
    else:
        return None
    prefix = _config_field(parent)
    return (*prefix, key) if prefix is not None else None


def _referenced_fields(value: Any, parser: Environment) -> set[str]:
    if isinstance(value, dict):
        return {field for item in value.values() for field in _referenced_fields(item, parser)}
    if isinstance(value, list):
        return {field for item in value for field in _referenced_fields(item, parser)}
    if not isinstance(value, str) or "{{" not in value:
        return set()
    parsed = parser.parse(value)
    fields = set()
    for node in parsed.find_all((nodes.Getattr, nodes.Getitem)):
        path = _config_field(node)
        if path:
            fields.add(pointer(path))
    return fields


def _requester(manifest: dict[str, Any], auth_location: str) -> Mapping[str, Any]:
    parts = pointer_parts(auth_location)
    requester_path = parts[:-3] if parts[-2] == "authenticators" else parts[:-1]
    current: Any = manifest
    for part in requester_path:
        current = current[int(part)] if isinstance(current, list) else current[part]
    if not isinstance(current, dict):
        raise InspectionError("managed_requester_unresolved")
    return current


_LITERAL_ORIGIN = re.compile(r"\Ahttps://[^/?#{}%\\\s]+(?=[/?#]|\Z)", re.IGNORECASE)
_ORIGIN_LOOKUP = re.compile(r"\A(\{\{[^{}]+\}\})(?=/|\Z)")


def _direct_config_field(expression: str, parser: Environment) -> str | None:
    body = parser.parse(expression.strip()).body
    if len(body) != 1 or not isinstance(body[0], nodes.Output) or len(body[0].nodes) != 1:
        return None
    field = _config_field(body[0].nodes[0])
    return pointer(field) if field else None


def _inspect_origins(
    manifest: dict[str, Any],
    authenticators: Mapping[str, BaseModel],
    constants: Mapping[str, Any],
    secret_fields: Iterable[str],
    allowed_hosts: set[str],
) -> set[str]:
    if not allowed_hosts:
        raise InspectionError("provider_hosts_unpinned")
    hosts = set()
    parser = Environment()
    for location in authenticators:
        requester = _requester(manifest, location)
        template = requester.get("url_base") or requester.get("url")
        if not isinstance(template, str):
            raise InspectionError("provider_origin_unresolved")
        prefix = _LITERAL_ORIGIN.match(template)
        if prefix:
            origin = managed_origin(prefix[0])
        else:
            # Accept only a single direct, complete origin lookup whose value
            # Platform pins. Never evaluate a default or a compound expression.
            lookup = _ORIGIN_LOOKUP.match(template)
            field = _direct_config_field(lookup[1], parser) if lookup else None
            pinned = constants.get(field) if field else None
            if (
                field is None
                or not isinstance(pinned, str)
                or any(
                    path == field or field.startswith(path + "/") or path.startswith(field + "/")
                    for path in secret_fields
                )
                or any(
                    path != field and (field.startswith(path + "/") or path.startswith(field + "/"))
                    for path in constants
                )
            ):
                raise InspectionError("provider_origin_unpinned")
            prefix = _LITERAL_ORIGIN.match(pinned)
            origin = managed_origin(prefix[0]) if prefix else None
        if (
            origin is None
            or origin[0] != "https"
            or origin[2] != 443
            or origin[1] not in allowed_hosts
        ):
            raise InspectionError("provider_origin_outside_release_allowlist")
        hosts.add(origin[1])
    return hosts


def _declared_oauth_scopes(advanced_auth: Mapping[str, Any], option: AuthOption) -> set[str]:
    if advanced_auth.get("auth_flow_type") != "oauth2.0":
        return set()
    if key := advanced_auth.get("predicate_key"):
        if (
            not isinstance(key, list)
            or not all(isinstance(part, str) for part in key)
            or option.selectors.get(pointer(key)) != advanced_auth.get("predicate_value")
        ):
            return set()
    configuration = advanced_auth.get("oauth_config_specification")
    definition = (
        configuration.get("oauth_connector_input_specification")
        if isinstance(configuration, dict)
        else None
    )
    scopes = definition.get("scopes") if isinstance(definition, dict) else None
    if not isinstance(scopes, list) or not all(
        isinstance(scope, dict)
        and scope.keys() == {"scope"}
        and isinstance(scope["scope"], str)
        and scope["scope"]
        for scope in scopes
    ):
        return set()
    return {scope["scope"] for scope in scopes}


def derive_oauth_profile(
    *,
    definition_id: str,
    manifest: dict[str, Any],
    option: AuthOption,
    advanced_auth: Mapping[str, Any],
    capabilities: Iterable[OAuthCapability],
    hosts: set[str],
) -> CredentialProfile:
    """Derive a regular OAuth refresh mapping from a known, installed Account contract."""
    scopes = _declared_oauth_scopes(advanced_auth, option)
    if option.ambiguous or not scopes:
        raise InspectionError("oauth_schema_or_scopes_unproven")
    authenticators = ManagedAuthPolicy.inspect_candidate(
        manifest, selector_config(option.selectors)
    )
    if not authenticators:
        raise InspectionError("oauth_authenticator_mapping_unproven")

    parser = Environment()
    mappings: set[tuple[str, ...]] = set()
    refresh_endpoints = set()
    for model in authenticators.values():
        if (
            not isinstance(model, OAuthModel)
            or not model.token_refresh_endpoint
            or model.refresh_request_body
            or model.refresh_request_headers
            or model.send_refresh_request_as_query_params
        ):
            raise InspectionError("oauth_authenticator_mapping_unproven")
        fields = tuple(
            _direct_config_field(expression or "", parser)
            for expression in (model.client_id, model.client_secret, model.refresh_token)
        )
        direct = tuple(field for field in fields if field)
        if len(set(direct)) != 3:
            raise InspectionError("oauth_authenticator_mapping_unproven")
        endpoint = model.token_refresh_endpoint
        origin = managed_origin(endpoint)
        if (
            origin is None
            or origin[0] != "https"
            or not _LITERAL_ORIGIN.match(endpoint)
            or any(character.isspace() or character in "{}#" for character in endpoint)
        ):
            raise InspectionError("oauth_refresh_endpoint_unproven")
        mappings.add(direct)
        refresh_endpoints.add(endpoint)
    if len(mappings) != 1:
        raise InspectionError("oauth_authenticator_mapping_ambiguous")
    binding = mappings.pop()
    actual_hosts = _inspect_origins(manifest, authenticators, option.selectors, binding, hosts)
    matched = [
        capability
        for capability in capabilities
        if actual_hosts.issubset(capability.hosts)
        and refresh_endpoints.issubset(capability.token_endpoints)
        and scopes.issubset(capability.allowed_scopes)
    ]
    if len(matched) != 1:
        raise InspectionError(
            "account_oauth_capability_ambiguous"
            if matched
            else "account_oauth_capability_unmatched"
        )
    capability = matched[0]

    reset = []
    if option.selectors:
        # A selected OAuth login must replace its credential object as a unit.
        # Independent selectors or other active fields in that object require
        # an explicit reviewed mapping to avoid removing unrelated config.
        parents = {pointer(pointer_parts(location)[:-1]) for location in option.selectors}
        if len(parents) != 1:
            raise InspectionError("oauth_credential_reset_unproven")
        group = parents.pop()
        required = set(binding) | option.selectors.keys()
        children = {location for location in option.fields if location.startswith(group + "/")}
        if not group or children != required:
            raise InspectionError("oauth_credential_reset_unproven")
        reset = [group]
    profile_id = (
        "cq-"
        + definition_id
        + "-"
        + canonical_sha256(
            {
                "provider": capability.provider,
                "kind": capability.kind,
                "selectors": option.selectors,
            }
        )[:12]
    )
    profile = CredentialProfile.parse_obj(
        {
            "id": profile_id,
            "sourceDefinitionId": definition_id,
            "provider": capability.provider,
            "kind": capability.kind,
            "mode": "RENEWABLE_TOKEN",
            "requiredScopes": sorted(scopes),
            "resetFields": reset,
            "constantFields": option.selectors,
            "secretFields": {path: capability.part for path in binding},
        }
    )
    if not profile_matches(profile, option):
        raise InspectionError("oauth_authenticator_mapping_unproven")
    return profile


def managed_paths(
    manifest: dict[str, Any],
    profile: CredentialProfile,
    runtime_version: str,
    allowed_hosts: set[str],
) -> dict[str, str]:
    try:
        required_cdk = Version(str(manifest["version"]))
        runtime_cdk = Version(runtime_version)
    except (InvalidVersion, KeyError) as exc:
        raise InspectionError("manifest_version_unknown") from exc
    if required_cdk > runtime_cdk or required_cdk.major == 0:
        raise InspectionError("unsupported_cdk_version")
    config: dict[str, Any] = {}
    for location, value in sorted(profile.constant_fields.items()):
        _assign(config, location, value)
    for location in profile.secret_fields:
        _assign(config, location, MANAGED_CREDENTIAL_PLACEHOLDER)
    authenticators = ManagedAuthPolicy.inspect_candidate(manifest, config)
    if not authenticators:
        raise InspectionError("managed_authenticator_unavailable")
    parser = Environment()
    covered = set()
    for authenticator in authenticators.values():
        references = _referenced_fields(authenticator.dict(by_alias=True), parser)
        binding = profile.secret_fields.keys() & references
        if not binding:
            raise InspectionError("authenticator_mapping_unproven")
        covered.update(binding)
    if covered != profile.secret_fields.keys():
        raise InspectionError("authenticator_mapping_unproven")

    spec_definition = manifest.get("spec")
    if spec_definition:
        factory = ModelToComponentFactory(custom_components_trusted=False)
        spec = factory.create_component(SpecModel, spec_definition, {})
        unchanged_managed_config(spec, config)
    _inspect_origins(
        manifest, authenticators, profile.constant_fields, profile.secret_fields, allowed_hosts
    )
    return {location: type(model).__name__ for location, model in authenticators.items()}
