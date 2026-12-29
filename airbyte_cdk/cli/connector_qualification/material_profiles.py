#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

import re
from collections.abc import Mapping
from itertools import combinations
from typing import Any, Literal
from uuid import UUID

from airbyte_cdk.cli.connector_qualification.artifacts import IMAGE_REPOSITORY, TAG
from airbyte_cdk.cli.connector_qualification.inspection import profile_matches
from airbyte_cdk.cli.connector_qualification.profiles import (
    DIGEST_PATTERN,
    CredentialProfile,
    ProfileValidationError,
    canonical_sha256,
    pointer_parts,
)
from airbyte_cdk.cli.connector_qualification.schema import AuthOption

MaterialTemplate = Literal["api_key", "bearer_token", "basic", "json_string", "json_object"]
ACCOUNT_PROVIDER_PATTERN = re.compile(r"[a-z][a-z0-9_]{1,63}")
_KINDS: dict[MaterialTemplate, str] = {
    "api_key": "api_key",
    "bearer_token": "bearer_token",
    "basic": "username_password",
    "json_string": "api_key",
    "json_object": "api_key",
}


def derive_material_profile(
    *,
    definition_id: str,
    source_image: str,
    source_digest: str,
    provider: str,
    template: MaterialTemplate,
    option: AuthOption,
    secret_fields: Mapping[str, str],
    material_validation_value: dict[str, Any] | None = None,
    expected_material_fields: Mapping[str, str] | None = None,
    detail_fields: Mapping[str, str] | None = None,
) -> CredentialProfile:
    """Build a release-specific review profile from verified material field mappings.

    The caller establishes the Account capability, selected requester roles and
    destination restrictions for this release. An object example is public and
    is used only for schema validation.
    """
    repository, _, tag = source_image.rpartition(":")
    try:
        source_definition_id = str(UUID(definition_id))
    except ValueError as exc:
        raise ProfileValidationError("material_release_identity_unproven") from exc
    if (
        not IMAGE_REPOSITORY.fullmatch(repository)
        or not TAG.fullmatch(tag)
        or not DIGEST_PATTERN.fullmatch(source_digest)
    ):
        raise ProfileValidationError("material_release_identity_unproven")
    if not ACCOUNT_PROVIDER_PATTERN.fullmatch(provider):
        raise ProfileValidationError("material_account_provider_unproven")
    if option.ambiguous or not option.secrets:
        raise ProfileValidationError("material_branch_unproven")

    expected_fields = dict(expected_material_fields or {})
    if template == "basic":
        by_part = {part: path for path, part in secret_fields.items()}
        if len(secret_fields) != 2 or set(by_part) != {"username", "password"}:
            raise ProfileValidationError("material_basic_mapping_unproven")
        username = by_part["username"]
        if by_part["password"] not in option.secrets:
            raise ProfileValidationError("material_basic_mapping_unproven")
        if (expected_fields and expected_fields != {username: "username"}) or (
            username not in option.secrets and not expected_fields
        ):
            raise ProfileValidationError("material_basic_identity_unproven")
    else:
        if len(secret_fields) != 1 or set(secret_fields.values()) != {"value"} or expected_fields:
            raise ProfileValidationError("material_value_mapping_unproven")
        value_path = next(iter(secret_fields))
        if template == "json_object":
            if not any(
                value_path == secret or secret.startswith(value_path + "/")
                for secret in option.secrets
            ):
                raise ProfileValidationError("material_object_mapping_unproven")
        elif value_path not in option.secrets:
            raise ProfileValidationError("material_value_mapping_unproven")

    # Platform writes selector constants and then inserts material references.
    # An object reference must not replace a selector or trusted destination
    # field inside the object, and a material field cannot overwrite another.
    locations = [*option.selectors, *secret_fields, *(detail_fields or {})]
    try:
        parts = [pointer_parts(location) for location in locations]
    except ValueError as exc:
        raise ProfileValidationError("material_field_pointer_invalid") from exc
    if any(path[0] == "__credential_admission" for path in parts) or any(
        left[: len(right)] == right or right[: len(left)] == left
        for left, right in combinations(parts, 2)
    ):
        raise ProfileValidationError("material_field_paths_overlap")

    if template == "json_object" and material_validation_value is None:
        raise ProfileValidationError("profile_object_validation_value_required")
    if template != "json_object" and material_validation_value is not None:
        raise ProfileValidationError("unexpected_material_validation_value")

    values: dict[str, Any] = {
        "sourceDefinitionId": source_definition_id,
        "provider": provider,
        "kind": _KINDS[template],
        "mode": "MATERIAL",
        "constantFields": dict(option.selectors),
        "secretFields": dict(secret_fields),
    }
    if detail_fields:
        values["detailFields"] = dict(detail_fields)
    if expected_fields:
        values["expectedMaterialFields"] = expected_fields
    if template in ("json_string", "json_object"):
        path = next(iter(secret_fields))
        values["materialFieldTypes"] = {
            path: "OBJECT" if template == "json_object" else "JSON_STRING"
        }
        if material_validation_value is not None:
            values["materialValidationValues"] = {path: material_validation_value}

    digest = canonical_sha256(
        {"sourceImage": source_image, "sourceDigest": source_digest, "profile": values}
    )
    profile = CredentialProfile.parse_obj(
        {"id": f"mat-{source_definition_id}-{digest[:20]}", **values}
    )
    if not profile_matches(profile, option):
        raise ProfileValidationError("material_schema_mapping_unproven")
    return profile
