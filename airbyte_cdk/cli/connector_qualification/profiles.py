#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any, Literal

from pydantic.v1 import BaseModel, Field

DeliveryMode = Literal["MATERIAL", "RENEWABLE_TOKEN"]
MaterialType = Literal["STRING", "JSON_STRING", "OBJECT", "ARRAY", "INTEGER", "NUMBER", "BOOLEAN"]
Scalar = str | int | float | bool | None

DIGEST_PATTERN = re.compile(r"sha256:[a-f0-9]{64}")
POINTER_PATTERN = re.compile(r"(?:/(?:[^/~]|~[01])+)+")


def pointer(fields: tuple[str, ...] | list[str]) -> str:
    return "".join("/" + part.replace("~", "~0").replace("/", "~1") for part in fields)


def pointer_parts(location: str) -> tuple[str, ...]:
    if not POINTER_PATTERN.fullmatch(location):
        raise ValueError("Invalid JSON Pointer")
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in location[1:].split("/"))


def _canonical(value: Any) -> Any:
    if isinstance(value, float):
        # Java and Python format floating point JSON numbers differently.
        # Until a parity fixture covers the semantics, fail closed.
        raise ValueError(
            "Floating-point artifact values are not supported by the canonical encoder"
        )
    if isinstance(value, str) and any(ord(character) > 0xFFFF for character in value):
        raise ValueError(
            "Supplementary Unicode artifact values are not supported by the canonical encoder"
        )
    if isinstance(value, dict):
        for key in value:
            _canonical(key)
        # Jackson's natural key order compares Java String (UTF-16) code units.
        return {
            key: _canonical(value[key])
            for key in sorted(value, key=lambda key: key.encode("utf-16-be"))
        }
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    return value


def canonical_sha256(value: Any) -> str:
    """Match Platform ManagedRuntimeInventory.digest for public artifact documents."""
    encoded = json.dumps(
        _canonical(value), ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()
    # Jackson writes hexadecimal control escapes using uppercase A–F.
    encoded = re.sub(
        rb"\\\\|\\u([0-9a-f]{4})",
        lambda match: match[0].upper().replace(b"\\U", b"\\u") if match[1] else match[0],
        encoded,
    )
    return hashlib.sha256(encoded).hexdigest()


class ProfileValidationError(ValueError):
    """An invalid typed profile, reported without user-supplied values."""


def _contains_credential_reference(value: Any) -> bool:
    if isinstance(value, dict):
        coordinate = value.get("_secret")
        return (isinstance(coordinate, str) and coordinate.startswith("account:")) or any(
            _contains_credential_reference(child) for child in value.values()
        )
    if isinstance(value, list):
        return any(_contains_credential_reference(child) for child in value)
    return isinstance(value, str) and value.startswith(("account:", "secret_coordinate::account:"))


class CredentialProfile(BaseModel):
    """Platform CredentialProfile input. Account capability bindings are explicit."""

    id: str
    source_definition_id: str = Field(alias="sourceDefinitionId")
    provider: str
    kind: str
    mode: DeliveryMode
    required_scopes: list[str] = Field(default_factory=list, alias="requiredScopes")
    reset_fields: list[str] = Field(default_factory=list, alias="resetFields")
    constant_fields: dict[str, Any] = Field(default_factory=dict, alias="constantFields")
    secret_fields: dict[str, str] = Field(alias="secretFields")
    detail_fields: dict[str, str] = Field(default_factory=dict, alias="detailFields")
    allowed_values: dict[str, list[str]] = Field(default_factory=dict, alias="allowedValues")
    material_field_types: dict[str, MaterialType] = Field(
        default_factory=dict, alias="materialFieldTypes"
    )
    expected_material_fields: dict[str, str] = Field(
        default_factory=dict, alias="expectedMaterialFields"
    )
    material_validation_values: dict[str, Any] = Field(
        default_factory=dict, alias="materialValidationValues"
    )

    class Config:
        extra = "forbid"

    def validate_contract(self) -> None:
        """Enforce the candidate-relevant Platform CredentialProfile invariants."""
        if not self.secret_fields:
            raise ProfileValidationError("profile_secret_fields_required")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,114}", self.id) or not all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", part)
            for part in self.secret_fields.values()
        ):
            raise ProfileValidationError("invalid_profile_id_or_credential_part")
        locations = {
            *self.reset_fields,
            *self.constant_fields,
            *self.secret_fields,
            *self.detail_fields,
            *self.allowed_values,
        }
        if any(not POINTER_PATTERN.fullmatch(path) for path in locations):
            raise ProfileValidationError("invalid_profile_field_pointer")
        if any(
            self.secret_fields.get(field) != part
            for field, part in self.expected_material_fields.items()
        ):
            raise ProfileValidationError("profile_expected_material_field_not_supplied")
        if self.material_field_types.keys() - self.secret_fields.keys():
            raise ProfileValidationError("profile_material_type_field_not_supplied")
        if self.mode != "MATERIAL" and (
            self.material_field_types
            or self.expected_material_fields
            or self.material_validation_values
        ):
            raise ProfileValidationError("renewable_profile_has_material_settings")
        object_fields = {
            field for field, kind in self.material_field_types.items() if kind == "OBJECT"
        }
        if self.material_validation_values.keys() != object_fields:
            raise ProfileValidationError("profile_object_validation_value_required")
        if any(
            not isinstance(value, dict) or _contains_credential_reference(value)
            for value in self.material_validation_values.values()
        ):
            raise ProfileValidationError("profile_object_validation_value_invalid")

    def document(self, *, supplied_only: bool = False) -> dict[str, Any]:
        result = self.dict(by_alias=True, exclude_unset=supplied_only)
        if not self.material_validation_values:
            result.pop("materialValidationValues", None)
        if "requiredScopes" in result:
            result["requiredScopes"] = list(dict.fromkeys(self.required_scopes))
        if "allowedValues" in result:
            result["allowedValues"] = {
                path: list(dict.fromkeys(values)) for path, values in self.allowed_values.items()
            }
        return result


class OAuthCapability(BaseModel):
    """A qualification-time view of an explicitly configured Account capability."""

    provider: str = Field(min_length=1)
    kind: Literal["oauth", "bearer_token"]
    part: Literal["value"]
    hosts: list[str] = Field(min_items=1)
    token_endpoints: list[str] = Field(alias="tokenEndpoints", min_items=1)
    allowed_scopes: list[str] = Field(alias="allowedScopes", min_items=1)

    class Config:
        extra = "forbid"


class AccountCapabilities(BaseModel):
    schema_version: Literal[1] = Field(alias="schemaVersion")
    oauth: list[OAuthCapability] = Field(max_items=128)

    class Config:
        extra = "forbid"


class RuntimeRelease(BaseModel):
    release_id: str = Field(alias="releaseId")
    major: Literal[7]
    version: str
    repository: str
    digest: str

    class Config:
        extra = "forbid"

    def check_pin(self) -> None:
        if (
            not DIGEST_PATTERN.fullmatch(self.digest)
            or not re.fullmatch(r"7\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", self.version)
            or self.release_id != f"cdk-{self.version}-{self.digest[7:19]}"
            or not re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+", self.repository)
            or not any(mark in self.repository.split("/", 1)[0] for mark in ".:")
        ):
            raise ValueError("Invalid shared runtime release")


def candidate(
    profile: CredentialProfile,
    source_image: str,
    source_digest: str,
    spec_sha256: str,
    runtime: RuntimeRelease | None,
    manifest_sha256: str | None,
    authenticators: Mapping[str, str],
    selectors: Mapping[str, Scalar],
) -> dict[str, Any]:
    """Build review input. Platform inventory/activation is an operator action."""
    profile.validate_contract()
    connector: dict[str, Any] = {
        "definitionId": profile.source_definition_id,
        "sourceImage": source_image,
        "sourceDigest": source_digest,
        "specSha256": spec_sha256,
        "profileId": profile.id,
        "profileSha256": canonical_sha256(profile.document()),
    }
    if profile.mode == "RENEWABLE_TOKEN":
        if not runtime or not manifest_sha256 or not authenticators:
            raise ValueError("Renewable candidates require a pinned runtime and approved paths")
        runtime.check_pin()
        connector.update(
            runtimeReleaseId=runtime.release_id,
            manifestSha256=manifest_sha256,
            authenticators=dict(authenticators),
        )
    elif runtime is not None or manifest_sha256 is not None or authenticators:
        raise ValueError("Material candidates execute the original connector image")
    for location, value in selectors.items():
        if profile.constant_fields.get(location) != value:
            raise ValueError("A candidate selector must be pinned by the credential profile")

    approval_id = f"{profile.id}-{canonical_sha256(connector)[:12]}"
    return {
        "schemaVersion": 1,
        "status": "candidate",
        "profile": profile.document(supplied_only=True),
        "connector": {"approvalId": approval_id, **connector},
        "runtime": runtime.dict(by_alias=True) if runtime else None,
        "evidence": "inspected",
        "selectors": dict(selectors),
    }
