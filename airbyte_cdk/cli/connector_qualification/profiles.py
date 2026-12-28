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
