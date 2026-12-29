#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

from jsonschema.protocols import Validator
from jsonschema.validators import validator_for
from referencing.jsonschema import specification_with

from airbyte_cdk.cli.connector_qualification.artifacts import InspectionError
from airbyte_cdk.cli.connector_qualification.profiles import Scalar, pointer
from airbyte_cdk.sources.utils.schema_helpers import NO_EXTERNAL_SCHEMA_RETRIEVAL

MAX_OPTIONS = 64
_DRAFT_07_HTTPS = "https://json-schema.org/draft-07/schema"
_DRAFT_07_ID = "http://json-schema.org/draft-07/schema#"


class SchemaDialectError(InspectionError):
    """The release declared an invalid or unsupported JSON Schema dialect."""


def _canonical_dialect(dialect: str) -> str:
    if dialect.removesuffix("#") == _DRAFT_07_HTTPS:
        return _DRAFT_07_ID
    return dialect


def _normalize_declared_dialect(schema: dict[str, Any]) -> None:
    dialect = schema.get("$schema")
    if isinstance(dialect, str):
        schema["$schema"] = _canonical_dialect(dialect)


def _validator_type(schema: dict[str, Any]) -> type[Validator]:
    if "$schema" not in schema:
        default: type[Validator] = validator_for(schema)
        return default
    dialect = schema["$schema"]
    if not isinstance(dialect, str) or not dialect.strip():
        raise SchemaDialectError("spec_schema_dialect_invalid")
    try:
        validator: type[Validator] | None = validator_for(
            {"$schema": _canonical_dialect(dialect)}, default=None
        )
    except ValueError:
        # jsonschema normalizes the explicit dialect as a URI.
        raise SchemaDialectError("spec_schema_dialect_invalid") from None
    if validator is None:
        raise SchemaDialectError("spec_schema_dialect_unsupported")
    return validator


def schema_validator(schema: dict[str, Any]) -> Validator:
    return _validator_type(schema)(schema, registry=NO_EXTERNAL_SCHEMA_RETRIEVAL)


def validate_connection_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Return a checked validation view without changing the published spec."""
    validator = _validator_type(schema)
    validator.check_schema(schema)
    schema = deepcopy(schema)
    _normalize_declared_dialect(schema)

    # Traverse actual schema resources using the draft's keyword definitions.
    # Other objects, such as defaults and examples, are data.
    pending = [(schema, specification_with(validator.META_SCHEMA["$schema"]))]
    while pending:
        parent, inherited = pending.pop()
        for child in inherited.subresources_of(parent):
            if not isinstance(child, dict):
                continue
            specification = inherited
            if "$schema" in child:
                child_validator = _validator_type(child)
                specification = specification_with(child_validator.META_SCHEMA["$schema"])
                if specification != inherited:
                    child_validator.check_schema(child)
                _normalize_declared_dialect(child)
            pending.append((child, specification))
    return schema


@dataclass(frozen=True)
class AuthOption:
    selectors: dict[str, Scalar] = field(default_factory=dict)
    fields: dict[str, dict[str, Any]] = field(default_factory=dict)
    secrets: frozenset[str] = frozenset()
    ambiguous: bool = False

    def accepts(self, supplied: Mapping[str, Scalar]) -> bool:
        if self.ambiguous:
            return False
        for location, value in self.selectors.items():
            if location not in supplied or type(supplied[location]) is not type(value):
                return False
            if supplied[location] != value:
                return False
            constraints = self.fields[location]
            # Only validate the scalar discriminator. Other required values are
            # provided by Platform when an operator configures the connector.
            if not schema_validator(constraints).is_valid(value):
                return False
        return True


def _product(left: list[AuthOption], right: list[AuthOption]) -> list[AuthOption]:
    if len(left) * len(right) > MAX_OPTIONS:
        raise InspectionError("schema_auth_option_limit")
    combined = []
    for a in left:
        for b in right:
            if any(
                a.selectors[key] != b.selectors[key]
                for key in a.selectors.keys() & b.selectors.keys()
            ):
                continue
            combined.append(
                AuthOption(
                    a.selectors | b.selectors,
                    a.fields | b.fields,
                    a.secrets | b.secrets,
                    a.ambiguous or b.ambiguous,
                )
            )
    return combined


def _selector(schema: dict[str, Any]) -> tuple[bool, Scalar]:
    values = schema.get("enum")
    if "const" in schema:
        value = schema["const"]
    elif isinstance(values, list) and len(values) == 1:
        value = values[0]
    else:
        return False, None
    return (
        (True, value)
        if value is None or isinstance(value, (bool, str, int, float))
        else (False, None)
    )


def _auth_field(name: str) -> bool:
    normalized = name.lower().replace("-", "_")
    return normalized in {
        "auth",
        "auth_type",
        "authentication",
        "authenticationmethod",
        "credentials",
        "oauth",
        "service_account",
        "service_account_info",
    }


def schema_options(schema: dict[str, Any]) -> list[AuthOption]:
    """Enumerate explicit schema alternatives and mark unresolved constraints.

    This reads the published schema for inventory; the runtime's JSON Schema
    validator and selector still determine whether a connection can run.
    """

    def visit(
        node: dict[str, Any], path: tuple[str, ...], *, in_option: bool = False
    ) -> list[AuthOption]:
        if len(path) > 64:
            raise InspectionError("schema_depth_limit")
        location = pointer(path)
        fields = {location: node} if path else {}
        secrets = (
            frozenset({location}) if path and node.get("airbyte_secret") is True else frozenset()
        )
        selector, value = _selector(node)
        selectors = {location: value} if in_option and path and selector and not secrets else {}
        # An operator must resolve schema features whose authentication alternatives
        # cannot be enumerated by explicit const/singleton-enum discriminators.
        complex_schema = any(
            key in node for key in ("$ref", "if", "dependentSchemas", "patternProperties")
        )
        values = [AuthOption(selectors, fields, secrets, complex_schema)]
        if secrets:
            return values

        children = node.get("properties", {})
        if isinstance(children, dict):
            for name, child in sorted(children.items()):
                if isinstance(child, dict):
                    values = _product(values, visit(child, (*path, name), in_option=in_option))

        for keyword in ("oneOf", "anyOf"):
            alternatives = node.get(keyword)
            if not isinstance(alternatives, list):
                continue
            if len(alternatives) > MAX_OPTIONS:
                raise InspectionError("schema_auth_option_limit")
            options = [
                option
                for branch in alternatives
                if isinstance(branch, dict)
                for option in visit(branch, path, in_option=True)
            ]
            if not any(option.secrets for option in options) and not (
                path and _auth_field(path[-1])
            ):
                continue
            if len(options) > MAX_OPTIONS:
                raise InspectionError("schema_auth_option_limit")
            values = _product(
                values,
                [
                    AuthOption(
                        option.selectors,
                        option.fields,
                        option.secrets,
                        option.ambiguous or not option.selectors,
                    )
                    for option in options
                ],
            )
        if node.get("allOf") or (node.get("items") and _auth_field(path[-1] if path else "")):
            values = [
                AuthOption(option.selectors, option.fields, option.secrets, True)
                for option in values
            ]
        return values

    return visit(schema, ())


def include_manifest_options(
    options: list[AuthOption], resolved_manifest: dict[str, Any]
) -> list[AuthOption]:
    """Follow the published selector inventory where the schema uses plain enums."""
    declared: dict[str, set[str]] = {}
    pending: list[Any] = [resolved_manifest]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            if node.get("type") == "SelectiveAuthenticator":
                path = node.get("authenticator_selection_path")
                branches = node.get("authenticators")
                if (
                    isinstance(path, list)
                    and path
                    and all(isinstance(key, str) for key in path)
                    and isinstance(branches, dict)
                ):
                    declared.setdefault(pointer(path), set()).update(branches)
                # Options inside an inactive login are conditional on the
                # outer choice and cannot be treated as independent axes.
                continue
            pending.extend(
                value for key, value in node.items() if key not in ("definitions", "$parameters")
            )

    for location, branches in sorted(declared.items()):
        expanded = []
        for option in options:
            if location in option.selectors:
                expanded.append(option)
                continue
            field = option.fields.get(location)
            for key in sorted(branches):
                allowed = (
                    field is not None
                    and not option.ambiguous
                    and schema_validator(field).is_valid(key)
                )
                expanded.append(
                    AuthOption(
                        {**option.selectors, location: key},
                        option.fields,
                        option.secrets,
                        option.ambiguous or not allowed,
                    )
                )
                if len(expanded) > MAX_OPTIONS:
                    raise InspectionError("manifest_auth_option_limit")
        options = expanded
    return options
