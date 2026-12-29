#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from dataclasses import replace

import pytest

from airbyte_cdk.cli.connector_qualification.material_profiles import derive_material_profile
from airbyte_cdk.cli.connector_qualification.profiles import ProfileValidationError, candidate
from airbyte_cdk.cli.connector_qualification.schema import AuthOption

DEFINITION = "10000000-0000-4000-8000-000000000001"
IMAGE = "airbyte/source-material-fixture:1.0.0"
DIGEST = "sha256:" + "1" * 64


def make_profile(template, option, fields, **overrides):
    parameters = {
        "definition_id": DEFINITION,
        "source_image": IMAGE,
        "source_digest": DIGEST,
        "provider": "example_provider",
        "template": template,
        "option": option,
        "secret_fields": fields,
    }
    return derive_material_profile(**(parameters | overrides))


@pytest.mark.parametrize(
    ("template", "kind", "field_type"),
    [
        ("api_key", "api_key", {}),
        ("bearer_token", "bearer_token", {}),
        ("json_string", "api_key", {"/auth/value": "JSON_STRING"}),
    ],
)
def test_material_templates_pin_the_branch_and_keep_the_original_image(template, kind, field_type):
    branch = AuthOption(
        selectors={"/auth/method": "vault"},
        fields={"/auth/method": {"const": "vault"}, "/auth/value": {"type": "string"}},
        secrets=frozenset({"/auth/value"}),
    )
    profile = make_profile(template, branch, {"/auth/value": "value"})
    assert profile.kind == kind
    assert profile.mode == "MATERIAL"
    assert profile.constant_fields == branch.selectors
    assert profile.material_field_types == field_type

    record = candidate(
        profile,
        IMAGE,
        DIGEST,
        "2" * 64,
        None,
        None,
        {},
        branch.selectors,
    )
    assert record["status"] == "candidate"
    assert record["runtime"] is None
    assert record["connector"]["sourceImage"] == IMAGE
    assert "authenticators" not in record["connector"]
    assert "runtimeReleaseId" not in record["connector"]


def test_basic_profile_compares_public_login_and_has_a_deterministic_release_identity():
    branch = AuthOption(
        fields={
            "/username": {"type": "string"},
            "/password": {"type": "string", "airbyte_secret": True},
        },
        secrets=frozenset({"/password"}),
    )
    fields = {"/username": "username", "/password": "password"}
    expected = {"/username": "username"}
    profile = make_profile("basic", branch, fields, expected_material_fields=expected)
    assert profile.kind == "username_password"
    assert profile.secret_fields == fields
    assert profile.expected_material_fields == expected
    assert (
        profile.id
        == make_profile(
            "basic",
            branch,
            dict(reversed(list(fields.items()))),
            expected_material_fields=expected,
        ).id
    )
    assert (
        profile.id
        != make_profile(
            "basic",
            branch,
            fields,
            expected_material_fields=expected,
            source_digest="sha256:" + "3" * 64,
        ).id
    )

    with pytest.raises(ProfileValidationError, match="material_basic_identity_unproven"):
        make_profile("basic", branch, fields)
    with pytest.raises(ProfileValidationError, match="material_basic_identity_unproven"):
        make_profile("basic", branch, fields, expected_material_fields=fields)
    with pytest.raises(ProfileValidationError, match="material_basic_mapping_unproven"):
        make_profile("basic", branch, {"/username": "password", "/password": "username"})
    with pytest.raises(ProfileValidationError, match="material_basic_mapping_unproven"):
        make_profile("basic", branch, {"/password": "password"})


def test_object_profile_requires_a_schema_valid_reference_free_example():
    branch = AuthOption(
        selectors={"/method": "service"},
        fields={
            "/method": {"const": "service"},
            "/credentials": {
                "type": "object",
                "properties": {"key": {"type": "string"}},
                "required": ["key"],
                "additionalProperties": False,
            },
            "/credentials/key": {"type": "string", "airbyte_secret": True},
        },
        secrets=frozenset({"/credentials/key"}),
    )
    fields = {"/credentials": "value"}
    example = {"key": "documented-example"}
    profile = make_profile("json_object", branch, fields, material_validation_value=example)
    assert profile.kind == "api_key"
    assert profile.material_field_types == {"/credentials": "OBJECT"}
    assert profile.material_validation_values == {"/credentials": example}
    with pytest.raises(ProfileValidationError, match="profile_object_validation_value_required"):
        make_profile("json_object", branch, fields)
    with pytest.raises(
        ProfileValidationError, match="profile_object_validation_value_schema_mismatch"
    ):
        make_profile("json_object", branch, fields, material_validation_value={"key": False})
    with pytest.raises(ProfileValidationError, match="profile_object_validation_value_invalid"):
        make_profile(
            "json_object",
            branch,
            fields,
            material_validation_value={"key": "account:synthetic-reference"},
        )

    embedded_selector = replace(
        branch,
        selectors={"/credentials/method": "service"},
        fields=branch.fields | {"/credentials/method": {"const": "service"}},
    )
    with pytest.raises(ProfileValidationError, match="material_field_paths_overlap"):
        make_profile("json_object", embedded_selector, fields, material_validation_value=example)


def test_scalar_profile_refuses_ambiguous_untyped_or_partially_covered_branches():
    branch = AuthOption(
        fields={"/value": {"type": "string"}},
        secrets=frozenset({"/value"}),
    )
    for alternative, reason in [
        (replace(branch, ambiguous=True), "material_branch_unproven"),
        (
            replace(branch, fields={"/value": {"type": "object"}}),
            "material_schema_mapping_unproven",
        ),
        (
            replace(branch, secrets=frozenset({"/value", "/other"})),
            "material_schema_mapping_unproven",
        ),
    ]:
        with pytest.raises(ProfileValidationError, match=reason):
            make_profile("api_key", alternative, {"/value": "value"})

    with pytest.raises(ProfileValidationError, match="material_field_paths_overlap"):
        make_profile("api_key", branch, {"/value": "value"}, detail_fields={"/value/host": "host"})
