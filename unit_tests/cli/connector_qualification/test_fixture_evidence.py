#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

import json
from copy import deepcopy
from pathlib import Path

from airbyte_cdk.cli.connector_qualification.profiles import (
    CredentialProfile,
    RuntimeRelease,
    candidate,
)

VECTORS = Path(__file__).parent / "fixtures"
TESTS = Path("unit_tests/sources/declarative/auth")
GMAIL_TEST = TESTS / "test_managed_oauth.py"
MANIFEST = TESTS / "fixtures/source-gmail-1.0.2-manifest.yaml"


def test_fixture_evidence_is_retained_only_for_exact_candidate_and_source(tmp_path, monkeypatch):
    from airbyte_cdk.cli.connector_qualification.evidence import qualify_fixtures

    checkout = Path(__file__).parents[3]
    vector = json.loads((VECTORS / "platform_digest_vectors.json").read_text())
    record = vector["candidate"]
    candidate_id = record["connector"]["approvalId"]
    for source in (
        VECTORS / "platform_digest_vectors.json",
        VECTORS / "source-gmail-1.0.2-spec.json",
        checkout / MANIFEST,
    ):
        local = tmp_path / source.relative_to(checkout)
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(source.read_bytes())
    (tmp_path / "airbyte_cdk").mkdir()
    module = tmp_path / "airbyte_cdk/runtime.py"
    module.write_text("# runtime revision one\n")
    (tmp_path / GMAIL_TEST).write_text(
        """
import os
from pathlib import Path
import pytest

@pytest.mark.parametrize("operation", ["CHECK", "DISCOVER", "READ"])
def test_gmail_1_0_2_explicit_client_uses_the_shared_runtime(operation):
    with Path("fixture_attempts").open("a") as output:
        output.write(operation + "\\n")
    assert os.environ.get("CANDIDATE_FIXTURE_FAIL") != "1"
"""
    )

    before = {"candidates": [record]}
    qualify_fixtures(before, checkout=tmp_path)
    proof = before["fixtureEvidence"][candidate_id]
    assert proof["status"] == "fixture-qualified"
    assert proof["executionEnvironment"] == "local-source"
    assert not proof["runtimeImageExecuted"]
    assert not proof["realProviderAccessed"]
    assert record["evidence"] == "inspected" and record["status"] == "candidate"
    attempts = tmp_path / "fixture_attempts"
    assert attempts.read_text().splitlines() == ["CHECK", "DISCOVER", "READ"]

    unchanged = {"candidates": [record]}
    qualify_fixtures(unchanged, previous=before, checkout=tmp_path)
    assert unchanged["fixtureEvidence"] == before["fixtureEvidence"]
    assert len(attempts.read_text().splitlines()) == 3

    module.write_text("# runtime revision two\n")
    changed_source = {"candidates": [record]}
    qualify_fixtures(changed_source, previous=before, checkout=tmp_path)
    assert (
        changed_source["fixtureEvidence"][candidate_id]["implementationSha256"]
        != proof["implementationSha256"]
    )
    assert changed_source["changes"]["requalify"] == [candidate_id]
    assert len(attempts.read_text().splitlines()) == 6

    runtime = RuntimeRelease.parse_obj(record["runtime"]).copy(
        update={"release_id": "cdk-7.53.100-bbbbbbbbbbbb", "digest": "sha256:" + "b" * 64}
    )
    connector = record["connector"]
    changed = candidate(
        CredentialProfile.parse_obj(record["profile"]),
        connector["sourceImage"],
        connector["sourceDigest"],
        connector["specSha256"],
        runtime,
        connector["manifestSha256"],
        connector["authenticators"],
        record["selectors"],
    )
    monkeypatch.setenv("CANDIDATE_FIXTURE_FAIL", "1")
    failure = {"candidates": [changed]}
    qualify_fixtures(failure, previous=changed_source, checkout=tmp_path)
    new_id = changed["connector"]["approvalId"]
    assert new_id != candidate_id
    assert failure["fixtureEvidence"][new_id]["status"] == "failed"
    assert failure["changes"]["staleFixtureEvidence"] == [candidate_id]
    assert failure["candidates"][0]["evidence"] == "inspected"

    for field in ("manifestSha256", "profileSha256", "authenticators"):
        unmatched = deepcopy(record)
        unmatched["connector"][field] = {} if field == "authenticators" else "0" * 64
        result = {"candidates": [unmatched]}
        qualify_fixtures(result, previous=before, checkout=tmp_path)
        assert result["fixtureEvidence"][candidate_id]["status"] == "unsupported"
        assert result["changes"]["staleFixtureEvidence"] == [candidate_id]
