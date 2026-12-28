#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Iterable
from importlib.metadata import distributions
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from airbyte_cdk.cli.connector_qualification.artifacts import read_json, sha256
from airbyte_cdk.cli.connector_qualification.profiles import canonical_sha256

_GMAIL_TEST = Path("unit_tests/sources/declarative/auth/test_managed_oauth.py")
_GMAIL_MANIFEST = _GMAIL_TEST.parent / "fixtures/source-gmail-1.0.2-manifest.yaml"
_GMAIL_NODE = "test_gmail_1_0_2_explicit_client_uses_the_shared_runtime"
_GMAIL_PHASES = ("CHECK", "DISCOVER", "READ")
_QUALIFICATION_FIXTURES = Path("unit_tests/cli/connector_qualification/fixtures")
_DIGEST_VECTORS = _QUALIFICATION_FIXTURES / "platform_digest_vectors.json"
_GMAIL_SPEC = _QUALIFICATION_FIXTURES / "source-gmail-1.0.2-spec.json"
_TEST_NODE_ID = f"{_GMAIL_TEST.as_posix()}::{_GMAIL_NODE}"
_ARTIFACT_FIELDS = (
    "definitionId",
    "sourceImage",
    "sourceDigest",
    "specSha256",
    "manifestSha256",
    "profileId",
    "profileSha256",
    "authenticators",
)
_FIXTURE_LIMIT = 1024 * 1024


def _files_fingerprint(root: Path, paths: Iterable[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(set(paths)):
        if path.is_file() and not path.is_symlink():
            digest.update(path.relative_to(root).as_posix().encode())
            digest.update(b"\0")
            with path.open("rb") as handle:
                digest.update(hashlib.file_digest(handle, "sha256").digest())
    return digest.hexdigest()


def _fixture_fingerprints(checkout: Path) -> tuple[str, str]:
    package = checkout / "airbyte_cdk"
    implementation = _files_fingerprint(
        checkout,
        [
            *(
                path
                for path in package.rglob("*")
                if path.suffix in {".py", ".yaml", ".yml", ".json"}
            ),
            checkout / "poetry.lock",
            checkout / "pyproject.toml",
        ],
    )
    dependencies = sorted((item.metadata["Name"] or "", item.version) for item in distributions())
    fixture_paths = [_GMAIL_TEST, _GMAIL_MANIFEST, _GMAIL_SPEC, _DIGEST_VECTORS, Path("pytest.ini")]
    fixture_paths.extend(parent / "conftest.py" for parent in _GMAIL_TEST.parents)
    fixture = _files_fingerprint(checkout, (checkout / path for path in fixture_paths))
    return (
        canonical_sha256(
            {"source": implementation, "python": sys.version, "dependencies": dependencies}
        ),
        fixture,
    )


def _fixture_release(checkout: Path) -> dict[str, Any] | None:
    if not (checkout / _GMAIL_TEST).is_file():
        return None
    try:
        vector = read_json((checkout / _DIGEST_VECTORS).read_bytes())["candidate"]
        manifest_sha = sha256((checkout / _GMAIL_MANIFEST).read_bytes())
        spec_sha = canonical_sha256(read_json((checkout / _GMAIL_SPEC).read_bytes()))
        expected = vector["connector"]
    except (OSError, ValueError, KeyError):
        return None
    if manifest_sha != expected["manifestSha256"] or spec_sha != expected["specSha256"]:
        return None
    return {"connector": expected, "selectors": vector["selectors"]}


def _matches_fixture(record: dict[str, Any], fixture: dict[str, Any] | None) -> bool:
    if fixture is None or record.get("status") != "candidate":
        return False
    expected, actual = fixture["connector"], record["connector"]
    return record["selectors"] == fixture["selectors"] and all(
        expected.get(field) == actual.get(field) for field in _ARTIFACT_FIELDS
    )


def _fixture_results(checkout: Path) -> tuple[int | None, dict[str, str]]:
    phases = dict.fromkeys(_GMAIL_PHASES, "missing")
    with tempfile.TemporaryDirectory(prefix="airbyte-qualification-") as directory:
        report = Path(directory) / "fixture.xml"
        try:
            completed = subprocess.run(
                [sys.executable, "-m", "pytest", _TEST_NODE_ID, f"--junitxml={report}"],
                cwd=checkout,
                timeout=120,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None, phases

        try:
            with report.open("rb") as handle:
                raw = handle.read(_FIXTURE_LIMIT + 1)
            if len(raw) > _FIXTURE_LIMIT:
                return completed.returncode, phases
            xml = ElementTree.fromstring(raw)
        except (OSError, ElementTree.ParseError):
            return completed.returncode, phases

    result_names = {f"{_GMAIL_NODE}[{phase}]": phase for phase in _GMAIL_PHASES}
    for testcase in xml.iter("testcase"):
        phase = result_names.get(testcase.get("name", ""))
        if phase is not None:
            failure = any(element.tag in {"failure", "error", "skipped"} for element in testcase)
            phases[phase] = "passed" if phases[phase] == "missing" and not failure else "failed"
    return completed.returncode, phases


def qualify_fixtures(
    report: dict[str, Any],
    *,
    previous: dict[str, Any] | None = None,
    checkout: Path | None = None,
) -> None:
    """Run the checked-out fixture for matching artifacts and retain exact passing evidence."""
    root = checkout if checkout is not None else Path(__file__).resolve().parents[3]
    known = _fixture_release(root)
    previous_results = (previous or {}).get("fixtureEvidence", {})
    prior = (
        {key: value for key, value in previous_results.items() if isinstance(value, dict)}
        if isinstance(previous_results, dict)
        else {}
    )
    evidence: dict[str, dict[str, Any]] = {}
    stale = {key for key, old in prior.items() if old.get("status") == "fixture-qualified"}
    requalify = set(report.get("changes", {}).get("requalify", []))
    fingerprints = None
    run_result = None
    source_changed_during_run = False

    for record in report["candidates"]:
        identifier = record["connector"]["approvalId"]
        identity = canonical_sha256(record)
        old = prior.get(identifier, {})
        proof: dict[str, Any] = {"candidateId": identifier, "candidateSha256": identity}
        if not _matches_fixture(record, known):
            proof.update(status="unsupported", reason="no_exact_release_fixture")
            if identifier in stale:
                requalify.add(identifier)
        else:
            if fingerprints is None:
                fingerprints = _fixture_fingerprints(root)
            implementation, fixture = fingerprints
            proof.update(
                implementationSha256=implementation,
                fixtureSha256=fixture,
                pytestNodeId=_TEST_NODE_ID,
                executionEnvironment="local-source",
                runtimeImageExecuted=False,
                realProviderAccessed=False,
            )
            expected_phases = dict.fromkeys(_GMAIL_PHASES, "passed")
            if (
                old.get("status") == "fixture-qualified"
                and old.get("pytestExitCode") == 0
                and old.get("phases") == expected_phases
                and all(old.get(key) == value for key, value in proof.items())
            ):
                proof.update(status="fixture-qualified", pytestExitCode=0, phases=expected_phases)
                stale.discard(identifier)
            else:
                requalify.add(identifier)
                if run_result is None:
                    run_result = _fixture_results(root)
                    source_changed_during_run = _fixture_fingerprints(root) != fingerprints
                code, phases = run_result
                passing = code == 0 and phases == expected_phases
                outcome = "fixture-qualified" if passing else "failed"
                if source_changed_during_run:
                    outcome = "stale"
                proof.update(
                    status=outcome,
                    pytestExitCode=code,
                    phases=phases,
                )
        evidence[identifier] = proof

    report["fixtureEvidence"] = evidence
    report.setdefault("coverage", {})["fixtureOutcomes"] = dict(
        sorted(Counter(item["status"] for item in evidence.values()).items())
    )
    report.setdefault("changes", {}).update(
        requalify=sorted(requalify), staleFixtureEvidence=sorted(stale)
    )
