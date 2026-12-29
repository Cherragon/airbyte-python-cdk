#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from jinja2 import TemplateError
from jsonschema.exceptions import SchemaError, UnknownType
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from pydantic.v1 import ValidationError
from referencing.exceptions import Unresolvable

from airbyte_cdk.cli.connector_qualification.artifacts import (
    CATALOGUE_URL,
    IMAGE_REPOSITORY,
    MANIFEST_PATH,
    MAX_CATALOGUE,
    MAX_DOCUMENT,
    METADATA_URL,
    TAG,
    ContentCache,
    DockerImage,
    InspectionError,
    airbyte_metadata,
    fetch,
    read_json,
    read_yaml,
    sha256,
)
from airbyte_cdk.cli.connector_qualification.inspection import (
    classify,
    derive_oauth_profile,
    managed_paths,
    profile_matches,
    selector_config,
)
from airbyte_cdk.cli.connector_qualification.material_inspection import (
    VERIFIED_MATERIAL_BASE_IMAGES,
    MaterialInventory,
    MaterialOption,
    inspect_material_profile,
)
from airbyte_cdk.cli.connector_qualification.profiles import (
    DIGEST_PATTERN,
    CredentialProfile,
    OAuthCapability,
    ProfileValidationError,
    RuntimeRelease,
    candidate,
    canonical_sha256,
)
from airbyte_cdk.cli.connector_qualification.schema import (
    SchemaDialectError,
    include_manifest_options,
    schema_options,
    validate_connection_schema,
)
from airbyte_cdk.sources.declarative.auth.managed_auth_policy import (
    REQUEST_AUTHORIZATION_HEADER,
    ManagedAuthPolicy,
)
from airbyte_cdk.sources.declarative.auth.managed_oauth import ManagedCredentialsError
from airbyte_cdk.sources.declarative.concurrent_declarative_source import (
    get_declarative_component_schema,
    resolve_manifest,
    validate_manifest,
)
from airbyte_cdk.sources.declarative.parsers.custom_exceptions import (
    CircularReferenceException,
    UndefinedReferenceException,
)
from airbyte_cdk.utils.traced_exception import AirbyteTracedException


@dataclass(frozen=True)
class Release:
    repository: str
    tag: str
    definition_id: str | None
    entry: dict[str, Any]
    pinned_digest: str | None = None

    @property
    def image(self) -> str:
        return f"{self.repository}:{self.tag}"


def _definition_id(entry: Mapping[str, Any]) -> str | None:
    value = entry.get("sourceDefinitionId")
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def discover(
    catalogue: dict[str, Any], pins: Iterable[str]
) -> tuple[list[Release], list[dict[str, Any]]]:
    records = catalogue.get("sources")
    if not isinstance(records, list):
        raise InspectionError("catalogue_sources_unavailable")
    if len(records) > 10_000:
        raise InspectionError("catalogue_entry_limit")
    releases: dict[str, Release] = {}
    unknown: list[dict[str, Any]] = []
    for entry in records:
        if not isinstance(entry, dict):
            unknown.append({"reason": "invalid_catalogue_entry"})
            continue
        repo = entry.get("dockerRepository")
        tag = entry.get("dockerImageTag")
        if not isinstance(repo, str) or not isinstance(tag, str):
            unknown.append(
                {"definitionId": _definition_id(entry), "reason": "missing_release_image"}
            )
            continue
        release = Release(repo, tag, _definition_id(entry), entry)
        previous = releases.get(release.image)
        if previous is not None and previous != release:
            raise InspectionError("conflicting_catalogue_release")
        releases[release.image] = release

    by_repo: dict[str, set[str | None]] = defaultdict(set)
    for release in releases.values():
        by_repo[release.repository].add(release.definition_id)
    for pin in pins:
        name, _, digest = pin.partition("@")
        repo, _, tag = name.rpartition(":")
        if (
            not IMAGE_REPOSITORY.fullmatch(repo)
            or not TAG.fullmatch(tag)
            or tag.lower() == "latest"
            or (digest and not DIGEST_PATTERN.fullmatch(digest))
        ):
            raise InspectionError("invalid_release_pin")
        if name in releases:
            previous = releases[name]
            if previous.pinned_digest and digest and previous.pinned_digest != digest:
                raise InspectionError("conflicting_release_pin")
            releases[name] = Release(
                repo, tag, previous.definition_id, previous.entry, digest or previous.pinned_digest
            )
        else:
            ids = by_repo[repo]
            releases[name] = Release(
                repo, tag, next(iter(ids)) if len(ids) == 1 else None, {}, digest or None
            )
    return [releases[key] for key in sorted(releases)], unknown


def _available_spec(entry: Mapping[str, Any]) -> dict[str, Any] | None:
    spec = entry.get("spec")
    return (
        spec
        if isinstance(spec, dict) and isinstance(spec.get("connectionSpecification"), dict)
        else None
    )


def _public_release_entry(release: Release, channel: str) -> dict[str, Any]:
    if release.entry:
        return release.entry
    entry = read_json(
        fetch(f"{METADATA_URL}/{release.repository}/{release.tag}/{channel}.json", MAX_DOCUMENT)
    )
    if (
        entry.get("dockerRepository") != release.repository
        or entry.get("dockerImageTag") != release.tag
        or _definition_id(entry) is None
        or (release.definition_id is not None and release.definition_id != _definition_id(entry))
    ):
        raise InspectionError("release_registry_entry_mismatch")
    return entry


def _allowed_hosts(entry: Mapping[str, Any]) -> set[str]:
    declaration = entry.get("allowedHosts")
    hosts = declaration.get("hosts") if isinstance(declaration, dict) else None
    return (
        {host.lower() for host in hosts if isinstance(host, str)}
        if isinstance(hosts, list)
        else set()
    )


def _implementation(entry: Mapping[str, Any]) -> str:
    languages = {"manifest-only": "declarative", "python": "python", "java": "java"}
    language = entry.get("language")
    return languages.get(language, "unknown") if isinstance(language, str) else "unknown"


def _base_image(metadata: Mapping[str, Any]) -> str | None:
    options = metadata.get("connectorBuildOptions")
    base_image = options.get("baseImage") if isinstance(options, dict) else None
    return base_image if isinstance(base_image, str) else None


def _profile_failure(error: Exception) -> str:
    if isinstance(error, (InspectionError, ProfileValidationError)):
        return str(error)
    if isinstance(error, ManagedCredentialsError):
        # ManagedAuthPolicy emits fixed, secret-free internal diagnostics.
        return error.internal_message or "unsupported_managed_authentication"
    return "unsupported_managed_authentication"


_PROFILE_ERRORS = (
    ValueError,
    KeyError,
    TypeError,
    ValidationError,
    TemplateError,
    SchemaError,
    UnknownType,
    Unresolvable,
    AirbyteTracedException,
)


class CatalogueInspector:
    def __init__(
        self,
        profiles: Iterable[CredentialProfile],
        runtime: RuntimeRelease | None,
        oauth_capabilities: Iterable[OAuthCapability],
        cache: ContentCache,
        channel: str,
        material_inventory: MaterialInventory | None = None,
        offline_digests: Mapping[str, str] | None = None,
    ):
        self.profiles: dict[str, list[CredentialProfile]] = defaultdict(list)
        for profile in sorted(profiles, key=lambda value: value.id):
            self.profiles[profile.source_definition_id].append(profile)
        self.runtime = runtime
        self.oauth_capabilities = tuple(oauth_capabilities)
        self.material_options: dict[str, list[MaterialOption]] = defaultdict(list)
        self.material_kinds = material_inventory.account_kinds if material_inventory else set()
        if material_inventory:
            for item in material_inventory.options:
                self.material_options[item.source_image].append(item)
        self.offline_digests = offline_digests
        self.cache = cache
        self.channel = channel
        self.manifest_schema = get_declarative_component_schema()

    def inspect(self, release: Release) -> dict[str, Any]:
        report: dict[str, Any] = {
            "definitionId": release.definition_id,
            "sourceImage": release.image,
            "options": [],
            "candidates": [],
            "issues": [],
        }
        issues: list[str] = report["issues"]
        if not IMAGE_REPOSITORY.fullmatch(release.repository) or not TAG.fullmatch(release.tag):
            issues.append("unsupported_release_image")
            return report

        try:
            entry = _public_release_entry(release, self.channel)
        except InspectionError as error:
            issues.append(str(error))
            entry = release.entry

        definition_id = _definition_id(entry) or release.definition_id
        implementation = _implementation(entry)
        report["definitionId"] = definition_id
        report["implementation"] = implementation
        profiles = self.profiles.get(definition_id or "", [])
        allowed_hosts = _allowed_hosts(entry)
        applicable_capabilities = [
            capability
            for capability in self.oauth_capabilities
            if allowed_hosts.intersection(capability.hosts)
        ]

        metadata = entry
        try:
            metadata, metadata_sha = airbyte_metadata(release.repository, release.tag)
            observed_id = metadata.get("definitionId")
            if definition_id is not None and observed_id != definition_id:
                issues.append("release_metadata_definition_mismatch")
                metadata = entry
            else:
                report["metadataSha256"] = metadata_sha
        except (ValueError, TypeError) as error:
            issues.append(
                str(error) if isinstance(error, InspectionError) else "metadata_hash_unsupported"
            )

        base_image = _base_image(metadata)
        report["baseCdkVersion"] = (
            base_image.split("/source-declarative-manifest:", 1)[1].partition("@")[0]
            if base_image and "/source-declarative-manifest:" in base_image
            else None
        )
        source_digest = None
        image = DockerImage(
            release.repository, self.cache, offline=self.offline_digests is not None
        )
        observed_digest: str | None
        try:
            if self.offline_digests is None:
                observed_digest = image.tag_digest(release.tag)
            else:
                observed_digest = self.offline_digests.get(release.image)
                if not observed_digest or not DIGEST_PATTERN.fullmatch(observed_digest):
                    raise InspectionError("offline_release_digest_unavailable")
                report["sourceDigestEvidence"] = "previous_report"
            if release.pinned_digest is not None and release.pinned_digest != observed_digest:
                raise InspectionError("pinned_release_digest_mismatch")
            source_digest = observed_digest
            report["sourceDigest"] = source_digest
        except InspectionError as error:
            issues.append(str(error))

        material_targets = self.material_options.get(release.image, [])
        material_verification_error = None
        manifest: dict[str, Any] | None = None
        manifest_sha = None
        verified_manifest_sha = None
        if implementation == "declarative":
            published = None
            try:
                published = fetch(
                    f"{METADATA_URL}/{release.repository}/{release.tag}/manifest.yaml",
                    MAX_DOCUMENT,
                )
            except InspectionError as error:
                issues.append(str(error))

            # Only candidate releases require the extra OCI layer reads. Other
            # entries can still report what their versioned manifest declares.
            if source_digest is not None and (
                any(p.mode == "RENEWABLE_TOKEN" for p in profiles)
                or (self.runtime is not None and applicable_capabilities)
            ):
                try:
                    _, image_doc = image.manifest(source_digest)
                    extracted = image.read_file(image_doc, MANIFEST_PATH)
                    if published is not None and extracted != published:
                        raise InspectionError("published_and_image_manifests_differ")
                    verified_manifest_sha = sha256(extracted)
                    published = extracted
                except InspectionError as error:
                    issues.append(str(error))
            if published is not None:
                manifest_sha = sha256(published)
                report["manifestSha256"] = manifest_sha
                report["manifestEvidence"] = (
                    "oci_digest" if verified_manifest_sha else "versioned_registry"
                )
                try:
                    definition = read_yaml(published)
                    if not isinstance(definition, dict):
                        raise InspectionError("invalid_manifest")
                    report["manifestCdkVersion"] = str(definition.get("version", "")) or None
                    manifest = resolve_manifest(definition, max_reference_nodes=120_000)
                    validate_manifest(manifest, self.manifest_schema)
                except (
                    InspectionError,
                    AirbyteTracedException,
                    CircularReferenceException,
                    UndefinedReferenceException,
                    JsonSchemaValidationError,
                    ValueError,
                    TypeError,
                    RecursionError,
                ):
                    issues.append("manifest_incompatible")
                    manifest = None

        spec = _available_spec(entry)
        if spec is None:
            issues.append("versioned_spec_unavailable")
            return report
        try:
            spec_sha = canonical_sha256(spec)
            report["specSha256"] = spec_sha
        except (ValueError, TypeError, RecursionError):
            spec_sha = None
            issues.append("spec_hash_unsupported")
        try:
            schema = validate_connection_schema(spec["connectionSpecification"])
            options = schema_options(schema)
            if manifest is not None:
                options = include_manifest_options(options, manifest)
        except SchemaDialectError as error:
            issues.append(str(error))
            return report
        except (SchemaError, UnknownType):
            issues.append("spec_schema_invalid")
            return report
        except (InspectionError, RecursionError, Unresolvable):
            issues.append("schema_auth_inspection_unsupported")
            return report
        if not options:
            issues.append("schema_auth_options_conflict")
            return report

        advertised = spec.get("advanced_auth") or spec.get("advancedAuth")
        advanced_auth = advertised if isinstance(advertised, dict) else {}
        for option in options:
            types: set[str] = set()
            auth_issue = None
            if manifest is not None:
                try:
                    types = ManagedAuthPolicy.inspect_authenticator_types(
                        manifest, selector_config(option.selectors)
                    )
                except _PROFILE_ERRORS:
                    auth_issue = "manifest_selector_unresolved"
            has_authorization_header = REQUEST_AUTHORIZATION_HEADER in types
            types.discard(REQUEST_AUTHORIZATION_HEADER)
            category = classify(option, types, advanced_auth)
            if has_authorization_header and category == "no_auth":
                category = "custom_authentication"
                auth_issue = "request_authorization_header_unprofiled"
            option_report: dict[str, Any] = {
                "selectors": option.selectors,
                "classification": category,
                "authenticatorTypes": sorted(types),
                "secretFields": sorted(option.secrets),
                "evidence": "inspected",
                "candidateIds": [],
                "unsupported": [auth_issue] if auth_issue else [],
            }
            report["options"].append(option_report)
            if category == "no_auth":
                option_report["status"] = "unmanaged"
                continue
            matches = []
            for profile in profiles:
                try:
                    if profile_matches(profile, option):
                        matches.append(profile)
                except _PROFILE_ERRORS as error:
                    option_report["unsupported"].append(_profile_failure(error))

            if (
                not matches
                and not option_report["unsupported"]
                and category == "oauth"
                and definition_id
                and applicable_capabilities
            ):
                try:
                    if manifest is None or not verified_manifest_sha:
                        raise InspectionError("renewable_runtime_or_original_manifest_unverified")
                    matches.append(
                        derive_oauth_profile(
                            definition_id=definition_id,
                            manifest=manifest,
                            option=option,
                            advanced_auth=advanced_auth,
                            capabilities=applicable_capabilities,
                            hosts=allowed_hosts,
                        )
                    )
                except _PROFILE_ERRORS as error:
                    option_report["unsupported"].append(_profile_failure(error))

            if not matches and material_targets and not option_report["unsupported"]:
                for target in material_targets:
                    if target.selectors != option.selectors or any(
                        type(value) is not type(option.selectors[path])
                        for path, value in target.selectors.items()
                    ):
                        continue
                    try:
                        if not source_digest or (
                            target.source_digest != source_digest
                            or target.spec_sha256 != spec_sha
                            or target.definition_id != definition_id
                            or "release_metadata_definition_mismatch" in issues
                        ):
                            raise InspectionError("material_inventory_release_mismatch")
                        if target.template in {"json_string", "json_object"}:
                            raise InspectionError("material_json_destination_unverified")
                        if category != "static_material":
                            raise InspectionError("material_selected_branch_not_static")
                        if (
                            not manifest
                            or not manifest_sha
                            or target.manifest_sha256 != manifest_sha
                        ):
                            raise InspectionError("material_inventory_manifest_unverified")
                        profile = inspect_material_profile(
                            target=target,
                            option=option,
                            manifest=manifest,
                            allowed_hosts=allowed_hosts,
                            account_kinds=self.material_kinds,
                        )
                        if (
                            not report.get("metadataSha256")
                            or base_image not in VERIFIED_MATERIAL_BASE_IMAGES
                        ):
                            raise InspectionError("material_original_transport_unverified")
                        if not verified_manifest_sha:
                            if material_verification_error is not None:
                                raise material_verification_error
                            try:
                                _, image_doc = image.manifest(source_digest)
                                extracted = image.read_file(image_doc, MANIFEST_PATH)
                                if sha256(extracted) != manifest_sha:
                                    raise InspectionError("published_and_image_manifests_differ")
                                verified_manifest_sha = manifest_sha
                                report["manifestEvidence"] = "oci_digest"
                            except InspectionError as error:
                                material_verification_error = error
                                raise
                        matches.append(profile)
                    except _PROFILE_ERRORS as error:
                        option_report["unsupported"].append(_profile_failure(error))

            for profile in matches:
                try:
                    if (
                        not source_digest
                        or not spec_sha
                        or "release_metadata_definition_mismatch" in issues
                    ):
                        raise InspectionError("release_identity_unverified")
                    runtime = self.runtime if profile.mode == "RENEWABLE_TOKEN" else None
                    paths = {}
                    if profile.mode == "RENEWABLE_TOKEN":
                        if implementation != "declarative":
                            raise InspectionError("native_renewal_unsupported")
                        if not runtime or manifest is None or not verified_manifest_sha:
                            raise InspectionError(
                                "renewable_runtime_or_original_manifest_unverified"
                            )
                        paths = managed_paths(manifest, profile, runtime.version, allowed_hosts)
                    record = candidate(
                        profile,
                        release.image,
                        source_digest,
                        spec_sha,
                        runtime,
                        verified_manifest_sha if runtime else None,
                        paths,
                        {
                            path: value
                            for path, value in option.selectors.items()
                            if path in profile.constant_fields
                        },
                    )
                    report["candidates"].append(record)
                    option_report["candidateIds"].append(record["connector"]["approvalId"])
                except _PROFILE_ERRORS as error:
                    option_report["unsupported"].append(_profile_failure(error))
            if option_report["candidateIds"]:
                option_report["status"] = "candidate"
            elif category == "native_unmanaged" and not auth_issue:
                option_report["status"] = "unmanaged"
                option_report["unsupported"].append("native_authentication_unverified")
            else:
                option_report["status"] = "unsupported"
                if not option_report["unsupported"]:
                    option_report["unsupported"].append(
                        "schema_auth_options_ambiguous"
                        if option.ambiguous
                        else "account_profile_unavailable"
                    )
        return report


def inspect_catalogue(
    *,
    catalogue: dict[str, Any] | None = None,
    profiles: Iterable[CredentialProfile] = (),
    runtime: RuntimeRelease | None = None,
    oauth_capabilities: Iterable[OAuthCapability] = (),
    pins: Iterable[str] = (),
    cache: Path | None = None,
    workers: int = 8,
    channel: str = "oss",
    previous: dict[str, Any] | None = None,
    material_inventory: MaterialInventory | None = None,
    offline_oci: bool = False,
) -> dict[str, Any]:
    if channel not in ("oss", "cloud") or not 1 <= workers <= 16:
        raise ValueError("Unsupported catalogue channel or worker count")
    if offline_oci and (previous is None or cache is None or catalogue is None):
        raise ValueError("Offline OCI replay requires a saved catalogue, previous report and cache")
    if runtime:
        runtime.check_pin()
    snapshot = (
        catalogue
        if catalogue is not None
        else read_json(
            fetch(CATALOGUE_URL.replace("oss_registry", f"{channel}_registry"), MAX_CATALOGUE)
        )
    )
    releases, unknown = discover(snapshot, pins)
    offline_digests = None
    if offline_oci and previous is not None:
        if previous.get("schemaVersion") != 1 or previous.get("registry") != channel:
            raise InspectionError("offline_release_report_mismatch")
        offline_digests = {}
        for row in previous.get("releases", []):
            name = row.get("sourceImage")
            digest = row.get("sourceDigest")
            if isinstance(name, str) and isinstance(digest, str):
                if name in offline_digests:
                    raise InspectionError("offline_release_report_mismatch")
                offline_digests[name] = digest
    inspector = CatalogueInspector(
        profiles,
        runtime,
        oauth_capabilities,
        ContentCache(cache),
        channel,
        material_inventory,
        offline_digests,
    )
    with ThreadPoolExecutor(max_workers=workers) as pool:
        reports = list(pool.map(inspector.inspect, releases))
    counts: Counter[str] = Counter()
    limitations: Counter[str] = Counter(entry["reason"] for entry in unknown)
    seen_candidates: dict[str, dict[str, Any]] = {}
    for report in reports:
        limitations.update(report["issues"])
        for option in report["options"]:
            counts[option["status"]] += 1
            limitations.update(option["unsupported"])
        for record in report.pop("candidates"):
            identifier = record["connector"]["approvalId"]
            if identifier in seen_candidates and seen_candidates[identifier] != record:
                raise InspectionError("conflicting_candidate_id")
            seen_candidates[identifier] = record

    result: dict[str, Any] = {
        "schemaVersion": 1,
        "registry": channel,
        "coverage": {
            "releasesDiscovered": len(releases) + len(unknown),
            "releasesWithOptions": sum(bool(report["options"]) for report in reports),
            "releasesWithImageDigest": sum("sourceDigest" in report for report in reports),
            "authenticationOptions": dict(sorted(counts.items())),
            "limitations": dict(sorted(limitations.items())),
        },
        "releases": reports,
        "unrecognizedEntries": unknown,
        "candidates": [seen_candidates[key] for key in sorted(seen_candidates)],
    }
    if previous is not None:
        prior = {item["connector"]["approvalId"]: item for item in previous.get("candidates", [])}
        result["changes"] = {
            "requalify": sorted(
                key for key, value in seen_candidates.items() if prior.get(key) != value
            ),
            "missing": sorted(prior.keys() - seen_candidates.keys()),
        }
    return result
