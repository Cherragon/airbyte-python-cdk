#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from airbyte_cdk.cli.connector_qualification.artifacts import (
    MAX_CATALOGUE,
    MAX_DOCUMENT,
    InspectionError,
    read_json,
    read_yaml,
)
from airbyte_cdk.cli.connector_qualification.catalogue import inspect_catalogue
from airbyte_cdk.cli.connector_qualification.evidence import qualify_fixtures
from airbyte_cdk.cli.connector_qualification.material_inspection import MaterialInventory
from airbyte_cdk.cli.connector_qualification.profiles import (
    AccountCapabilities,
    CredentialProfile,
    RuntimeRelease,
)


def _bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise InspectionError("qualification_input_size_limit")
    return data


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Inspect published Airbyte connector releases and emit qualification candidates."
    )
    parser.add_argument("--registry", choices=("oss", "cloud"), default="oss")
    parser.add_argument(
        "--catalogue", type=Path, help="Use a saved official registry JSON snapshot."
    )
    parser.add_argument("--pin", action="append", default=[], metavar="IMAGE:TAG[@SHA256]")
    parser.add_argument(
        "--profiles",
        action="append",
        type=Path,
        default=[],
        help="Platform CredentialProfile YAML containing known Account bindings.",
    )
    parser.add_argument(
        "--account-capabilities",
        type=Path,
        help="Public, versioned description of installed Account OAuth capabilities (YAML).",
    )
    parser.add_argument(
        "--material-inventory",
        type=Path,
        help="Exact release and branch inputs for material profile generation (JSON).",
    )
    parser.add_argument("--runtime", type=Path, help="Exact Platform ManagedRuntimeRelease JSON.")
    parser.add_argument(
        "--cache", type=Path, help="Directory for digest-verified public OCI content."
    )
    parser.add_argument(
        "--previous", type=Path, help="Compare candidates against a previous report."
    )
    parser.add_argument(
        "--qualify-fixtures",
        action="store_true",
        help="Run applicable, version-bound pytest fixtures in this source checkout.",
    )
    parser.add_argument(
        "--offline-oci",
        action="store_true",
        help="Replay OCI digests from --previous using --cache, without contacting the image registry.",
    )
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--output", type=Path, help="Write JSON atomically to this path.")
    args = parser.parse_args(argv)

    try:
        profiles: dict[str, CredentialProfile] = {}
        for path in args.profiles:
            input_profiles = read_yaml(_bounded(path, MAX_DOCUMENT))
            if not isinstance(input_profiles, list):
                raise InspectionError("profiles_file_requires_yaml_list")
            for raw_profile in input_profiles:
                profile = CredentialProfile.parse_obj(raw_profile)
                other = profiles.setdefault(profile.id, profile)
                if other.document() != profile.document():
                    raise InspectionError("conflicting_profile_id")
        capabilities = (
            AccountCapabilities.parse_obj(
                read_yaml(_bounded(args.account_capabilities, MAX_DOCUMENT))
            )
            if args.account_capabilities
            else None
        )
        previous = read_json(_bounded(args.previous, MAX_CATALOGUE)) if args.previous else None
        report = inspect_catalogue(
            catalogue=read_json(_bounded(args.catalogue, MAX_CATALOGUE))
            if args.catalogue
            else None,
            profiles=profiles.values(),
            oauth_capabilities=capabilities.oauth if capabilities else (),
            material_inventory=MaterialInventory.parse_raw(
                _bounded(args.material_inventory, MAX_CATALOGUE)
            )
            if args.material_inventory
            else None,
            runtime=RuntimeRelease.parse_raw(_bounded(args.runtime, MAX_DOCUMENT))
            if args.runtime
            else None,
            pins=args.pin,
            cache=args.cache,
            workers=args.workers,
            channel=args.registry,
            previous=previous,
            offline_oci=args.offline_oci,
        )
        if args.qualify_fixtures:
            qualify_fixtures(report, previous=previous)
        encoded = (
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
        )
        if args.output:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=args.output.parent, delete=False
            ) as handle:
                temp = Path(handle.name)
                try:
                    handle.write(encoded)
                    handle.flush()
                    temp.replace(args.output)
                finally:
                    temp.unlink(missing_ok=True)
        else:
            sys.stdout.write(encoded)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
