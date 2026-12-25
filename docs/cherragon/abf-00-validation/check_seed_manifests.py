"""Validate every manifest-only connector seeded by the platform against the installed CDK's schema.

Usage: check_seed_manifests.py PLATFORM_REPO/airbyte-config/specs/src/main/resources/seed/local_oss_registry.json
Run it with a Python that has the candidate airbyte-cdk installed. It downloads public manifests.
"""

import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from importlib.resources import files
from pathlib import Path

import yaml
from jsonschema.validators import validator_for

import airbyte_cdk
from airbyte_cdk.sources.declarative.parsers.manifest_component_transformer import (
    ManifestComponentTransformer,
)
from airbyte_cdk.sources.declarative.parsers.manifest_reference_resolver import (
    ManifestReferenceResolver,
)

SDM_IMAGE = "source-declarative-manifest:"
MANIFEST_URL = "https://connectors.airbyte.com/files/metadata/{}/{}/manifest.yaml"


def fetch(connector: tuple[str, str]) -> str:
    with urllib.request.urlopen(MANIFEST_URL.format(*connector), timeout=30) as response:
        return str(response.read().decode())


def main() -> None:
    schema_file = files("airbyte_cdk.sources.declarative") / "declarative_component_schema.yaml"
    schema = yaml.safe_load(schema_file.read_text())
    validator = validator_for(schema)(schema)
    connectors = [
        (source["dockerRepository"], source["dockerImageTag"])
        for source in json.loads(Path(sys.argv[1]).read_text())["sources"]
        if SDM_IMAGE in source.get("connectorBuildOptions", {}).get("baseImage", "")
    ]
    with ThreadPoolExecutor(12) as pool:
        manifests = list(pool.map(fetch, connectors))

    failures = []
    for connector, text in zip(connectors, manifests):
        manifest = yaml.safe_load(text)
        manifest.setdefault("type", "DeclarativeSource")
        manifest = ManifestReferenceResolver().preprocess_manifest(manifest)
        manifest = ManifestComponentTransformer().propagate_types_and_parameters("", manifest, {})
        if not validator.is_valid(manifest):
            failures.append(":".join(connector))
    print(f"CDK {airbyte_cdk.__version__}: {len(connectors)} manifests, {len(failures)} invalid")
    print("\n".join(sorted(failures)))


if __name__ == "__main__":
    main()
