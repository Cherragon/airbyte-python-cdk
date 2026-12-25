#!/usr/bin/env python3
#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#
"""Rebuild a published low-code connector on a local base image, for local use only.

The published manifest.yaml and components.py (when the connector has one) are copied byte for byte.
Their digests, and the base image's, are written to the image's labels and printed as JSON. The
connector's metadata.yaml says whether it has custom code, which is published as components.zip.

Run it with the project's environment, for example with `poetry run`.

Usage: build_managed_connector.py CONNECTOR VERSION BASE_IMAGE TAG
Example: build_managed_connector.py source-gmail 1.0.2 \
    cherragon/source-declarative-manifest:managed-local cherragon/source-gmail:managed-local
"""

import argparse
import base64
import hashlib
import io
import json
import re
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path

import yaml

SOURCE = "https://connectors.airbyte.com/files/metadata/airbyte"
PACKAGE = "/airbyte/integration_code/source_declarative_manifest"
LABEL = "io.cherragon.connector"
CUSTOM_CODE_REFERENCE = b"source_declarative_manifest.components."


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:
        return bytes(response.read())


def published_files(connector: str, version: str) -> dict[str, bytes]:
    """The connector's manifest.yaml, and its components.py when its metadata says it has one."""
    url = f"{SOURCE}/{connector}/{version}"
    files = {"manifest.yaml": download(f"{url}/manifest.yaml")}
    metadata = yaml.safe_load(download(f"{url}/metadata.yaml"))["data"]
    components = (metadata.get("generated") or {}).get("pythonComponents") or {}
    if not components.get("required"):
        if CUSTOM_CODE_REFERENCE in files["manifest.yaml"]:
            raise SystemExit("The manifest uses custom code, but the metadata does not list any.")
        return files

    archive = download(f"{url}/components.zip")
    if base64.b64encode(hashlib.sha256(archive).digest()).decode() != components["sha256"]:
        raise SystemExit("components.zip does not match the checksum in the connector's metadata.")
    with zipfile.ZipFile(io.BytesIO(archive)) as contents:
        if contents.read("manifest.yaml") != files["manifest.yaml"]:
            raise SystemExit("components.zip was published with a different manifest.yaml.")
        files["components.py"] = contents.read("components.py")
    return files


def docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.strip()


def digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def build(connector: str, version: str, base_image: str, tag: str) -> dict[str, object]:
    contents = published_files(connector, version)
    inputs = {name: digest(content) for name, content in contents.items()}
    base_id = docker("image", "inspect", base_image, "--format", "{{.Id}}")

    labels = {
        "name": f"airbyte/{connector}",
        "version": version,
        "base-image-id": base_id,
        **{f"{name}.digest": value for name, value in inputs.items()},
    }
    with tempfile.TemporaryDirectory() as directory:
        for name, content in contents.items():
            (Path(directory) / name).write_bytes(content)
        dockerfile = [
            f"FROM {base_image}",
            f"COPY --chown=1000:1000 {' '.join(contents)} {PACKAGE}/",
            *(f'LABEL {LABEL}.{name}="{value}"' for name, value in labels.items()),
        ]
        (Path(directory) / "Dockerfile").write_text("\n".join(dockerfile) + "\n")
        docker("build", "--quiet", "--tag", tag, directory)

    # Read the files back from the image, so the record describes what was built.
    paths = [f"{PACKAGE}/{name}" for name in contents]
    listing = docker("run", "--rm", "--network", "none", "--entrypoint", "sha256sum", tag, *paths)
    built = {Path(path).name: f"sha256:{sha}" for sha, path in map(str.split, listing.splitlines())}
    if built != inputs:
        raise SystemExit(f"The image's files differ from the published ones: {built} != {inputs}")
    return {
        "connector": f"airbyte/{connector}",
        "version": version,
        "inputs": inputs,
        "base_image": base_image,
        "base_image_id": base_id,
        "image": tag,
        "image_id": docker("image", "inspect", tag, "--format", "{{.Id}}"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("connector")
    parser.add_argument("version")
    parser.add_argument("base_image")
    parser.add_argument("tag")
    args = parser.parse_args()
    if not re.fullmatch(r"source-[a-z0-9-]+", args.connector):
        parser.error("CONNECTOR must look like source-gmail")
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        parser.error("VERSION must look like 1.0.2")
    print(json.dumps(build(args.connector, args.version, args.base_image, args.tag), indent=2))


if __name__ == "__main__":
    main()
