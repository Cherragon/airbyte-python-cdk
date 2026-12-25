#!/usr/bin/env python3
#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#
"""Rebuild a published low-code connector on a local base image, for local use only.

The published manifest.yaml and components.py (when the connector has one) are copied byte for byte.
Their digests, and the base image's, are written to the image's labels and printed as JSON.

Usage: build_managed_connector.py CONNECTOR VERSION BASE_IMAGE TAG
Example: build_managed_connector.py source-gmail 1.0.2 \
    cherragon/source-declarative-manifest:managed-local cherragon/source-gmail:managed-local
"""

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

SOURCE = "https://connectors.airbyte.com/files/metadata/airbyte"
PACKAGE = "/airbyte/integration_code/source_declarative_manifest"
LABEL = "io.cherragon.connector"


def download(url: str, *, optional: bool = False) -> Optional[bytes]:
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            return bytes(response.read())
    except urllib.error.HTTPError as error:
        if optional and error.code == 404:
            return None
        raise


def docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.strip()


def digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def build(connector: str, version: str, base_image: str, tag: str) -> dict[str, object]:
    manifest = download(f"{SOURCE}/{connector}/{version}/manifest.yaml")
    components = download(f"{SOURCE}/{connector}/{version}/components.py", optional=True)
    files = {"manifest.yaml": manifest, "components.py": components}
    contents = {name: content for name, content in files.items() if content is not None}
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
