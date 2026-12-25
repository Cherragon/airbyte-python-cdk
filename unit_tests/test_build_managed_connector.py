#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

import base64
import hashlib
import importlib.util
import io
import urllib.error
import zipfile
from pathlib import Path

import pytest
import yaml

SCRIPT = Path(__file__).parent.parent / "bin" / "build_managed_connector.py"
MANIFEST = b"type: DeclarativeSource\n"
CUSTOM_MANIFEST = b"class_name: source_declarative_manifest.components.Login\n"
COMPONENTS = b"class Login: ...\n"


@pytest.fixture
def script(tmp_path):
    spec = importlib.util.spec_from_file_location("build_managed_connector", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.SOURCE = tmp_path.as_uri()
    return module


def publish(directory, manifest, *, archive=None, components=None):
    """Write a connector's published files, in the layout of the connector registry."""
    release = directory / "source-example" / "1.0.0"
    release.mkdir(parents=True)
    (release / "manifest.yaml").write_bytes(manifest)
    generated = {"pythonComponents": components} if components else {}
    (release / "metadata.yaml").write_text(yaml.safe_dump({"data": {"generated": generated}}))
    if archive:
        (release / "components.zip").write_bytes(archive)


def zipped(manifest):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("components.py", COMPONENTS)
        archive.writestr("manifest.yaml", manifest)
    return buffer.getvalue()


def listed(archive):
    checksum = base64.b64encode(hashlib.sha256(archive).digest()).decode()
    return {"required": True, "sha256": checksum}


def test_a_connector_without_custom_code(script, tmp_path):
    publish(tmp_path, MANIFEST)
    assert script.published_files("source-example", "1.0.0") == {"manifest.yaml": MANIFEST}


def test_a_connector_with_custom_code(script, tmp_path):
    archive = zipped(CUSTOM_MANIFEST)
    publish(tmp_path, CUSTOM_MANIFEST, archive=archive, components=listed(archive))
    assert script.published_files("source-example", "1.0.0") == {
        "manifest.yaml": CUSTOM_MANIFEST,
        "components.py": COMPONENTS,
    }


def test_missing_custom_code_is_an_error(script, tmp_path):
    publish(tmp_path, CUSTOM_MANIFEST, components=listed(zipped(CUSTOM_MANIFEST)))
    with pytest.raises(urllib.error.URLError):
        script.published_files("source-example", "1.0.0")


def test_unlisted_custom_code_is_an_error(script, tmp_path):
    publish(tmp_path, CUSTOM_MANIFEST)
    with pytest.raises(SystemExit, match="does not list any"):
        script.published_files("source-example", "1.0.0")


def test_a_wrong_checksum_is_an_error(script, tmp_path):
    archive = zipped(CUSTOM_MANIFEST)
    publish(tmp_path, CUSTOM_MANIFEST, archive=archive, components=listed(archive + b"x"))
    with pytest.raises(SystemExit, match="checksum"):
        script.published_files("source-example", "1.0.0")


def test_a_different_manifest_is_an_error(script, tmp_path):
    archive = zipped(MANIFEST)
    publish(tmp_path, CUSTOM_MANIFEST, archive=archive, components=listed(archive))
    with pytest.raises(SystemExit, match="different manifest"):
        script.published_files("source-example", "1.0.0")
