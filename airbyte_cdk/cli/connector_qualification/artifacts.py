#
# Copyright (c) 2026 Airbyte, Inc., all rights reserved.
#

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import random
import re
import tarfile
import tempfile
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, cast
from urllib.parse import urljoin, urlsplit

import requests
import yaml
from yaml import AliasEvent

from airbyte_cdk.cli.connector_qualification.profiles import DIGEST_PATTERN

CATALOGUE_URL = "https://connectors.airbyte.com/files/registries/v0/oss_registry.json"
METADATA_URL = "https://connectors.airbyte.com/files/metadata"
DOCKER_URL = "https://registry-1.docker.io/v2"
DOCKER_TOKEN_URL = "https://auth.docker.io/token"
IMAGE_REPOSITORY = re.compile(r"airbyte/source-[a-z0-9]+(?:[._-][a-z0-9]+)*")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
OCI_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
MANIFEST_PATH = "airbyte/integration_code/source_declarative_manifest/manifest.yaml"

MAX_CATALOGUE = 32 * 1024 * 1024
MAX_DOCUMENT = 2 * 1024 * 1024
MAX_LAYER = 16 * 1024 * 1024
MAX_UNCOMPRESSED_LAYER = 64 * 1024 * 1024


class InspectionError(ValueError):
    """An explicit, safe-to-report limitation in release inspection."""


class _BoundedYamlLoader(yaml.SafeLoader):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.nodes = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        self.nodes += 1
        if self.nodes > 120_000 or self.check_event(AliasEvent):  # type: ignore[no-untyped-call]
            raise InspectionError("yaml_expansion_limit")
        return super().compose_node(parent, index)


def read_yaml(data: bytes) -> Any:
    try:
        return yaml.load(data, Loader=_BoundedYamlLoader)
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        if isinstance(exc, InspectionError):
            raise
        raise InspectionError("invalid_yaml") from exc


def read_json(data: bytes) -> dict[str, Any]:
    try:
        result = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise InspectionError("invalid_json") from exc
    if not isinstance(result, dict):
        raise InspectionError("expected_json_object")
    return result


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ContentCache:
    """Store and read only exact verified, non-secret content by SHA-256."""

    def __init__(self, directory: Path | None):
        self.directory = directory

    def get(self, digest: str, limit: int) -> bytes | None:
        if not self.directory or not DIGEST_PATTERN.fullmatch(digest):
            return None
        path = self.directory / digest.removeprefix("sha256:")
        try:
            with path.open("rb") as handle:
                data = handle.read(limit + 1)
        except FileNotFoundError:
            return None
        if len(data) > limit or "sha256:" + sha256(data) != digest:
            raise InspectionError("invalid_cached_digest")
        return data

    def put(self, data: bytes) -> None:
        if self.directory is None:
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / sha256(data)
        if path.exists():
            return
        with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as handle:
            temp = Path(handle.name)
            try:
                handle.write(data)
                handle.flush()
                temp.replace(path)
            finally:
                temp.unlink(missing_ok=True)


def _retry_delay(retry_after: str | None, attempt: int) -> float:
    if retry_after:
        if retry_after.isdecimal():
            return float(int(retry_after[:12]))
        try:
            when = parsedate_to_datetime(retry_after)
            return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            pass
    return 0.5 * 2**attempt + random.uniform(0, 0.25)


def fetch(
    url: str,
    limit: int,
    *,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str] | None = None,
    deadline: float | None = None,
    blob_redirect: bool = False,
    digest_only: bool = False,
    auth: tuple[str, str] | None = None,
) -> bytes:
    """Bound reads, with separate limits for retries and blob redirects."""
    deadline = deadline if deadline is not None else time.monotonic() + 25
    retries = redirects = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise InspectionError("download_deadline")
        retry_after = None
        try:
            with requests.request(
                "HEAD" if digest_only else "GET",
                url,
                params=params,
                headers=headers,
                auth=auth,
                stream=True,
                allow_redirects=False,
                timeout=(min(4, remaining), min(8, remaining)),
            ) as response:
                if blob_redirect and response.is_redirect:
                    if redirects == 3:
                        raise InspectionError("blob_redirect_limit")
                    url = urljoin(url, response.headers["Location"])
                    redirected = urlsplit(url)
                    if (
                        redirected.scheme != "https"
                        or not redirected.hostname
                        or redirected.username
                        or redirected.password
                    ):
                        raise InspectionError("unsafe_blob_redirect")
                    headers = params = auth = None
                    redirects += 1
                    continue
                if response.status_code == 200:
                    if digest_only:
                        digest = response.headers.get("Docker-Content-Digest", "")
                        if not DIGEST_PATTERN.fullmatch(digest):
                            raise InspectionError("image_manifest_digest_unavailable")
                        if response.headers.get("Content-Type", "").split(";", 1)[
                            0
                        ] not in OCI_ACCEPT.split(", "):
                            raise InspectionError("unsupported_image_manifest")
                        return digest.encode("ascii")
                    chunks = bytearray()
                    for chunk in response.iter_content(64 * 1024):
                        if time.monotonic() > deadline:
                            raise InspectionError("download_deadline")
                        chunks.extend(chunk)
                        if len(chunks) > limit:
                            raise InspectionError("download_size_limit")
                    return bytes(chunks)
                status = response.status_code
                reason = "registry_rate_limited" if status == 429 else f"artifact_http_{status}"
                if status not in (429, 500, 502, 503, 504):
                    raise InspectionError(reason)
                if (
                    status == 429
                    and response.headers.get("RateLimit-Remaining", "").split(";", 1)[0] == "0"
                ):
                    raise InspectionError(reason)
                retry_after = response.headers.get("Retry-After")
        except (
            requests.Timeout,
            requests.ConnectionError,
            requests.exceptions.ChunkedEncodingError,
        ):
            reason = "artifact_unreachable"
        except requests.RequestException as exc:
            raise InspectionError("artifact_unreachable") from exc
        delay = _retry_delay(retry_after, retries)
        if retries == 3 or time.monotonic() + delay >= deadline:
            raise InspectionError(reason)
        time.sleep(delay)
        retries += 1


def airbyte_metadata(repository: str, tag: str) -> tuple[dict[str, Any], str]:
    raw = fetch(f"{METADATA_URL}/{repository}/{tag}/metadata.yaml", MAX_DOCUMENT)
    data = read_yaml(raw)
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        raise InspectionError("invalid_release_metadata")
    metadata = data["data"]
    if metadata.get("dockerRepository") != repository or str(metadata.get("dockerImageTag")) != tag:
        raise InspectionError("release_metadata_mismatch")
    return metadata, sha256(raw)


class _BoundedLayer:
    def __init__(self, data: gzip.GzipFile | io.BytesIO, deadline: float):
        self.data = data
        self.read_bytes = 0
        self.deadline = deadline

    def read(self, size: int) -> bytes:
        if time.monotonic() > self.deadline:
            raise InspectionError("layer_inspection_deadline")
        self.read_bytes += size
        if self.read_bytes > MAX_UNCOMPRESSED_LAYER:
            raise InspectionError("layer_expansion_limit")
        return self.data.read(size)


def _layer_member(data: bytes, filename: str, deadline: float) -> tuple[bytes | None, bool]:
    path = PurePosixPath(filename)
    blocked = {
        str(item.parent / (".wh." + item.name)) for item in (path, *path.parents) if item.name
    } | {str(parent / ".wh..wh..opq") for parent in path.parents}
    ancestors = {str(parent) for parent in path.parents}
    implicitly_removed = False
    overridden_ancestor = False
    found: bytes | None = None
    handle = io.BytesIO(data)
    reader = gzip.GzipFile(fileobj=handle) if data.startswith(b"\x1f\x8b") else handle
    try:
        # tarfile's streaming mode only calls read(n), while its annotation
        # also covers seekable and writable file objects.
        bounded = cast(BinaryIO, _BoundedLayer(reader, deadline))
        with reader, tarfile.open(fileobj=bounded, mode="r|") as archive:
            for member in archive:
                name = member.name.removeprefix("./").lstrip("/")
                implicitly_removed |= name in blocked
                overridden_ancestor |= name in ancestors and not member.isdir()
                if name != filename:
                    continue
                if found is not None or not member.isfile() or member.size > MAX_DOCUMENT:
                    raise InspectionError("unsafe_archive_member")
                content = archive.extractfile(member)
                if content is None:
                    raise InspectionError("missing_archive_member")
                found = content.read()
                if len(found) != member.size:
                    raise InspectionError("truncated_archive_member")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise InspectionError("invalid_oci_layer") from exc
    if overridden_ancestor:
        raise InspectionError("unsafe_archive_ancestor")
    return found, implicitly_removed


class DockerImage:
    """Inspect exact public OCI releases without launching a connector."""

    def __init__(
        self, repository: str, cache: ContentCache, timeout: float = 25, *, offline: bool = False
    ):
        if not IMAGE_REPOSITORY.fullmatch(repository):
            raise InspectionError("unsupported_image_repository")
        self.repository = repository
        self.cache = cache
        self.offline = offline
        self.deadline = time.monotonic() + timeout
        self._token: str | None = None

    def _request(
        self, kind: str, reference: str, limit: int, *, digest_only: bool = False
    ) -> bytes:
        if self.offline:
            raise InspectionError("oci_cache_miss")
        if self._token is None:
            username = os.environ.get("DOCKER_HUB_USERNAME")
            token_secret = os.environ.get("DOCKER_HUB_TOKEN")
            if bool(username) != bool(token_secret):
                raise InspectionError("registry_credentials_incomplete")
            token = read_json(
                fetch(
                    DOCKER_TOKEN_URL,
                    MAX_DOCUMENT,
                    auth=(username, token_secret) if username and token_secret else None,
                    params={
                        "service": "registry.docker.io",
                        "scope": f"repository:{self.repository}:pull",
                    },
                    deadline=self.deadline,
                )
            ).get("token")
            if not isinstance(token, str) or not token:
                raise InspectionError("registry_authorization_unavailable")
            self._token = token
        return fetch(
            f"{DOCKER_URL}/{self.repository}/{kind}/{reference}",
            limit,
            headers={"Accept": OCI_ACCEPT, "Authorization": f"Bearer {self._token}"},
            deadline=self.deadline,
            blob_redirect=kind == "blobs",
            digest_only=digest_only,
        )

    def tag_digest(self, tag: str) -> str:
        if not TAG.fullmatch(tag) or tag.lower() == "latest":
            raise InspectionError("unsupported_image_tag")
        return self._request("manifests", tag, 0, digest_only=True).decode("ascii")

    def manifest(self, reference: str) -> tuple[str, dict[str, Any]]:
        pinned = bool(DIGEST_PATTERN.fullmatch(reference))
        if not pinned and (not TAG.fullmatch(reference) or reference.lower() == "latest"):
            raise InspectionError("unsupported_image_tag")
        data = self.cache.get(reference, MAX_DOCUMENT) if pinned else None
        if data is None:
            data = self._request("manifests", reference, MAX_DOCUMENT)
        digest = "sha256:" + sha256(data)
        if pinned and digest != reference:
            raise InspectionError("image_manifest_digest_mismatch")
        document = read_json(data)
        if document.get("schemaVersion") != 2:
            raise InspectionError("unsupported_image_manifest")
        self.cache.put(data)
        return digest, document

    def _layers(self, image: dict[str, Any]) -> list[dict[str, Any]]:
        layers = image.get("layers")
        if not isinstance(layers, list) or not layers or len(layers) > 128:
            raise InspectionError("invalid_image_layers")
        if not all(isinstance(layer, dict) for layer in layers):
            raise InspectionError("invalid_image_layers")
        return layers

    def _file(self, image: dict[str, Any], filename: str) -> bytes:
        for layer in reversed(self._layers(image)[-12:]):
            digest = layer.get("digest")
            size = layer.get("size")
            if not isinstance(digest, str) or not DIGEST_PATTERN.fullmatch(digest):
                raise InspectionError("invalid_layer_digest")
            if not isinstance(size, int) or size < 0 or size > MAX_LAYER:
                raise InspectionError("layer_size_limit")
            data = self.cache.get(digest, size)
            if data is None:
                data = self._request("blobs", digest, size)
                if len(data) != size or "sha256:" + sha256(data) != digest:
                    raise InspectionError("layer_digest_mismatch")
                self.cache.put(data)
            found, removed = _layer_member(data, filename, self.deadline)
            if found is not None:
                return found
            if removed:
                break
        raise InspectionError("image_file_unavailable")

    def read_file(self, image: dict[str, Any], filename: str) -> bytes:
        members = image.get("manifests")
        if members is None:
            return self._file(image, filename)
        if not isinstance(members, list) or len(members) > 20:
            raise InspectionError("invalid_image_index")
        references = []
        for member in members:
            if not isinstance(member, dict) or not isinstance(member.get("platform"), dict):
                raise InspectionError("invalid_image_platform")
            platform = member["platform"]
            if platform.get("os") == "linux" and platform.get("architecture") in ("amd64", "arm64"):
                digest = member.get("digest")
                if not isinstance(digest, str) or not DIGEST_PATTERN.fullmatch(digest):
                    raise InspectionError("invalid_platform_digest")
                references.append(digest)
        if not references or len(references) > 4:
            raise InspectionError("unsupported_image_platform")
        files = {
            self._file(self.manifest(digest)[1], filename) for digest in sorted(set(references))
        }
        if len(files) != 1:
            raise InspectionError("platform_image_files_disagree")
        return files.pop()
