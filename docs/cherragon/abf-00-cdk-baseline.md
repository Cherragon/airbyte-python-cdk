# ABF-00-C: Python CDK baseline

Investigated 2026-12-25 for ABF-PLAN-01 revision 0.6, section 2.1. Exact values are in [`abf-00-cdk-inputs.json`](abf-00-cdk-inputs.json). The platform half is [ABF-00-P](https://github.com/Cherragon/airbyte-platform/pull/1).

## 1. Summary

- **Proposed version: v7.53.0** (`e47853c69dda434e0e0e398dd79705aed3b4cbd4`), with v7.50.4 as the fallback. ABF-00-P proposes the same pair. This is not final until the joint review.
- **All three artifacts build from public inputs.** No private package or credential is needed.
- **The platform source pins 7.28.2 in three places.** Moving to 7.53.0 means changing all three together. The platform has not been compiled against the newer client.
- **Two upstream defects affect the manifest-server image.** It reports its version as `0.0.0`, and it ships development tools.
- **The platform can change the runtime on its own.** By default it picks the newest `source-declarative-manifest` image from Docker Hub.

## 2. Source and candidates

`Cherragon/airbyte-python-cdk` is a public GitHub fork of `airbytehq/airbyte-python-cdk`. On 2026-12-25 the base commit, upstream `main` and tag `v7.53.0` were the same commit, so the fork carries no changes of its own.

| Version | Commit                                     | Role                                        |
| ------- | ------------------------------------------ | ------------------------------------------- |
| 7.53.0  | `e47853c69dda434e0e0e398dd79705aed3b4cbd4` | Proposed; also the assigned base            |
| 7.50.4  | `0cda4f1454e83d11abb563013688aa523b7b7922` | Fallback; nearest full release after 7.50.1 |
| 7.50.1  | `9b547097da5e8c1eb3fefee4aceafa98cd7f2d39` | Manifest server in the platform 2.6.1 chart |
| 7.28.2  | `9cc7b80fe43dead1d3159261405642eeb58a8ec0` | Pinned by the platform source               |

Each commit is an ancestor of the one above it in this table.

Version 7.50.1 has an image but no tag or PyPI release. Its source is still certain: every file in the image's `airbyte_cdk/`, plus `poetry.lock` and `pyproject.toml`, has the same git blob hash as commit `9b547097`. The next closest commit differs in 8 files.

Tags are irregular. `v.7.28.2` and `v7.28.2` are the same commit, and `v7.5.50` is a mistyped release made between 7.49.0 and 7.50.4. Pin commits, not tags.

**Why 7.53.0 over 7.50.4.** The manifest-server code, its OpenAPI file and the root `Dockerfile` are identical. 7.53.0 adds these fixes (numbers are upstream pull requests):

- `orjson` replaced by `meteorjson` for VU#691395 (#1403)
- `nltk` update for CVE-2026-128135 (#1358)
- `pyjwt` 2.15.1 (#1377)
- date-only start dates in file-based sources on Python 3.13, the version in the images (#1367)

It also changes stock OAuth: a token refresh that returns 2xx but contains an error, or has no access token, is now treated as a failure (#1277).

## 3. Codebase

| Topic         | Finding at 7.53.0                                                                                       |
| ------------- | ------------------------------------------------------------------------------------------------------- |
| Python        | `>=3.11,<3.15`; CI tests 3.11 to 3.14; both images run 3.13                                             |
| Dependencies  | `pyproject.toml` in Poetry format; `poetry.lock` written by Poetry 2.5.1; every package comes from PyPI |
| Build backend | `poetry-dynamic-versioning`, which takes the version from the git tag                                   |
| Build command | `uv build` (used by the release workflow) or `poetry build`                                             |
| Extras        | `file-based`, `vector-db-based`, `sql`, `dev`, `manifest-server`                                        |
| Task runner   | Poe tasks in `pyproject.toml`; there is no Makefile                                                     |
| Node          | `package.json` is only used for the Prettier format check                                               |

### How the artifacts share a source

```text
git tag ──> version (poetry-dynamic-versioning)
airbyte_cdk/ ──┬─> wheel ──> source-declarative-manifest image
               │              (poetry.lock dependencies first, then the wheel)
               └─> manifest-server image
                              (poetry.lock dependencies, source copied in; no version)
declarative_component_schema.yaml ──> packaged in both; also read by the platform web app
manifest_server/openapi.yaml ───────> platform's generated Kotlin client
```

- **Version:** the wheel and the runtime image carry the release version. The manifest-server image does not (blocker B1).
- **Dependencies:** both images use the same `poetry.lock`. A plain `pip install airbyte-cdk` does not, and resolves newer versions.
- **Schema:** there is one source file. The Pydantic models are generated from it and then partly edited by hand (B5).

## 4. Build recipes

Build from a full clone. In a git worktree `.git` is only a pointer file, so version detection cannot work inside a container.

```bash
git clone https://github.com/Cherragon/airbyte-python-cdk.git cdk && cd cdk
git checkout --detach e47853c69dda434e0e0e398dd79705aed3b4cbd4
export VERSION=7.53.0
export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
```

**Wheel and source distribution**

```bash
POETRY_DYNAMIC_VERSIONING_BYPASS="$VERSION" uv build --python 3.13 --out-dir dist
shasum -a 256 dist/*.whl   # must equal pypi.wheel_sha256 in the inputs file
```

The wheel is reproducible: for all three candidates it was byte-identical to the one on PyPI. The source distribution is not, because the version step rewrites `pyproject.toml` and changes its timestamp. Verify the wheel by hash, and the source distribution by its contents.

**source-declarative-manifest** (needs exactly one wheel in `dist/`)

```bash
docker buildx build --platform linux/arm64 --load -t cherragon-local/source-declarative-manifest:$VERSION .
```

**manifest-server**

```bash
docker buildx build --platform linux/arm64 --load -f airbyte_cdk/manifest_server/Dockerfile \
  -t cherragon-local/manifest-server:$VERSION .
```

Upstream publishes both images for `linux/amd64` and `linux/arm64`. Only arm64 was built here. The arm64 7.53.0 runtime image built here has the same 104 Python packages and versions as Airbyte's published one.

Use a clean clone for the manifest-server image: its Dockerfile copies the whole directory, and `.dockerignore` excludes only `build` and `.venv`.

## 5. Compatibility

### Versions

The platform source is `63d665f6442d2b821fe3ed2a33b209c1b4132da3`, provisional until the joint review. ABF-00-P notes it was committed during the upstream CI compromise window, so reviewers may choose the earlier `1602d556e574b9bd60732a2828432d0a3343abd4`. All three CDK pins are 7.28.2 at both commits. The other platform findings here were checked only at the first.

| Consumer                                           | 7.28.2                   | 7.50.4           | 7.53.0           |
| -------------------------------------------------- | ------------------------ | ---------------- | ---------------- |
| Platform source pins (schema, client, chart)       | Match                    | Change 3 pins    | Change 3 pins    |
| Manifest server API used by the platform           | Pass                     | Pass             | Pass             |
| Platform token (HS256; `sub`, `typ`, `exp`)        | Accepted                 | Accepted         | Accepted         |
| No signing secret configured                       | **Allows every request** | Refuses with 503 | Refuses with 503 |
| 513 bundled manifest-only connectors, schema check | 10 invalid               | 1 invalid        | 1 invalid        |
| Runtime: spec, check, discover, read               | Pass                     | Pass             | Pass             |

The 10 connectors that fail on 7.28.2 are aircall, amplitude, ashby, braze, github, gmail, paypal-transaction, tiktok-marketing, twilio and zendesk-chat. Only braze 0.4.20 fails on the newer versions. Its base image is 6.60.12, and the cause was not investigated. This affects the manifest server and the Builder. Syncs use each connector's own image, so they are not affected.

### Declarative schema, 7.28.2 to 7.53.0

The change only adds: 8 new definitions, no removals and no newly required fields. Existing manifests stay valid, but a manifest that uses the new features needs the newer runtime. From 7.50.4 to 7.53.0 the only structural addition is `optional_extract_output`, which the platform's OAuth handler must process. The platform source does not contain that name, so do not use it yet.

The runtime is stricter in one case since 7.50.4. A `CursorPagination` whose `stop_condition` or `cursor_value` reads `page_size` without declaring one now fails when the connector is built. On 7.28.2 there is no such check. None of the 513 bundled manifests does this, but custom manifests might.

### Manifest server API, 7.28.2 to 7.53.0

- Three calls gain an optional `X-Airbyte-Builder-Request-Id` header. `RequestContext` gains two optional fields.
- In a generated Kotlin client, some fields change from `Any` to `Map<String, Any>` (`AirbyteStream.jsonSchema` and HTTP headers among them). This was compared with OpenAPI Generator 7.10.0, which may not be the platform's version.
- Tokens must now have an expiry. The platform's do.
- `/health` returns 200 even when the signing secret is missing, so health probes will not catch that.
- An invalid manifest still returns 400, but with a generic message and an error ID in place of the validation text. The Builder loses that detail.

### Rules the platform imposes on our images

- Versions must be plain `X.Y.Z`. The platform ignores a tag such as `7.53.0-cherragon.1`.
- The name `airbyte/source-declarative-manifest` is hard-coded in the platform. The manifest-server repository name can be set in the chart.
- Both images need `linux/amd64` and `linux/arm64` builds from the same commit, with an index digest for each. Put the Cherragon identity in image labels.
- The web app build downloads the declarative schema from the PyPI source distribution, and the web app looks up the latest `airbyte-cdk` on PyPI. An unpublished Cherragon version would need a platform change or a local schema file.
- One 7.x runtime does not replace the older ones. Of the 513 bundled connectors, 468 use a CDK 7 base image, 42 use CDK 6 and 3 use CDK 5, so those upstream images must stay available.
- The manifest-server version given to the job runner is the image tag, so the tag must be the true CDK version.
- The platform uses protocol library 0.19.0 and the CDK uses 0.17.1. ABF-00-P records support for protocol 0.0.0 to 0.3.0. No end-to-end platform run was made.

## 6. CI, publishing and licences

The workflows are Airbyte's and are not ready for Cherragon.

| Workflow                                           | Usable in the fork?                                                                                      |
| -------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Lint, unit tests, package build, image build check | Yes; they need no secrets                                                                                |
| `connector-tests.yml`                              | No; it calls Airbyte's workflow and needs its Google Cloud secrets                                       |
| `publish.yml`                                      | **Must not run as is.** A `v*` tag starts it, and it targets Airbyte's PyPI project and Docker Hub names |
| Slack, triage, welcome and Devin workflows         | No; they need Airbyte secrets                                                                            |

GitHub Actions is allowed in the fork's settings, but on 2026-12-25 GitHub listed no workflows and no runs there, and the pull request for this baseline started no checks. Forks usually need an administrator to enable workflows once in the Actions tab. Airbyte's publishing uses short-lived tokens tied to its own accounts, so a publish from the fork should be refused. That was not tested. Do not push `v*` tags to the fork until the workflow is replaced.

**Licences.** The CDK is MIT, so keep `LICENSE.txt` and its copyright notice in anything redistributed. Most packages in the images declare MIT, BSD or Apache licences. These need a licence review before images are distributed:

- `Unidecode` (GPL-2.0-or-later). It is a required dependency, which upstream marks "do not use" and plans to remove.
- `meteorjson`, `meteorjson-orjson` and `certifi` (MPL-2.0).
- `asyncio` and `pyproject-flake8`, which declare no licence. They are development tools and appear only in the manifest-server image.

This list comes from Python package metadata. It does not cover the operating system packages in the base images.

## 7. Validation procedure

The scripts in [`abf-00-validation/`](abf-00-validation) use a local mock API and fake credentials. Each mock stream accepts only its own stock authenticator: API key, bearer, basic or OAuth refresh.

**Package**

```bash
V=docs/cherragon/abf-00-validation
uv venv --python 3.13 .venv-abf
uv pip install --python .venv-abf/bin/python "dist/airbyte_cdk-$VERSION-py3-none-any.whl[manifest-server]"
.venv-abf/bin/python -c "import airbyte_cdk; print(airbyte_cdk.__version__)"   # 7.53.0
```

**Runtime: SPEC, CHECK, DISCOVER, READ and stock authentication**

```bash
python3.13 $V/mock_api.py 18765 &
python3.13 $V/make_fixtures.py /tmp/abf/host http://127.0.0.1:18765 7.28.2
python3.13 $V/make_fixtures.py /tmp/abf/docker http://host.docker.internal:18765 7.28.2
python3.13 $V/check_connector_ops.py /tmp/abf/host .venv-abf/bin/source-declarative-manifest
python3.13 $V/check_connector_ops.py /fx docker run --rm --add-host host.docker.internal:host-gateway \
  -v /tmp/abf/docker:/fx:ro cherragon-local/source-declarative-manifest:$VERSION
```

**Manifest server: validation, test read and token rules**

```bash
SECRET=local-test-secret-0123456789abcdef0123456789
docker run -d --rm --name abf-ms -p 127.0.0.1:18801:8080 --add-host host.docker.internal:host-gateway \
  -e AB_JWT_SIGNATURE_SECRET=$SECRET cherragon-local/manifest-server:$VERSION
docker run -d --rm --name abf-ms-open -p 127.0.0.1:18802:8080 cherragon-local/manifest-server:$VERSION
# wait until both /health/ endpoints answer
python3.13 $V/check_manifest_server.py http://localhost:18801 /tmp/abf/docker $SECRET
python3.13 $V/check_manifest_server.py http://localhost:18802 /tmp/abf/docker
```

**Schema and platform manifests**

```bash
poetry install --all-extras                      # Poetry 2.5.1
poetry run poe openapi-generate && git diff --exit-code airbyte_cdk/manifest_server/openapi.yaml
poetry run poe assemble && git diff --stat       # differences expected, see B5; then restore the file
.venv-abf/bin/python $V/check_seed_manifests.py \
  ../airbyte-platform/airbyte-config/specs/src/main/resources/seed/local_oss_registry.json
```

**Upstream suite**

```bash
poetry check
poetry run ruff check . && poetry run ruff format --check .
poetry run mypy --config-file mypy.ini --python-version 3.11 airbyte_cdk
TZ=UTC poetry run pytest -m "not linting and not super_slow and not flaky"
# focused: authentication
TZ=UTC poetry run pytest unit_tests/sources/declarative/auth unit_tests/sources/streams/http/requests_native_auth
```

### Results on 2026-12-25

Run on macOS arm64 with Python 3.13, and in linux/arm64 containers.

| Check                                 | 7.28.2                                                                       | 7.50.4   | 7.53.0                             |
| ------------------------------------- | ---------------------------------------------------------------------------- | -------- | ---------------------------------- |
| Wheel identical to PyPI               | Pass                                                                         | Pass     | Pass                               |
| Both images build                     | Pass                                                                         | Pass     | Pass                               |
| Connector operations, wheel and image | Pass                                                                         | Pass     | Pass                               |
| Manifest server API calls             | Pass                                                                         | Pass     | Pass                               |
| Manifest server token rules           | Fails: accepts tokens without expiry, and all requests when no secret is set | Pass     | Pass                               |
| OpenAPI regeneration, no difference   | Pass                                                                         | Not run  | Pass                               |
| Lint, format, types                   | Not run                                                                      | Not run  | Pass                               |
| Unit suite                            | Incomplete                                                                   | Failures | 7,105 passed, 1 failed, 42 skipped |

- **7.53.0:** the suite was run in nine parallel parts. The one failure, `test_output_reaches_pipe_before_process_exit`, waits on a process and passed 3 of 3 times alone. The wheel also installed and imported on Python 3.11, 3.12 and 3.14.
- **7.50.4:** two `test_parse_start_date` cases fail on Python 3.13. `test_per_partition_cursor_within_limit` and `csv_multi_stream` fail intermittently. All of these pass on 7.53.0.
- **7.28.2:** the same tests fail except `csv_multi_stream`, one pagination test fails depending on test order, and one test part crashed the Python process on this Mac both times. The cause was not found, so there is no full result.
- **Types:** use `--python-version 3.11`, as CI does. Under Python 3.13, mypy reports 52 errors.
- **Local time zone:** two date tests fail when the machine's zone is named GMT, which is why the commands set `TZ=UTC`.

## 8. Blockers and proposed resolutions

| ID  | Issue                                                                                                                                     | Proposed resolution                                                                                              | Owner        |
| --- | ----------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------ |
| B1  | The manifest-server image reports CDK version `0.0.0`. Airbyte's published 7.28.2 and 7.53.0 images do too.                               | Install the release wheel in the image, as the runtime image does. Until then identify images by tag and digest. | ABF-01-C     |
| B2  | The manifest-server image includes `pytest`, `mypy`, `ruff` and `dagger-io`.                                                              | Install only main dependencies and the `manifest-server` extra.                                                  | ABF-01-C     |
| B3  | The platform's client, schema and chart pin 7.28.2.                                                                                       | Change all three to the approved version together, then compile.                                                 | ABF-01-P     |
| B4  | The platform picks the newest runtime image from Docker Hub, and its offline list stops at major version 4.                               | Pin the approved digest and add a CDK 7 entry.                                                                   | ABF-01-P     |
| B5  | Regenerating the declarative models changes the committed file, because upstream edits numeric limits by hand.                            | Treat the committed file as correct. Do not commit regenerated output in ABF-01-C.                               | ABF-01-C     |
| B6  | The runtime Dockerfile ignores a failed dependency install (`\|\| true`), so a broken lock could produce an image with unlocked versions. | Compare the image's packages with `poetry.lock` after each build.                                                | ABF-01-C     |
| B7  | The runtime base image comes from Airbyte's Docker Hub account. It is pinned by digest but could be removed.                              | Mirror it once a Cherragon registry exists, or build our own.                                                    | Joint review |
| B8  | Images were not built or tested on `linux/amd64`.                                                                                         | Build and run section 7 on an amd64 machine.                                                                     | ABF-01-C     |
| B9  | `Unidecode` is GPL-licensed and ships in both images.                                                                                     | Get a licence decision before distributing images.                                                               | Joint review |

None of these stops ABF-01-C from starting once the baseline is approved. B4 and B9 should be settled before anything is deployed or distributed.

## 9. Decisions for the joint review

1. Approve 7.53.0, or choose the 7.50.4 fallback.
2. Choose the Cherragon image registry and names. The platform needs a change to use any name other than Airbyte's.
3. Decide who reviews the licence items in section 6.
