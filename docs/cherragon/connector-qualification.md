# Qualify published Airbyte sources

The CDK qualification command inventories versioned Airbyte sources, describes their authentication options, and emits candidates tied to the original release. Airbyte Platform manages approval and credential attempts. An operator reviews a candidate and its evidence before using it to configure a release.

## Run discovery and inspection

Run the command from the Python CDK checkout with repository dependencies installed.

```shell
poetry run python -m airbyte_cdk.cli.connector_qualification \
  --registry oss \
  --cache /tmp/airbyte-qualification-cache \
  --output /tmp/airbyte-qualification.json
```

The default discovery input is the upstream OSS source registry. `--registry cloud` selects the Cloud registry. Use `--catalogue` to replay a saved official registry snapshot or inspect a subset of its source records. Repeat `--pin airbyte/source-gmail:0.0.52` to include explicitly requested historical releases. A pin with `@sha256:<digest>` requires the current published tag to resolve to that digest. The report retains inaccessible releases, unknown implementations, unsupported authentication, and incomplete evidence.

Inspection uses the versioned public connector metadata and specification, resolves manifests with the CDK, and resolves OCI image digests through Docker Hub. For renewable candidates, it reads the original manifest from digest-verified OCI layers for each supported Linux architecture and checks it against the published manifest when available. Registry requests, reference expansion, archives, and worker concurrency are bounded. The cache stores public OCI content by digest. The command performs HTTP reads and archive inspection.

## Generate review candidates

Supply the Platform's existing credential profile catalogue as YAML. For renewable credentials also supply an exact Platform `ManagedRuntimeRelease` JSON object with `releaseId`, `major`, `version`, `repository`, and `digest`. The release ID uses `cdk-<version>-<first 12 digest hex characters>`. The runtime pin should name the exact shared runtime being evaluated.

```shell
poetry run python -m airbyte_cdk.cli.connector_qualification \
  --catalogue /tmp/oss-registry.json \
  --profiles ../airbyte-platform/airbyte-domain/services/src/main/resources/credential-profiles.yaml \
  --runtime /tmp/runtime-release.json \
  --pin airbyte/source-gmail:1.0.2 \
  --cache /tmp/airbyte-qualification-cache \
  --previous /tmp/previous-qualification.json \
  --output /tmp/airbyte-qualification.json
```

Omit `--previous` on the first run. On later runs, `changes.requalify` identifies new or changed candidate identities, and `changes.missing` identifies candidates absent from the new report. Image, spec, manifest, runtime and profile changes are covered by candidate identity.

Each candidate uses schema version 1 with the typed `profile`, `connector` and `runtime` records, exact `selectors`, `status: candidate` and `evidence: inspected`. Renewable records carry an approved-path proposal using resolved JSON Pointers such as `/streams/0/retriever/requester/authenticator/authenticators/Client`. Material candidates use the original connector image and carry a null runtime. The Platform validator and operator approval workflow consume these records. The active Platform inventory has a separate schema.

Reviewed Account bindings come from the supplied Platform profiles. For sources without a matching reviewed profile, `--account-capabilities` enables automatic OAuth profile derivation using a versioned description of the relevant installed Account provider policy. The file contains public policy values and no account configuration or secrets.

```yaml
schemaVersion: 1
oauth:
  - provider: example-provider
    kind: oauth
    part: value
    hosts: [api.example.invalid]
    tokenEndpoints: [https://account.example.invalid/oauth/token]
    allowedScopes: [data.read]
```

Derivation uses the selected manifest authenticator's three direct schema field references, the source's explicit OAuth scopes, and the installed provider contract. It pins the selectors, validates the credential object reset, and verifies the initial provider origin. A fixed HTTPS authority or one complete origin lookup pinned by a profile constant can qualify. Unproven OAuth mappings stay visible with a reason. Material credentials can use reviewed Platform profiles or the generic generation described below.

Static candidates retain typed string, JSON string and JSON object material. Renewable eligibility is limited to auth models already supported by the managed request path, a compatible pinned runtime, and an exact release host allowlist. Inactive or unknown selector branches, extra credential material, unsupported custom or dynamic execution, unverified native renewal, and unverified image artifacts are reported with reasons. A managed config migration must leave the submitted config unchanged. Legacy transport parameter selection still follows the original connector and the Platform's existing profile limits. Floating-point or supplementary Unicode values outside the verified Platform hash encoding surface produce explicit hash exceptions.

## Verify the implementation

```shell
make test TESTS='unit_tests/cli/connector_qualification unit_tests/sources/declarative/auth/test_managed_oauth.py unit_tests/sources/declarative/auth/test_selective_authenticator.py'
```

The tests use the original Gmail 1.0.2 release manifest (SHA-256 `8df73145a5c1b0c6f1995fdabdc3a595cb90a849ecf82a5dd80ed46e0a716ef0`) and its official specification with synthetic provider responses and local Account token vending. They exercise CHECK, DISCOVER, and two-page READ with a rejected access token renewed between sends. The test vectors cover Platform's Kotlin profile and approval hashes. The catalogue test serves 300 synthetic releases with registry failures to check complete reporting.

Add `--qualify-fixtures` to the catalogue command when running from this checkout. It runs the existing pytest CHECK, DISCOVER and READ fixture for the matching Gmail release, profile and selected auth surface. The report records the exact candidate hash, tested source and fixture hashes, pytest node, phase outcomes and execution environment. Its local-source evidence reports `runtimeImageExecuted: false` and `realProviderAccessed: false`. Candidate artifacts retain the `inspected` evidence expected at this stage.

Pass the last report with `--previous` to reuse unchanged passing fixture evidence. A change to the candidate, source or fixture invalidates the earlier evidence. The report indicates failed or unavailable fixtures and stale evidence, and runs the applicable changed fixtures. Operator approval remains a separate step.


### Docker Hub access

Tag discovery uses the registry's OCI manifest HEAD response. Shared-runtime
qualification fetches the necessary manifests and layers by digest, reusing
verified content under `--cache`. Set `DOCKER_HUB_USERNAME` and
`DOCKER_HUB_TOKEN` together in the environment for authenticated reads.
The token should have read-only access.

Temporary throttling and server failures are retried within the request budget.
A quota exhaustion or a retry delay beyond that budget is reported as an
inspection issue. Reuse the catalogue snapshot and cache after the quota
window resets.

The catalogue reports an explicit Authorization header as unqualified when the
selected requester would otherwise be classified as no-auth.

### Generate material candidate profiles

Use `--material-inventory` with a version 1 JSON document. Set
`accountKinds` from the installation's existing Vault material contract.
Each `options` entry identifies the exact `sourceImage`, `sourceDigest`,
`definitionId`, `specSha256`, `manifestSha256`, selected `selectors`, Account
`provider` key, and `template`. The options are qualification inputs and
provide no Account grant. Use the existing Account provider key when one has
already been assigned.

The `api_key`, `bearer_token`, and `basic` templates use native material in
the original image. The qualifier compares the branch and exact release
against the inventory, checks the resolved requester's credential fields and
destination, and verifies the original manifest against digest-pinned image
content before it emits a candidate. Bearer material uses `MATERIAL`, with
no shared runtime or token renewal. HTTP Basic needs an explicit username and
password mapping. The Platform binding compares an unmarked public username
with the username supplied by Account.

The qualifier checks credential references in active manifest mapping keys
and values. It checks the request path and pagination, rejects non-authenticator
Host and Authorization headers, and requires a fixed reviewed HTTPS authority.
Standard Authorization relies on the reviewed original transport dropping the
header on cross-origin redirects. Other API-key headers remain unsupported
without an existing enforced redirect boundary.

Generic candidates require versioned release metadata naming the exact public
Airbyte base-image tag and digest in the reviewed set. A tag alone, an unknown
digest, and an absent or different base image are insufficient evidence. This
check applies to generic generation. Existing reviewed Platform profiles retain
their own approval path.

The supported tags have [public Docker Hub digests](https://hub.docker.com/r/airbyte/source-declarative-manifest/tags).
The linked upstream sources use Requests sessions for the original declarative
transport and lock Requests 2.32.5. See its
[redirect authentication implementation](https://github.com/psf/requests/blob/v2.32.5/src/requests/sessions.py#L282-L301)
and
[Requests Cache transport delegation](https://github.com/requests-cache/requests-cache/blob/v1.2.1/requests_cache/session.py#L249-L254).

| Base release | Reviewed upstream CDK source |
| --- | --- |
| 7.21.0 | [a7b09294](https://github.com/airbytehq/airbyte-python-cdk/tree/a7b09294b5fea52ba534fed375f6c923ca5ad7f1) |
| 7.23.5 | [dd9558cc](https://github.com/airbytehq/airbyte-python-cdk/tree/dd9558cc86095883763d46fdb5834e6f88810fb6) |
| 7.37.0 | [73ccaa90](https://github.com/airbytehq/airbyte-python-cdk/tree/73ccaa90aec2beddcf632f51701471430d59dfba) |
| 7.47.0 | [39244c75](https://github.com/airbytehq/airbyte-python-cdk/tree/39244c75b8e7e11d6af28d9f05a3bc61fbd3482d) |
| 7.49.0 | [bde4377f](https://github.com/airbytehq/airbyte-python-cdk/tree/bde4377f26e9a6bc8187cef03688ce3c8330c693) |
| 7.52.0 | [36c1a5d9](https://github.com/airbytehq/airbyte-python-cdk/tree/36c1a5d9ff581f833d202aeeb97e18b09223becb) |
| 7.53.0 | [e47853c6](https://github.com/airbytehq/airbyte-python-cdk/tree/e47853c69dda434e0e0e398dd79705aed3b4cbd4) |


A service-account document can supply its own token endpoint. The typed JSON
string and object templates require independent proof that the original
connector constrains these destinations. The current automated inspection
reports such rows as unverified unless an existing reviewed Platform profile
already applies. An object template needs a public schema validation example.

Platform still validates the generated envelopes and requires explicit
release approval. Static and renewable approvals retain their existing
different runtime contracts.

Use `--offline-oci` with a saved `--catalogue`, a trusted prior report in
`--previous`, and `--cache` if Docker Hub throttles the rerun. The replay
keeps the prior exact digest instead of resolving the tag again. Required
manifests and layers must already be available in the content cache and
are verified by digest. The report distinguishes replayed digests, missing
release pins, and missing cached content.
