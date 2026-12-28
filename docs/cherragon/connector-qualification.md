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

Derivation uses the selected manifest authenticator's three direct schema field references, the source's explicit OAuth scopes, and the installed provider contract. It pins the selectors, validates the credential object reset, and verifies the initial provider origin. A fixed HTTPS authority or one complete origin lookup pinned by a profile constant can qualify. Unproven OAuth mappings stay visible with a reason. Other credential families use reviewed Platform profiles.

Static candidates retain typed string, JSON string and JSON object material. Renewable eligibility is limited to auth models already supported by the managed request path, a compatible pinned runtime, and an exact release host allowlist. Inactive or unknown selector branches, extra credential material, unsupported custom or dynamic execution, unverified native renewal, and unverified image artifacts are reported with reasons. A managed config migration must leave the submitted config unchanged. Legacy transport parameter selection still follows the original connector and the Platform's existing profile limits. Floating-point or supplementary Unicode values outside the verified Platform hash encoding surface produce explicit hash exceptions.

## Verify the implementation

```shell
make test TESTS='unit_tests/cli/connector_qualification unit_tests/sources/declarative/auth/test_managed_oauth.py unit_tests/sources/declarative/auth/test_selective_authenticator.py'
```

The tests use the original Gmail 1.0.2 release manifest (SHA-256 `8df73145a5c1b0c6f1995fdabdc3a595cb90a849ecf82a5dd80ed46e0a716ef0`) and its official specification with synthetic provider responses and local Account token vending. They exercise CHECK, DISCOVER, and two-page READ with a rejected access token renewed between sends. The test vectors cover Platform's Kotlin profile and approval hashes. The catalogue test serves 300 synthetic releases with registry failures to check complete reporting.

Add `--qualify-fixtures` to the catalogue command when running from this checkout. It runs the existing pytest CHECK, DISCOVER and READ fixture for the matching Gmail release, profile and selected auth surface. The report records the exact candidate hash, tested source and fixture hashes, pytest node, phase outcomes and execution environment. Its local-source evidence reports `runtimeImageExecuted: false` and `realProviderAccessed: false`. Candidate artifacts retain the `inspected` evidence expected at this stage.

Pass the last report with `--previous` to reuse unchanged passing fixture evidence. A change to the candidate, source or fixture invalidates the earlier evidence. The report indicates failed or unavailable fixtures and stale evidence, and runs the applicable changed fixtures. Operator approval remains a separate step.
