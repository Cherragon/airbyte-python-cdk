# CQ — Automated source catalogue inspection, profile generation and qualification

- **Status:** Deferred backlog — not started.
- **Start gate:** Both current managed-credential and shared-runtime implementations have passed the agreed compilation, image build, regression and isolated combined execution checks and have been accepted by the owner. Use accepted descendant revisions, not necessarily the correction commits linked below.
- **Sequencing:** This note does not change the existing roadmap, authorize immediate implementation, block separately planned quota-management work or authorize deployment/publication/customer data access.

Starting review references: [Platform correction](https://github.com/Cherragon/airbyte-platform/commit/d7a4f972bd06462704a93fcbeaaebbcfafcd1c7e); [CDK correction](https://github.com/Cherragon/airbyte-python-cdk/commit/cef28efd074269e395a25db9293da268ed2faf5f).

## Goal and operating model

Automate qualification and profile generation across the entire Airbyte source catalogue, including each authentication option on each eligible connector release. Retain upstream source images and avoid individual source forks/builds wherever possible.

- Native/material credentials: execute the approved original upstream image.
- Supported declarative renewable credentials: extract the original manifest and execute it on the pinned Cherragon shared runtime.
- No-auth/unmanaged: preserve ordinary Airbyte behavior.
- Ambiguous, incompatible or unsupported authentication: explicit exception; no silent managed admission; preserve ordinary typed logins.

This is a development/CI pipeline and deployment-owned artifact catalogue, not a long-running Context service. Static inspection is not execution qualification, and fixture qualification is not universal real-provider/production proof. No customer credentials in inspection, profiles, inventory, fixtures or reports. Preserve existing managed runtime restrictions and separate integration, security, licensing and production release gates.

Companion: [Platform qualification backlog](https://github.com/Cherragon/airbyte-platform/blob/docs/connector-qualification-backlog/docs/backlog/connector-qualification.md).

## Implementation tasks

| Task  | CDK deliverable                                                |
| ----- | -------------------------------------------------------------- |
| CQ-01 | Catalogue discovery and exact connector release inventory.     |
| CQ-02 | Manifest/specification and authentication inspector.           |
| CQ-03 | Authentication classifier and Account capability matching.     |
| CQ-04 | Deterministic candidate credential profile generation.         |
| CQ-05 | Automated compatibility and credential qualification harness.  |
| CQ-06 | Versioned candidate output, with platform validator agreement. |
| CQ-07 | Incremental upstream release qualification in CI.              |
| CQ-08 | Coverage reporting and actionable exception workflow.          |

### Discovery and inspection (CQ-01–02)

Discover official source definitions; record definition ID, repository/tag/digest, metadata, connector implementation and declared CDK version. Inspect exact artifacts, prefer non-executing OCI extraction and verify archive bounds/integrity. Any SPEC/native execution must be isolated without customer credentials. Resolve manifests with the pinned CDK and actual managed-auth policy, not only keyword matching. Identify all authentication options, field pointers, provider/scopes, token injection location, custom/dynamic components, config migrations/transformations, and destination/host/port/proxy or other credential-sensitive fields. Native Python/Java source inspection may be needed when spec is insufficient. Report failed discovery/access explicitly.

### Classification and generation (CQ-03–04)

Classify per **connector release and authentication option**: no-auth, native material, supported renewable declarative, or incompatible/ambiguous/custom. Match an explicit versioned Account provider/kind/parts/scopes/detail contract; never assume every OAuth provider is supported by WorkOS or Account. Generate candidate profiles from reusable auth-family rules: exact field mappings, scopes, reset/constant fields, typed material shape, allowed values and endpoint/detail restrictions. Do not guess security-sensitive mappings or widen scopes. Unsupported query/body token injection, native/custom renewal, dynamic streams, unsupported CDK versions, config transformations/check overrides and other current policy exclusions remain exceptions until separately qualified. Treat multiple auth options independently. Keep stable profile IDs; changed mappings require new exact approvals.

### Qualification harness (CQ-05)

Reuse actual manifest resolver, managed authenticator policy and credential-aware transport rather than duplicating runtime behavior. Exercise representative native/static/no-auth and managed OAuth, session, bearer and API-key-header variants using synthetic authority/provider fixtures. Verify schema/spec, manifest/version compatibility, token acquisition/renewal/rejection/revocation, outage/retry and concurrency, lease/deadline, redirect/pagination origin fencing, cache restrictions and redaction. Exercise CHECK, DISCOVER and READ as applicable with synthetic records/state. Unmanaged behavior stays unchanged; unsupported mechanisms fail closed for managed use. Distinguish static compatibility, fixture tests and real-provider tests; record gaps needing separately authorized live qualification.

### Artifact output and continuous qualification (CQ-06–08)

Produce versioned candidate profiles and exact release evidence: definition ID, source repo/tag/digest, spec/manifest fingerprints, profile identity/digest, approved resolved authenticator pointer/type mappings, runtime release ID/version/digest where needed, and test evidence. Platform validator defines canonical typed hash behavior including defaults; agree shared test vectors, never hash raw secret-bearing configs or include secrets. Generate reproducible artifacts from pinned inputs. Cache inspection by digest; bound concurrency, size, retries and timeouts. Detect changed releases; rerun impacted tests and report candidate, qualified, failed and unsupported cases. No automatic production activation; failed upgrades must not replace approved releases. Provide reason codes, remediation, coverage by connector/auth option, artifact/evidence links and rerun commands.

## Acceptance checklist

- [ ] All discoverable source definitions and selectable auth options appear in inventory; inaccessible, unknown or unsupported entries remain visible.
- [ ] Same pinned inputs generate identical candidate artifacts and identities; changed source digest, manifest, spec, mapping or runtime invalidates applicable evidence.
- [ ] Native material/no-auth, four current managed renewable authenticator types, multi-auth-option, unsupported/custom cases are tested with fixtures and no customer secrets.
- [ ] Credential origin, cache, expiry/revocation, retry and isolation regressions pass; stock behavior remains intact.
- [ ] Artifacts are accepted by platform validator with exact fingerprint agreement; no secrets in artifacts/logs/reports.
- [ ] New compatible releases qualify without per-source forks/builds or platform code edits; failing upgrades cannot displace existing approvals.
- [ ] Document full-catalogue CLI/CI usage, auth-rule/provider mapping extensions, evidence boundaries, reproducible tests and exception handling.

## Out of scope

No Context/Account changes, no always-on qualification service, no quota implementation, direct-stream destination work, registry publication, deployment or automatic production approval. Reuse the initial shared source-declarative-manifest runtime; Manifest Server and additional runtime families or source exceptions require separate approval.
