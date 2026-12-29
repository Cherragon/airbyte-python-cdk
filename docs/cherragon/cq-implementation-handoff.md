> **Superseded where inconsistent:** implementation now follows [the revision 3 coordinated handoff](airbyte-integration-simplification/ABS-04-C-python-cdk-implementer.md). Retain the qualification goals and backlog; do not retain Contexts-mediated credential admission. Historical text below is preserved for traceability.

# CQ-C — Automated connector qualification (implementation handoff)

Status: authorized first independent feature workstream. Read [the CQ backlog](../backlog/connector-qualification.md) before implementation. Coordinate with the Platform CQ-P implementer on `feat/connector-qualification`.

## Non-negotiable boundaries

- Begin from the merged release baselines: Platform `754d83379d09fe4e5b95ae1029929f772b2ef24d`, CDK `e24cfb2a21efc1c39109bcfa72cb8513660d5704` (published runtime 7.53.100). Keep this work separate from the installed release and existing deployment PRs.
- Reuse the delegated Contexts admission and Account credential-resolution contract. Do not add independent Airbyte workspace grants, credential selection, provisioning, or duplicate authorization. Contexts search/retrieval is a separate track; no Contexts or Account code change is in scope.
- Retain upstream source images; run eligible renewable declarative sources on the existing shared CDK runtime. No mass source forks, connector rebuilds, broadening auth restrictions, or automatic activation of candidate credentials.
- Static inspection, fixture qualification, real-provider qualification and owner approval are different evidence states. Missing or ambiguous evidence must be explicit; preserve ordinary unmanaged execution. No customer credentials or secrets in artifacts, tests, or logs.
- Work on implementation and focused tests only. No full platform/container builds, publishing, deployment or customer-provider access. Live qualification on a candidate release is a later separate gate. Submit a PR with code/test evidence and remaining gaps; do not merge or publish independently.

## Work

1. CQ-01: implement reproducible catalogue discovery and exact official release inventory. Record definition ID, image repository/tag/digest, connector implementation, metadata/CDK version; keep inaccessible/unknown entries with reasons. Cache by digest; bound concurrency, retries, size and time.
2. CQ-02: inspect pinned OCI contents and specification/manifest. Prefer non-executing extraction with archive integrity and bounds. Resolve manifests with actual CDK resolver and policy. Enumerate selectable authentication options, resolved auth paths/types, static fields, transformations, custom/dynamic code, endpoints, and unsupported mechanisms. Isolate any SPEC execution without provider credentials.
3. CQ-03/04: classify per exact release AND authentication option; match versioned Account credential capabilities without guessing scopes/fields. Generate deterministic candidate profile mappings (native typed material/service-account JSON; supported renewable declarative; no-auth/unmanaged; explicit exception). Agree canonical profile schema, IDs and hash test vectors with Platform before locking the generator format. Reuse managed auth policy under `airbyte_cdk/sources/declarative/auth/`; keep current unsupported cases blocked.
4. CQ-05: build automated fixture qualification using real resolver/runtime/auth/provider code, not a parallel simulated implementation. Cover CHECK/DISCOVER/READ as applicable, static/no-auth, supported renewable families, multi-option/unsupported, token renewal/revocation, outages, redirects, isolation, malformed material and unchanged unmanaged behavior. Report fixture vs live coverage honestly.
5. CQ-06–08: deterministic candidate artifact output and actionable coverage/exception report, incremental qualification of changed artifact fingerprints in CI. Platform is authoritative for canonical typed hash and activation; export only candidate artifacts, never automatically approve.

## Acceptance

- Discover all reachable sources and enumerate each detectable auth option with explicit unknowns; do not claim every source is supported.
- Pin exact release artifacts, repeat generation with identical results; one changed image/spec/manifest/profile/runtime invalidates the relevant evidence.
- Python generated artifacts round-trip through Platform's validator with fixture hash parity. Use synthetic credentials and representative heterogeneous fixtures; prove negative cases and preserve stock runtime behavior.
- Provide CLI documentation, CI commands, coverage counts by evidence stage/reason, reproducible fixture tests and a list of remaining provider exceptions. No claim of live-provider proof when unrun.
