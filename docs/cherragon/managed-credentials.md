# Managed credentials in the shared runtime

How a low-code connector gets access tokens for an account that it does not hold the login of. The code is in [`managed_oauth.py`](../../airbyte_cdk/sources/declarative/auth/managed_oauth.py) and [`managed_auth_policy.py`](../../airbyte_cdk/sources/declarative/auth/managed_auth_policy.py).

- **Airbyte Platform** establishes and settles the credential attempt with Account for its native workload. The initializer writes the attempt into a file that only the source container and its init container can read.
- **Account** holds the login, verifies the authorized credential use and issues short-lived access tokens for the attempt.
- **This runtime** runs the connector's original manifest and asks Account for tokens.

The connector never receives a provider refresh token, and nothing falls back to the provider's own refresh. Connectors are not forked or rebuilt.

```text
Airbyte Platform <── establishes and settles attempts ──> Account
Initializer ── attempt file ──> shared runtime ── API calls ──> provider
                                shared runtime <── token requests ──> Account
```

## Attempt file

The platform sets `AIRBYTE_MANAGED_CREDENTIALS_FILE` only for managed jobs. If the variable is set, a missing or invalid file stops the job. `spec` never reads the file.

```json
{
  "version": 2,
  "scope": {
    "mode": "delegated_token",
    "operation": "READ",
    "workload_id": "…",
    "airbyte_workspace_id": "<uuid>",
    "source_id": "<uuid>",
    "definition_id": "<uuid>",
    "definition_version_id": "<uuid>",
    "runtime_release_id": "…",
    "runtime_version": "7.53.100",
    "manifest_sha256": "<64 hex characters>",
    "credential_ref": "<uuid>",
    "authenticators": {
      "/streams/0/retriever/requester/authenticator": "OAuthAuthenticator"
    },
    "admission": {
      "operation_id": "<uuid>",
      "connection_id": "<uuid>",
      "attempt_id": "<uuid>",
      "tenant_id": "<uuid>",
      "workspace_id": "<uuid>"
    }
  },
  "oauth": {
    "token_url": "https://…/v1/credentials/token",
    "tenant_id": "<uuid>",
    "workspace_id": "<uuid>",
    "client_id": "<attempt id>",
    "client_secret": "<43 base64url characters>",
    "expires_at": "2026-12-27T12:00:00Z",
    "ca_file": "/managed-credentials/managedCredentialsCa.pem",
    "allow_http": false
  }
}
```

`ca_file` and `allow_http` are optional. Before any token is requested, the runtime refuses:

- any version other than 2, any mode other than `delegated_token`, and duplicate JSON keys;
- a receipt that does not have exactly the five IDs above, each canonical and not zero;
- a receipt whose tenant, workspace or attempt differs from the ones in `oauth`;
- a command, installed CDK version or manifest digest other than the approved one;
- a manifest with active custom code, dynamic streams, config transformations or check overrides;
- a managed configuration that would be changed by a connector config migration;
- a missing or inactive approved authenticator, or an approved authenticator identity shared by an unapproved active component.

The version 2 wire key `scope.admission` carries the Account attempt receipt. The runtime checks the receipt against the token request identity and enforces the file's lease expiry. Platform owns the attempt lifecycle.

An approval for a `SelectiveAuthenticator` identifies the selected leaf in the resolved manifest, for example `/streams/0/retriever/requester/authenticator/authenticators/Client`. The runtime resolves the selection from the connector config and constructs only that option. An approved direct authenticator still uses the requester path ending in `/authenticator`.

A refusal at startup is reported as an error trace whose `internal_message` gives the reason. The reason never holds a secret or a value from the file's `oauth` part other than `expires_at`.

## Tokens

The request and response follow Account's `credential-token.v1.yaml`.

| Situation                                        | Behaviour                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Several streams                                  | They share one token and one renewal. A stream only waits for a renewal when the token has expired or its own request was rejected.                                                                                                                                                                                                                  |
| Renewal                                          | At the end of `expires_in`. That is at most half of the provider token's remaining lifetime, so the old token is still valid then. It also ends before the attempt does.                                                                                                                                                                             |
| The API answers 401                              | One renewal and one retry per request. While Account still returns the rejected token, it is asked again after 1, 2 and 4 seconds. Without a newer token only the rejected request fails, as a transient error, and the API's answer is logged. The other streams keep the token. For 60 seconds, more rejections of it fail without asking Account. |
| Network errors, 408, 429, 5xx                    | Retried for up to 5 minutes, honouring `Retry-After`. After that a transient error, reused by the other streams for 60 seconds.                                                                                                                                                                                                                      |
| `access_denied` or `invalid_client`              | Final for the job and all its streams, as a config error.                                                                                                                                                                                                                                                                                            |
| The same codes in the last two minutes of access | A transient "access has ended" error. Account issues no token when little time is left, and says so with the same code.                                                                                                                                                                                                                              |
| Access has ended                                 | No request is sent, even with a cached token.                                                                                                                                                                                                                                                                                                        |

Account refuses when less time is left than its safety, client margin and minimum interval settings add up to. That sum must stay under 120 seconds. Otherwise an earlier refusal of this kind is reported as a disconnected account.

A revocation takes effect at the next renewal, or at once if the provider also rejects the token. Until then a cached token stays in use for at most its `expires_in`.

A managed login is only sent to the origin of its approved requester. Redirects and next-page links to another origin are refused, and responses are not cached on disk. Tokens and the attempt secret are filtered from logs, also at debug level.

## Building the runtime

The version must be plain `7.y.z`, because the platform and the runtime both compare it exactly. Upstream owns `7.53.0`, so Cherragon builds on that base count up from `7.53.100`.

**To publish it**, run the workflow "Cherragon runtime" (`.github/workflows/cherragon-runtime.yml`) from `main` with that version. It builds for amd64 and arm64, and pushes to `ghcr.io/cherragon/source-declarative-manifest` only when `publish` is ticked. Every run has its own tag. Two builds of one version report the same version, so only the digest tells them apart. The run ends with the digest to approve.

**To build it on your machine**, use a clean clone of the commit:

```bash
export VERSION=7.53.100 TAG=7.53.100-r3 SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
POETRY_DYNAMIC_VERSIONING_BYPASS="$VERSION" uv build --wheel --python 3.13 --out-dir dist
docker buildx build --platform linux/arm64 --load \
  --label org.opencontainers.image.version="$VERSION" \
  --label org.opencontainers.image.revision="$(git rev-parse HEAD)" \
  -t cherragon/source-declarative-manifest:"$TAG" .
```

The digest depends on how the image reaches the cluster, so measure it there. `docker save … | ctr images import` keeps layers uncompressed and gives the digest in the archive's `index.json`. A push to a registry compresses the layers and gives another one, so a published runtime needs its own approval.

Do not push a `v*` tag to this fork. It starts the publish workflow.
