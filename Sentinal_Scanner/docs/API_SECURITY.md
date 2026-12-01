# API Security Scanning

The API scan path uses the existing scanner and API importers. The supported
definition inputs are OpenAPI/Swagger, Postman, HAR, GraphQL schema, and
WebSocket endpoints. Uploaded files are size/type validated and imported URLs
are checked against target and outbound policy.

Example:

```text
secprobe api scan https://authorized.example --openapi api.yaml --profile api
```

The HTTP endpoint is `POST /api/api/scan`. It accepts supported file uploads
and WebSocket endpoints. The target URL is required; uploads do not authorize
scanning a different origin.

GraphQL, WebSocket and other API findings go through the same normalization,
deduplication, Risk Engine, storage, and reporting path as DAST findings.
Authentication and sequence features should only be used with credentials and
workflows intentionally supplied for an authorized assessment; credentials
must not be placed in source control or report artifacts.

API validation is enforced server-side. An invalid target, import or file is
reported as an explicit client error; the scanner must not silently fall back
to another execution path.

API routes are restricted to direct loopback clients (requests with
proxy-forwarding headers are not considered local) while
`SECPROBE_ENTERPRISE_AUTH` (legacy alias: `SECPROBE_ENTERPRISE_AUTH`) is disabled, except for health/metrics and the
documented proxy-CA status/help endpoints. For network or reverse-proxy access,
enable enterprise authentication and configure server-side
`SECPROBE_API_KEYS` (legacy alias: `SECPROBE_API_KEYS`); configured keys receive scanner access scoped to
`SECPROBE_API_TENANT_ID` (legacy alias: `SECPROBE_API_TENANT_ID`) unless the key has an existing role mapping. Do not
place API keys in frontend bundles. A remote browser UI must use an
authenticated server-side gateway to attach the API key. Scan targets
containing URL user-info credentials are rejected; configure scan
authentication separately. Evidence, proof, compliance, request-capture, and
scan-integrated operations verify scan ownership for scanner-role keys.
Shared proxy/browser controls and global Nuclei configuration require an
admin-role key.

Socket.IO connections use the same policy: with enterprise authentication
enabled, send the configured key as `auth.api_key` or `X-API-KEY`; otherwise
only a direct loopback connection is accepted. Progress events are emitted to
the scan tenant's room, with an additional admin room for administrators.
