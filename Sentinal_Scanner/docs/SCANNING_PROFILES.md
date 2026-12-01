# Scanning Profiles

SecProbe A exposes `quick`, `standard`, `deep`, `api`, and `full` through the
existing scan request and CLI. Profiles select existing checks; they do not
create a parallel scanner.

| Profile | Purpose |
|---|---|
| `quick` | Lightweight DAST for faster initial feedback |
| `standard` | Normal web DAST coverage |
| `deep` | Deeper SPA/browser discovery and existing DOM XSS checks |
| `api` | API/import-focused checks, including supported GraphQL and WebSocket
  paths |
| `full` | Broader applicable checks, including optional Nuclei when enabled by
  configuration |

Run a profile:

```text
secprobe scan https://authorized.example --profile quick
secprobe scan https://authorized.example --profile standard
secprobe scan https://authorized.example --profile deep
secprobe scan https://authorized.example --profile api
secprobe scan https://authorized.example --profile full
```

`secprobe api scan` supports OpenAPI, Postman, HAR, GraphQL schema, WebSocket,
and sequence inputs supported by the current API endpoint. Repository
source-scanning remains a separate SAST mode and does not run silently as part
of DAST.

The backend remains responsible for target policy, private-target rules,
request limits, and authorization. A client profile selection never relaxes
those checks.
