# SecProbe A API route inventory

These routes are registered by the copied `api_server.py`. Paths and HTTP
methods preserve the existing scanner API behavior. Flask's automatically
registered static route is included. Socket.IO events are listed after the HTTP routes.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| GET | `/metrics` | Prometheus metrics |
| GET | `/api/overview` | Scanner, storage, and capability overview |
| GET | `/api/dashboard/summary` | Aggregated dashboard snapshot |
| GET | `/api/attack-surface` | Scan-backed attack-surface graph and filters |
| GET | `/api/reports/recent?limit=<1-100>` | Bounded recent scan/report list (default limit: 10) |
| GET | `/api/mode` | Current scan mode and mode configuration |
| POST | `/api/terminal/sessions` | Create an isolated terminal session (admin only) |
| DELETE | `/api/terminal/sessions/<session_id>` | Terminate an owned terminal session |
| POST | `/api/scan` | Start a DAST scan |
| GET | `/api/scan/<scan_id>` | Get scan state and details |
| GET | `/api/scan/<scan_id>/summary` | Get scan summary and progress |
| GET | `/api/scan/<scan_id>/risk` | Get deterministic Phase 3 risk assessment |
| GET | `/api/scan/<scan_id>/ai` | Get saved AI analysis status without invoking a provider |
| POST | `/api/scan/<scan_id>/ai/analyze` | Request advisory scan or finding analysis |
| GET | `/api/ai/status` | Get the configured AI provider and runtime enablement |
| PUT | `/api/ai/config` | Enable or disable AI analysis for the current backend process |
| POST | `/api/scan/repo` | Start a repository SAST scan |
| GET | `/api/integrations/status` | Get authenticated tenant integration status (admin only) |
| POST | `/api/integrations/github/connect` | Validate and encrypt a GitHub token (admin only) |
| DELETE | `/api/integrations/github/connect` | Remove the authenticated tenant GitHub credential (admin only) |
| POST | `/api/integrations/github/test` | Verify GitHub identity for the configured credential (admin only) |
| GET | `/api/integrations/github/repository?repository=<owner/name>` | Read repository metadata and recent commits (admin only) |
| POST | `/api/integrations/webhook/connect` | Encrypt and configure an HTTPS webhook (admin only) |
| DELETE | `/api/integrations/webhook/connect` | Remove the authenticated tenant webhook configuration (admin only) |
| POST | `/api/integrations/webhook/test` | Deliver a signed test event and report HTTP status (admin only) |
| GET | `/api/download/<scan_id>` | Download the PDF scan report |
| GET | `/api/download-json/<scan_id>` | Download the JSON scan report |
| GET | `/api/v1/findings` | List findings with pagination and filters |
| PATCH | `/api/v1/findings/<finding_id>/status` | Update finding status |
| POST | `/api/v1/findings/<finding_id>/push-to-ticketing` | Push a finding to ticketing |
| POST | `/api/v1/findings/<finding_id>/prove` | Start finding proof workflow |
| POST | `/api/v1/findings/<finding_id>/retest` | Retest a finding |
| GET | `/api/v1/reports/compliance?scan_id=<scan_id>` | Get finding-backed compliance report for an authorized completed scan |
| GET | `/api/corpus/<scan_id>/requests` | List stored requests for a scan |
| GET | `/api/corpus/request/<request_id>` | Get a stored request and response |
| GET | `/api/corpus/<scan_id>/findings` | List findings stored for a scan |
| POST | `/api/corpus/<scan_id>/findings/manual` | Store a manual finding |
| POST | `/api/authz/matrix/run` | Run the authorization matrix |
| POST | `/api/intel/cve/enrich` | Enrich findings with CVE intelligence |
| GET | `/api/integrations/nuclei/status` | Get Nuclei integration status |
| GET | `/api/integrations/nuclei/trust` | Get Nuclei template trust configuration |

## Compliance mapping scope

Compliance output is a deterministic association of canonical findings to selected
framework controls. `FAIL` and `PARTIAL` are finding-severity signals, not a
certification or a full control assessment. No control passes merely because a
scan found nothing.

| Framework | Implemented finding-to-control coverage |
|---|---|
| OWASP Top 10 (2021) | All A01–A10 categories can be mapped from normalized OWASP metadata; reverse CWE mappings cover selected recognized CWEs. Unobserved categories are not treated as tested or clean. |
| PCI DSS v4.0.1 | 6.4.2 for mapped web-application CWE findings; 6.2.4 for the selected CWE set when the finding is explicitly from SAST. Both are scope-dependent. |
| NIST CSF v2.0 | ID.RA-01 for CWE-classified findings; PR.PS-06 for the selected CWE set when explicitly from SAST. |
| ISO/IEC 27001:2022 | Annex A 8.8 for CWE-classified findings; Annex A 8.28 for the selected CWE set when explicitly from SAST. |

PCI DSS, NIST CSF, and ISO mappings are intentionally partial. PCI DSS
applicability depends on the system being in scope; NIST mappings do not
establish an organizational CSF profile; ISO mappings do not assess an ISMS or
statement of applicability. OWASP category mapping support does not certify that
the scanner tested every category.
| POST | `/api/integrations/nuclei/trust` | Update Nuclei template trust configuration |
| POST | `/api/integrations/nuclei/install` | Install or configure Nuclei |
| POST | `/api/integrations/nuclei/templates/update` | Update Nuclei templates |
| POST | `/api/integrations/nuclei/run` | Run Nuclei against scan targets |
| POST | `/api/proof/<finding_id>/task` | Create a proof task for a finding |
| GET | `/api/proof/tasks` | List proof tasks |
| POST | `/api/proof/<task_id>/run` | Run a proof task |
| GET | `/api/evidence/artifacts` | List stored evidence artifacts |
| GET | `/api/evidence/bundle/<finding_id>` | Download a finding evidence bundle |
| POST | `/api/manual/compare-responses` | Compare baseline and modified responses |
| POST | `/api/manual/save-request` | Save a manually supplied request/response |
| POST | `/api/manual/passive/<scan_id>/run` | Run passive checks for a scan |
| POST | `/api/manual/replay` | Replay a request |
| POST | `/api/manual/proxy/start` | Start the manual intercepting proxy |
| POST | `/api/manual/proxy/stop` | Stop the manual proxy |
| GET | `/api/manual/proxy/status` | Get proxy and HTTPS interception status |
| POST | `/api/manual/proxy/ca/generate` | Generate the local proxy CA |
| GET | `/api/manual/proxy/ca/status` | Get local proxy CA status |
| GET | `/api/manual/proxy/ca/download` | Download the local proxy CA certificate |
| GET | `/api/manual/proxy/ca/guide` | Get local proxy CA installation guidance |
| GET | `/api/manual/proxy/ca/leaf/status` | Get leaf certificate status |
| POST | `/api/manual/proxy/ca/leaf/generate` | Generate a leaf certificate |
| POST | `/api/manual/proxy/intercept` | Configure proxy interception |
| GET | `/api/manual/proxy/pending` | List pending intercepted requests |
| POST | `/api/manual/proxy/pending/<request_id>` | Handle an intercepted request |
| POST | `/api/manual/browser/open` | Open the manual browser |
| GET | `/api/manual/browser/status` | Get manual browser status |
| POST | `/api/manual/browser/close` | Close the manual browser |
| GET | `/static/<path:filename>` | Flask static file serving |

### Secure terminal

The terminal service requires a running Docker Engine and a locally built
`secprobe-terminal:latest` image. Build it from the repository root with:

From the repository root, an administrator can build or update the managed
image with:

```text
docker build --pull -t secprobe-terminal:latest -f backend/terminal/Dockerfile backend/terminal
```

The base is Kali Linux Rolling (`kalilinux/kali-rolling`). The Dockerfile
installs Nmap, iputils-ping, Git, Python 3/pip/venv, curl, wget, DNS utilities,
Nikto, SQLmap, Gobuster, FFUF, Hydra, John the Ripper, traceroute, netcat,
whois, jq, and the tools required for the egress firewall. Verify the built
image before deploying it:

```text
docker run --rm --network none --read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /workspace:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=700 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 --tmpfs /home/terminal:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=700 secprobe-terminal:latest /bin/bash -lc "cat /etc/os-release && id && nmap --version && ping -V && git --version && python3 --version && pip --version && curl --version && wget --version && dig -v && nikto -Version && sqlmap --version && gobuster --help >/dev/null && ffuf -V && hydra -h 2>&1 | grep -q 'Hydra v' && john --list=build-info >/dev/null && traceroute --version"
```

To manually launch the same class of offline, unprivileged container for
diagnosis (the API applies additional per-session limits and workspace mounts):

```text
docker run --rm -it --network none --read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 64 --cpus 0.5 --memory 256m --tmpfs /workspace:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=700 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 --tmpfs /home/terminal:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=700 --workdir /workspace secprobe-terminal:latest /bin/bash -li
```

The shell is never root and is not granted `sudo`, `NET_ADMIN`, or `NET_RAW`.
The container has no host mounts or Docker socket. Its root filesystem is
read-only. Only `/workspace/<session_id>`, `/tmp`, and `/home/terminal` are
writable, each on a size-limited tmpfs mount. Package installation inside a
session is intentionally unsupported; add packages to the Dockerfile, rebuild
the image, then recreate sessions. Tools not included in the image require an
administrator image update.

Sessions have absolute and idle timeouts; each shell inherits a hard 60
CPU-second limit. Disconnect terminates the owned terminal and firewall
gateway. Input and output are bounded, and terminal audit records redact
sensitive arguments and do not record the next input line after a
password/secret prompt.

### Integrations

The Integrations page uses the existing authenticated API and repository SAST
flow. Only administrators can read or change integration configuration.
GitHub credentials and webhook URLs/signing secrets are encrypted in
`backend/reports/integrations.sqlite3` (or `SECPROBE_INTEGRATIONS_DB`) using
Fernet. The encryption key is not stored in the database or returned by any
API. Generate a key once, store it in a protected backend environment file or
secret manager, and back it up separately from the encrypted database. Keep a
versioned, access-controlled offline backup; restoring the database requires
the exact key that encrypted its credentials. Do not rotate the key until
credentials have been migrated with an explicit re-encryption procedure:

```text
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Set the output as `SECPROBE_INTEGRATION_ENCRYPTION_KEY` and restart the backend.
Alternatively, a 64-character hexadecimal key (32 random bytes) is accepted and
converted to Fernet encoding in memory.
Losing or changing the key makes existing integration credentials
undecryptable; restore the matching key from backup or reconnect affected
integrations after deliberately replacing the key. Never commit the key. A
server-configured `SECPROBE_GITHUB_TOKEN` remains supported; the Integrations
page reports that source explicitly and Disconnect disables its use by SAST.
GitHub token entry on the page is sent only in the authenticated request body,
verified against GitHub, encrypted before persistence, and never returned to
the browser. Set `SECPROBE_ENVIRONMENT=production` to reject GitHub and webhook
credential submissions received over non-TLS requests; a TLS-terminating
reverse proxy must configure Flask's trusted proxy handling so `request.is_secure`
reflects the verified external scheme. Repository metadata and recent commit
lookups use the same credential and existing repository SAST continues to use
the authenticated tenant's credential server-side. Fine-grained GitHub PATs
should grant only read access to repository contents for repositories being
inspected; account validation uses the read-only `/user` endpoint.

Generic webhooks require HTTPS on port 443 without URL credentials, query
strings, or fragments. Every delivery resolves the hostname, rejects any
non-public address, pins the HTTPS connection to the checked public address,
does not follow redirects, applies a bounded timeout, and retries transient
failures at most twice (three total attempts). The configured signing secret
is encrypted and used only to compute an `X-SecProbe-Signature` HMAC-SHA256
header; it is never sent in the payload. The signature is
`sha256=<lowercase hex HMAC>` over the exact UTF-8 request-body bytes. Receivers
must compare it in constant time, for example:

```python
expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(request.headers["X-SecProbe-Signature"], expected):
    reject_request()
```

Payloads contain scan metadata and finding counts only. Events supported are
`scan_completed`, `scan_failed`, `critical_finding`, and
`security_gate_failed`; the explicit test action delivers
`{"event":"test","source":"secprobe_integrations_test",...}`. Webhook
configuration is reported as **configured**, not connected, until an actual
successful delivery is recorded. The status endpoint reports the latest
delivery event, HTTP status, attempt count, and timestamp without exposing its
URL or signing secret. The deterministic security gate fails when a completed
scan has at least one Critical finding. Integration rows are keyed by tenant;
legacy singleton credentials migrate to the original default tenant
`org_secprobe_hq` without decrypting or rewriting the ciphertext.

#### Integration authentication and local HTTPS

Every integration route requires the server to authenticate an administrator;
loopback addresses and missing credentials are never treated as authentication.
In the application's enterprise mode, enable `SECPROBE_ENTERPRISE_AUTH=true`
(legacy alias: `secprobe_ENTERPRISE_AUTH`), allowlist keys in `SECPROBE_API_KEYS`
(legacy alias: `SECPROBE_API_KEYS`), and provide role/tenant mappings in
`SECPROBE_API_KEY_CONTEXTS` (legacy alias: `SECPROBE_API_KEY_CONTEXTS`) as a JSON object, for example:

```text
SECPROBE_API_KEYS=<random-admin-key>,<random-scanner-key>
SECPROBE_API_KEY_CONTEXTS={"<random-admin-key>":{"role":"admin","tenant_id":"org-a"},"<random-scanner-key>":{"role":"scanner","tenant_id":"org-a"}}
```

The browser never embeds a configured API key. On the Integrations page, an
administrator enters their key into a password field; it is held in memory for
the current tab session only, sent in the `X-API-KEY` header, and cleared on
reload. The backend enforces the role and tenant mapping on every request.
Cross-origin frontend policy is not an authorization boundary.

Scanner HTTP requests validate each redirect before following it. The crawler
only follows redirects that remain on the exact authorized target origin; the
async scanner keeps redirects on the same hostname and port, with only a
default-port HTTP-to-HTTPS upgrade permitted. Redirect loops are bounded, and
out-of-scope or unsafe destinations are rejected. Scanner HTTP clients validate
TLS certificates; install the target's trusted CA in the scanner environment
rather than disabling certificate verification.

For isolated local development only, the application also supports an explicit
single-tenant administrator bootstrap. Set
`SECPROBE_ENABLE_DEV_INTEGRATION_AUTH=true`,
`SECPROBE_DEV_INTEGRATION_ADMIN_KEY` to a random value of at least 32
characters, `SECPROBE_DEV_INTEGRATION_TENANT_ID` to the intended local tenant,
`SECPROBE_ENVIRONMENT=development`, and bind `SCANNER_HOST=127.0.0.1`.
This bootstrap is rejected in production and on a non-loopback bind. Keep this
key only in the ignored backend `.env`; enter it directly in the Integrations
page. Do not put it in a `VITE_*` variable, source code, or chat.

For trusted local HTTPS on Windows, install `mkcert` and trust its local
development CA, then generate a certificate for both local names:

```powershell
winget install --id FiloSottile.mkcert -e
mkcert -install
New-Item -ItemType Directory -Force backend\certs
mkcert -cert-file backend\certs\localhost.pem -key-file backend\certs\localhost-key.pem 127.0.0.1 localhost
Copy-Item frontend\.env.example frontend\.env.local
```

The certificate and key directory is gitignored. In the existing
`backend\.env`, set `SCANNER_HOST=127.0.0.1`,
`SECPROBE_TLS_CERT_FILE=certs\localhost.pem`,
`SECPROBE_TLS_KEY_FILE=certs\localhost-key.pem`,
`SECPROBE_ENABLE_DEV_INTEGRATION_AUTH=true`, and the local admin key/tenant
settings above. Do not overwrite the existing encryption key. Set
`SECPROBE_ALLOWED_ORIGINS=https://127.0.0.1:8443,https://localhost:8443`.
The copied frontend `.env.local` configures the browser API URL and Vite
certificate paths; restart both servers after configuration. Start the backend
from `backend` with `python api_server.py` and the frontend from `frontend` with
`npm run dev -- --host 127.0.0.1`, then open
`https://127.0.0.1:8443`. Confirm the browser trusts the certificate before
entering any credential. The backend uses TLS only when both certificate paths
are set; setting an HTTPS URL alone does not enable TLS.

For production, set `SECPROBE_ENVIRONMENT=production` and
`SECPROBE_ENTERPRISE_AUTH=true` (legacy alias: `SECPROBE_ENTERPRISE_AUTH`), serve
`api_server:application` using a
production WSGI server, and terminate TLS at a maintained reverse proxy.
Configure `SECPROBE_TRUSTED_PROXY_COUNT` only to the exact number of trusted
proxy hops and firewall the backend so clients cannot reach it around that
proxy. Only then will the app trust forwarded scheme/host headers for secure
request detection. Production credential endpoints reject requests that do
not arrive with a verified HTTPS scheme. The direct `python api_server.py`
development server refuses to start in production mode.

#### Administrator target approval and network policy

No approved targets is the default: terminal sessions use Docker
`network_mode=none`, have no route, and cannot reach public or internal hosts.
Nmap's “failed to determine route” in this mode is an intentional denial, not a
missing route to repair in the shell.

To approve individual globally routable IPv4 addresses, configure the backend
process environment before starting `api_server.py`:

```powershell
$env:SECPROBE_TERMINAL_ALLOWED_TARGETS = "203.0.113.25"
python api_server.py
```

Run `api_server.py` from the `backend` directory after setting the variable.
Replace the documentation-only address with an exact target that the
administrator is authorized to assess. Do not use a hostname, range, wildcard,
or address supplied by a terminal user. To explicitly approve exact RFC1918
private IPv4 hosts in a controlled environment, use the separate
`SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS` variable (for example,
`192.168.50.12`). Configure these variables only in the trusted backend
environment and restart the API; existing sessions retain their creation-time
policy. Hostnames/CIDRs, IPv6, loopback, link-local/metadata, multicast,
reserved, and unspecified addresses are rejected. Up to 128 unique exact IPs
across both lists are accepted.

When any target is approved, each session gets a separate network namespace
and a minimal firewall gateway. Gateway output defaults to DROP, DNS points to
an unavailable local resolver, IPv6 is disabled, the Docker bridge gateway is
blocked, and cloud metadata/link-local destinations (`169.254.0.0/16`) are
explicitly denied. Only the configured destination IPv4 addresses are
permitted; other addresses, DNS-resolved destinations, redirects, proxy
changes, and alternate textual encodings still encounter the same packet
firewall. An explicitly configured exact RFC1918 target is the only way to
permit a private address; host-gateway and link-local metadata remain blocked.
All ports on an approved IP are reachable to support authorized port scans.
Nmap runs unprivileged; use TCP connect scans such as
`nmap -sT -Pn -n <approved-ip>`. Raw SYN scans are not enabled. DNS lookups
fail by design; use the exact approved IP.

The policy is enforced in the gateway network namespace, not by shell command
filtering. The shell has no capability to edit routes or firewall rules. The
admin approval list is backend configuration, not a browser-controlled
parameter.

After building and configuring the backend, validate with a controlled
authorized fixture only. For example, start a test service on an isolated
Docker network and use the opt-in Docker integration test:

```text
python -m pytest tests/test_terminal_docker_integration.py -q
```

This test requires the image and Docker Engine and creates only local containers
on a Docker network marked `internal`; it does not scan public targets.

Session ownership is process-local; production deployments must route session
creation and its Socket.IO connection to the same backend worker (or use a
single backend worker). Socket.IO events `terminal_connect`, `terminal_input`,
`terminal_resize`, and `terminal_terminate` require an authenticated admin
socket and enforce both tenant and API-key-principal ownership. Runtime defaults
can be adjusted with `SECPROBE_TERMINAL_IMAGE`,
`SECPROBE_TERMINAL_SESSION_TIMEOUT_SECONDS`, and
`SECPROBE_TERMINAL_IDLE_TIMEOUT_SECONDS`; timeouts are capped by the service.

### Repository SAST

`POST /api/scan/repo` runs the existing repository SAST analyzers against a
GitHub repository or a local directory explicitly allow-listed by
`SECPROBE_SAST_LOCAL_ROOTS`. GitHub inputs must be credential-free HTTPS
`github.com/{owner}/{repo}` URLs. An optional `branch` selects the shallow
checkout branch. Private repositories use the backend-only
`SECPROBE_GITHUB_TOKEN` setting; request bodies containing a `token` field are
rejected. Local paths outside configured roots are rejected. Scan state and
reports include repository metadata but never token material.

Example GitHub request:

```json
{
  "source_type": "github",
  "repository": "https://github.com/example/project",
  "branch": "main"
}
```

Example local request (path must be within an allow-listed root):

```json
{
  "source_type": "local",
  "local_path": "C:\\src\\project"
}
```

Repository acquisition is shallow and occurs in a temporary workspace. The
workspace is removed on success and failure. Repository code is analyzed as
data and is not executed.

## Socket.IO

| Event | Direction | Purpose |
|---|---|---|
| `connect` | Client to server | Connect and receive the `backend_status` event |
| `disconnect` | Client to server | Disconnect notification |
| `scan_progress` | Server to clients | Live scan progress events |
