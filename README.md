# MCP Adapter

A Python **Streamable HTTP** MCP server at `/mcp`, protected by Microsoft Entra
access tokens, with read-only tools for on-premises Active Directory over LDAPS.
An optional downstream REST API adapter skeleton is also included.

No public-cloud identity endpoints are hardcoded. Authentication is mandatory;
this skeleton uses delegated user scopes, not app-only tokens. It uses the official
MCP Python SDK's v1 API, with resolved dependencies in `uv.lock` and a hashed
runtime dependency export in `requirements.txt`.

## Run locally

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
cp .env.example .env
# Edit .env and supply your environment's public signing keys as described below.
uv sync --frozen
uv run --frozen mcp-adapter
```

The default listener is `127.0.0.1:8000`. Configuration comes from environment
variables or `.env` in the working directory; environment variables take precedence.
Keep `.env`, internal certificates, and signing-key snapshots out of source control.

## Entra configuration

In **your environment's** Entra administration interface:

1. Register an API application for this MCP server. For v2 tokens, configure the
   API to request access-token version 2. Expose a delegated scope such as
   `api://<api-app-id>/access_as_user`.
2. Register or reuse a client application, grant it that delegated permission,
   and obtain the required consent. Configure the client's redirect URI for its
   authorization-code/PKCE flow, or enable device-code/public-client flow where
   your environment supports it. The API server needs **no client secret** to
   validate tokens.
3. Configure the MCP client with that registered client ID, your local authority,
   and the full delegated scope. Send the resulting **API access token** as
   `Authorization: Bearer <token>` on every MCP HTTP request. Do not send an ID
   token, a Graph token, or a token intended for the downstream API.

Set these values in `.env` (the example uses deliberately non-routable names):

| Setting | Meaning |
| --- | --- |
| `ENTRA_TENANT_ID` | Exact tenant GUID expected in `tid` |
| `ENTRA_AUTHORITY_URL` | Authorization-server identifier advertised in MCP metadata; for v2, usually `https://<identity-host>/<tenant>/v2.0` |
| `ENTRA_ISSUER` | Exact `issuer` from your trusted OpenID configuration, matching JWT `iss`, including any trailing slash |
| `ENTRA_AUDIENCE` | Exact API token `aud`; usually the API application GUID for v2, not the client application's ID |
| `ENTRA_REQUIRED_SCOPES` | Nonempty JSON array of delegated scopes, e.g. `["api://<api-app-id>/access_as_user"]`; **all** are required |
| `ENTRA_JWKS_FILE` / `ENTRA_JWKS_URL` | Exactly one source of trusted public signing keys |
| `ENTRA_CA_BUNDLE` | Optional PEM trust bundle for the HTTPS JWKS connection |
| `ENTRA_JWKS_CACHE_SECONDS` | Online JWKS cache lifetime, default 300 seconds |
| `MCP_RESOURCE_URL` | Client-visible endpoint URL, ending in `/mcp` |
| `MCP_HOST` / `MCP_PORT` | Bind address and port, default `127.0.0.1:8000` |
| `AD_SERVER` | Domain controller hostname matching its TLS certificate, not a URL |
| `AD_PORT` | LDAPS port, default 636 |
| `AD_BASE_DN` | Search base DN, e.g. `DC=internal,DC=example` |
| `AD_BIND_USER` / `AD_BIND_PASSWORD` | Service account UPN or bind DN and password |
| `AD_CA_BUNDLE` | Optional PEM trust bundle for the domain controller's certificate |
| `AD_TIMEOUT_SECONDS` | LDAP connection and receive timeout, default 30 seconds |
| `DOWNSTREAM_API_BASE_URL` | Optional downstream REST API root, preferably ending in `/` |
| `DOWNSTREAM_API_TIMEOUT_SECONDS` | Downstream request timeout, default 30 seconds |
| `DOWNSTREAM_API_CA_BUNDLE` | Optional PEM trust bundle for downstream HTTPS requests |

Read the issuer and `jwks_uri` from the trusted OpenID configuration published by
your tenant/cloud. Do not derive trusted configuration from an unverified token.
The authority advertised to clients and the exact JWT issuer are separate settings
because sovereign/private deployments and v1 token issuers can differ. The verifier
supports RS256 tokens with `azp` (v2) or `appid` (v1), but you must set the matching
issuer and audience explicitly. Entra's `scp` contains short names; a configured
scope ending in `/access_as_user` is matched to `access_as_user` after audience,
issuer, tenant, signature, expiration, and not-before validation.

The server publishes OAuth protected-resource metadata at
`/.well-known/oauth-protected-resource/mcp`, and unauthenticated requests receive
a `401` discovery challenge. It is a **resource server**, not an OAuth proxy or an
authorization server: it does not register clients dynamically or implement a login
page. Use an MCP client that supports a pre-registered Entra client, or supplies
externally acquired bearer tokens. Metadata discovery alone does not guarantee
automatic Entra sign-in with every MCP client.

### Offline signing-key mode

Obtain the JWKS JSON from your environment's trusted Entra `jwks_uri` through an
approved transfer path. Copy the complete **public** key set (including `kid`,
`kty`, `n`, and `e`) to `config/entra-jwks.json`:

```bash
mkdir -p config
# Transfer the trusted JWKS document here; do not generate replacement identity keys.
```

Set `ENTRA_JWKS_FILE=./config/entra-jwks.json` and leave `ENTRA_JWKS_URL` unset.
The server loads keys at startup and performs **no discovery, JWKS fetch, token
introspection, or other identity-network requests**. Protect the file's integrity.
Refresh it through your approved process when signing keys rotate, keeping needed
overlapping keys, then restart **all** server workers. Unknown keys fail closed.

Offline verification does not make token acquisition offline: clients must reach
your environment's Entra authorization/token endpoints to obtain or refresh tokens.
Existing tokens work only until expiry. JWT validation does not detect revocation
before expiry; keep system clocks synchronized.

### Reachable identity-service mode

Unset `ENTRA_JWKS_FILE` and set `ENTRA_JWKS_URL` to your environment's trusted
HTTPS `jwks_uri`. Keys are fetched on demand, cached, and refreshed on an unknown
key ID, with a 30-second refresh cooldown to limit untrusted requests. A newly
rotated key may be rejected until that cooldown ends. Fetches time out after five seconds.
Unavailable keys reject the token;
there is no fallback to another cloud or unsigned tokens. An internal CA bundle
can be supplied without disabling TLS verification.

## Active Directory tools

Configure the four `AD_SERVER`, `AD_BASE_DN`, `AD_BIND_USER`, and
`AD_BIND_PASSWORD` settings together. The server uses a simple bind over LDAPS;
the domain controller must present a trusted certificate whose name matches
`AD_SERVER`. Supply `AD_CA_BUNDLE` when the issuing CA is not in the system trust
store. LDAP referrals are not followed. Use a dedicated account with only the
directory read permissions needed, and keep its password out of source control.
Neither Kerberos nor NTLM is required for this bind.

* `get_ad_user(identity)` retrieves common user attributes.
* `get_ad_user_attributes(identity, attributes)` retrieves the named LDAP
  attributes, for example `["department", "title", "memberOf"]`. Omit
  `attributes` to request all readable user attributes (`*`).

`identity` is an exact sAMAccountName, userPrincipalName, or distinguished name
within `AD_BASE_DN`. A missing or ambiguous identity is an error. Both tools return
the distinguished name and an attribute map. Depending on the directory schema,
attribute values may be single values or lists; binary values are represented as
`{"base64": "..."}`. AD controls which attributes the service account can read;
operational/constructed attributes may need to be explicitly requested. Use LDAP
attribute names rather than PowerShell's computed property names.

Every caller with the configured Entra scope can use these tools, and all directory
queries run as the shared service account, not the caller. Restrict its permissions
and access to this MCP server accordingly; this does not implement per-user AD
authorization. No connection to a domain controller is made until a tool is called.

## Implement the tools

The supplied `get_record` tool intentionally returns an MCP tool error until its
adapter is implemented. Replace `DownstreamAPI.get_record`, for example:

```python
from urllib.parse import quote


async def get_record(self, record_id: str) -> dict:
    response = await self.http.get(f"records/{quote(record_id, safe='')}")
    response.raise_for_status()
    return response.json()
```

The shared async HTTP client has the configured base URL, timeout, and CA bundle;
redirects and environment-derived proxies are disabled. Keep request paths relative
to preserve the base URL's `/api/` prefix. Adapt the request and response shape to
your API. Keep URLs server-controlled rather than accepting arbitrary URLs as tool
arguments. Add downstream credentials separately if needed: **never forward the MCP
bearer token to the downstream API**. Expected HTTP failures are converted into generic
tool errors instead of exposing upstream response bodies.

Add tools to `register_tools` using the existing typed-argument and lifespan-context
pattern. `get_access_token()` from `mcp.server.auth.middleware.auth_context` is
available inside authenticated tool calls if you need subject/client identity for
additional per-user authorization. The current scope gate grants every authorized
caller access to all registered tools; implement finer downstream resource permissions
where necessary.

For network deployment, terminate HTTPS at a trusted reverse proxy and set
`MCP_RESOURCE_URL` to the external HTTPS URL. Set `MCP_HOST=0.0.0.0` only when
network access is intended. Preserve the external `Host` header and the
`Authorization` header when proxying to `/mcp`; the external host/origin are
explicitly allowlisted for DNS-rebinding protection. Restrict direct backend access.
Do not log bearer tokens at the proxy or application layer.

## Transfer and install without internet access

Prepare on a connected machine with the **same Python minor version, OS, and
architecture** as the target, including compatible system libraries. `uv.lock`
pins the development environment; `requirements.txt` pins runtime packages with
hashes. After changing dependencies, regenerate both before preparing the bundle:

```bash
uv lock
uv export --frozen --no-dev --no-emit-project --format requirements-txt -o requirements.txt
uv build --wheel
mkdir -p wheelhouse
python -m pip download --only-binary=:all: --require-hashes -r requirements.txt -d wheelhouse
cp dist/mcp_adapter-0.1.0-py3-none-any.whl wheelhouse/
```

Transfer the project (including your implemented tools), `requirements.txt`, and
`wheelhouse/` using your approved process. Transfer `.env`, trusted CA bundles,
and the JWKS file separately as needed. On the isolated machine, use its existing
Python installation with `venv` and `pip` available; **uv is not required**:

```bash
python -m venv .venv
.venv/bin/python -m pip install --no-index --find-links=wheelhouse --require-hashes -r requirements.txt
.venv/bin/python -m pip install --no-index --no-deps wheelhouse/mcp_adapter-0.1.0-py3-none-any.whl
.venv/bin/mcp-adapter
```

Rebuild and transfer the project wheel after implementing or changing tools. No
compiler, package index, cloud SDK, or build backend is needed on the target.

## Docker

Build on a connected machine for the target container platform:

```bash
docker build -t mcp-adapter:0.1.0 .
```

The multi-stage image installs the hashed runtime requirements, runs as UID/GID
`10001:10001`, and binds to port 8000 inside the container. Override the base image
with `--build-arg PYTHON_IMAGE=<internal-registry>/python:3.13-slim-bookworm` if
needed. Image builds require access to the base image, Python packages, and build
backend; running the built image in offline-JWKS mode does not.

Keep the configured `.env` and trusted identity files outside the image. From the
project directory, with `config/entra-jwks.json` present:

```bash
docker run --rm --name mcp-adapter \
  --env-file .env \
  -e MCP_HOST=0.0.0.0 \
  -e ENTRA_JWKS_FILE=/app/config/entra-jwks.json \
  --mount type=bind,src="$(pwd)/config",dst=/app/config,readonly \
  -p 127.0.0.1:8000:8000 \
  mcp-adapter:0.1.0
```

Use the **unquoted** JSON array syntax shown in `.env.example` for
`ENTRA_REQUIRED_SCOPES`: Docker's `--env-file` does not strip surrounding shell
quotes. Keep `ENTRA_JWKS_URL` unset in offline mode. Mounted keys/CA bundles must
be readable by UID 10001; map any configured CA paths to their container paths.
`MCP_RESOURCE_URL` remains the client-visible URL, not the container bind address.
The explicit `MCP_HOST` override prevents the local `.env` loopback default from
making the container unreachable. For remote clients, use the HTTPS reverse-proxy
configuration described above rather than exposing cleartext HTTP publicly.

Transfer the built image into the air gap using your approved process:

```bash
docker image save -o mcp-adapter-0.1.0.tar mcp-adapter:0.1.0
# On the isolated machine:
docker image load -i mcp-adapter-0.1.0.tar
```

Transfer `.env` and `config/` separately. Rebuild and transfer the image after
changing tool implementations. `.dockerignore` excludes local configuration,
signing-key snapshots, credentials, virtual environments, and wheel bundles from
the build context.

## Validate

```bash
uv sync --frozen
uv run --frozen pytest
uv run --frozen ruff check .
uv run --frozen ruff format --check .
```

Tests generate temporary RSA keys locally and exercise authentication and real MCP
HTTP requests without contacting Entra or a downstream API. With the server running,
an unauthenticated request should return `401`:

```bash
curl -i http://127.0.0.1:8000/mcp
```
