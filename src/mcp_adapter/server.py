import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

from mcp_adapter.active_directory import ActiveDirectory
from mcp_adapter.auth import EntraTokenVerifier
from mcp_adapter.config import Settings
from mcp_adapter.downstream import DownstreamAPI
from mcp_adapter.tools import register_tools


@dataclass
class ServerContext:
    downstream: DownstreamAPI
    active_directory: ActiveDirectory


def create_server(settings: Settings | None = None) -> FastMCP:
    settings = settings or Settings()
    resource = AnyHttpUrl(settings.mcp_resource_url)
    origin = str(resource).removesuffix("/mcp")
    allowed_hosts = [f"{resource.host}:{resource.port}"]
    if resource.port in (80, 443):
        allowed_hosts.append(resource.host)

    @asynccontextmanager
    async def lifespan(_: FastMCP) -> AsyncIterator[ServerContext]:
        async with httpx.AsyncClient(
            base_url=str(settings.downstream_api_base_url or ""),
            timeout=settings.downstream_api_timeout_seconds,
            verify=ssl.create_default_context(cafile=settings.downstream_api_ca_bundle),
            trust_env=False,
            follow_redirects=False,
        ) as http:
            yield ServerContext(DownstreamAPI(http), ActiveDirectory(settings))

    server = FastMCP(
        "MCP Adapter",
        host=settings.mcp_host,
        port=settings.mcp_port,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        token_verifier=EntraTokenVerifier(settings),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(settings.entra_authority_url),
            resource_server_url=resource,
            required_scopes=settings.entra_required_scopes,
            validate_token_resource=False,  # Entra's aud is validated against ENTRA_AUDIENCE.
        ),
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=[origin],
        ),
        lifespan=lifespan,
    )
    register_tools(server)
    return server


def main() -> None:
    create_server().run(transport="streamable-http")


if __name__ == "__main__":
    main()
