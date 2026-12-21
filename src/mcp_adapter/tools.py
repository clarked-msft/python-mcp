from typing import Annotated, Any

import httpx
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import Field

from mcp_adapter.active_directory import DirectoryError

UserIdentity = Annotated[str, Field(min_length=1, max_length=1024)]
AttributeName = Annotated[
    str, Field(pattern=r"^(\*|[A-Za-z][A-Za-z0-9-]*|[0-9]+(\.[0-9]+)+)$", max_length=128)
]


def register_tools(server: FastMCP) -> None:
    @server.tool()
    async def get_record(
        record_id: Annotated[str, Field(min_length=1, max_length=128)], ctx: Context
    ) -> dict[str, Any]:
        """Get a record by identifier. The downstream API adapter must be implemented first."""
        api = ctx.request_context.lifespan_context.downstream
        try:
            return await api.get_record(record_id)
        except NotImplementedError as exc:
            raise ToolError(
                "Implement DownstreamAPI.get_record in downstream.py before using this tool"
            ) from exc
        except httpx.HTTPError as exc:
            raise ToolError("The downstream API request failed") from exc

    @server.tool()
    async def get_ad_user(identity: UserIdentity, ctx: Context) -> dict[str, Any]:
        """Find one AD user by sAMAccountName, userPrincipalName, or distinguished name."""
        directory = ctx.request_context.lifespan_context.active_directory
        try:
            return await directory.get_user(
                identity,
                [
                    "sAMAccountName",
                    "userPrincipalName",
                    "displayName",
                    "mail",
                    "userAccountControl",
                ],
            )
        except DirectoryError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool()
    async def get_ad_user_attributes(
        identity: UserIdentity,
        ctx: Context,
        attributes: Annotated[
            list[AttributeName] | None, Field(min_length=1, max_length=100)
        ] = None,
    ) -> dict[str, Any]:
        """Get named LDAP attributes, or omit attributes to request all readable ones."""
        directory = ctx.request_context.lifespan_context.active_directory
        try:
            return await directory.get_user(
                identity, attributes if attributes is not None else ["*"]
            )
        except DirectoryError as exc:
            raise ToolError(str(exc)) from exc
