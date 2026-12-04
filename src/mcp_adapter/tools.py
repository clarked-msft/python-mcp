from typing import Annotated, Any

import httpx
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import Field

from mcp_adapter.downstream import DownstreamAPI


def register_tools(server: FastMCP) -> None:
    @server.tool()
    async def get_record(
        record_id: Annotated[str, Field(min_length=1, max_length=128)], ctx: Context
    ) -> dict[str, Any]:
        """Get a record by identifier. The downstream API adapter must be implemented first."""
        api: DownstreamAPI = ctx.request_context.lifespan_context
        try:
            return await api.get_record(record_id)
        except NotImplementedError as exc:
            raise ToolError(
                "Implement DownstreamAPI.get_record in downstream.py before using this tool"
            ) from exc
        except httpx.HTTPError as exc:
            raise ToolError("The downstream API request failed") from exc
