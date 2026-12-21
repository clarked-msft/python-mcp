from unittest.mock import AsyncMock

import httpx
import pytest

from mcp_adapter.active_directory import ActiveDirectory, DirectoryError
from mcp_adapter.downstream import DownstreamAPI
from mcp_adapter.server import create_server

pytestmark = pytest.mark.anyio


@pytest.fixture
async def client(settings):
    app = create_server(settings).streamable_http_app()
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000"
        ) as http:
            yield http


async def rpc(client, bearer, method, params=None):
    return await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {bearer}",
            "Accept": "application/json, text/event-stream",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )


async def test_authentication_and_metadata(client, token, settings):
    response = await client.get("/mcp")
    assert response.status_code == 401
    assert "resource_metadata=" in response.headers["www-authenticate"]
    assert (await rpc(client, "invalid", "tools/list")).status_code == 401
    assert (await rpc(client, token(aud="wrong-api"), "tools/list")).status_code == 401
    assert (await rpc(client, token(scp="unrelated"), "tools/list")).status_code == 403
    app_only = await rpc(client, token(scp=None, roles=["access_as_user"]), "tools/list")
    assert app_only.status_code == 403
    metadata = await client.get("/.well-known/oauth-protected-resource/mcp")
    assert metadata.status_code == 200
    assert metadata.json()["resource"] == settings.mcp_resource_url
    assert metadata.json()["authorization_servers"] == [settings.entra_authority_url]
    assert metadata.json()["scopes_supported"] == settings.entra_required_scopes


async def test_mcp_initialize_list_and_stub(client, token):
    response = await rpc(
        client,
        token(),
        "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    )
    assert response.status_code == 200
    assert response.json()["result"]["serverInfo"]["name"] == "MCP Adapter"
    listing = await rpc(client, token(), "tools/list")
    assert listing.status_code == 200
    tools = listing.json()["result"]["tools"]
    assert [tool["name"] for tool in tools] == [
        "get_record",
        "get_ad_user",
        "get_ad_user_attributes",
    ]
    assert tools[0]["inputSchema"]["required"] == ["record_id"]
    response = await rpc(
        client, token(), "tools/call", {"name": "get_record", "arguments": {"record_id": "42"}}
    )
    result = response.json()["result"]
    assert result["isError"]
    assert "Implement DownstreamAPI.get_record" in result["content"][0]["text"]


async def test_tool_adapter_success_input_validation_and_http_errors(client, token, monkeypatch):
    adapter = AsyncMock(return_value={"id": "42", "name": "Example"})
    monkeypatch.setattr(DownstreamAPI, "get_record", adapter)
    params = {"name": "get_record", "arguments": {"record_id": "42"}}
    result = (await rpc(client, token(), "tools/call", params)).json()["result"]
    assert not result.get("isError", False)
    assert result["structuredContent"] == {"id": "42", "name": "Example"}
    adapter.assert_awaited_once_with("42")

    params["arguments"]["record_id"] = ""
    result = (await rpc(client, token(), "tools/call", params)).json()["result"]
    assert result["isError"]
    assert adapter.await_count == 1

    params["arguments"]["record_id"] = "42"
    adapter.side_effect = httpx.ConnectError("Sensitive internal error details")
    result = (await rpc(client, token(), "tools/call", params)).json()["result"]
    assert result["isError"]
    assert "The downstream API request failed" in result["content"][0]["text"]
    assert "Sensitive internal" not in str(result)


async def test_ad_tools_and_validation(client, token, monkeypatch):
    lookup = AsyncMock(
        return_value={
            "distinguished_name": "CN=User,DC=example,DC=com",
            "attributes": {"mail": ["user@example.com"]},
        }
    )
    monkeypatch.setattr(ActiveDirectory, "get_user", lookup)
    params = {
        "name": "get_ad_user_attributes",
        "arguments": {"identity": "user", "attributes": ["mail"]},
    }
    result = (await rpc(client, token(), "tools/call", params)).json()["result"]
    assert not result.get("isError", False)
    assert result["structuredContent"]["attributes"]["mail"] == ["user@example.com"]
    lookup.assert_awaited_once_with("user", ["mail"])

    params["arguments"]["attributes"] = ["mail)(objectClass=*"]
    result = (await rpc(client, token(), "tools/call", params)).json()["result"]
    assert result["isError"]
    assert lookup.await_count == 1

    params["arguments"].pop("attributes")
    result = (await rpc(client, token(), "tools/call", params)).json()["result"]
    assert not result.get("isError", False)
    lookup.assert_awaited_with("user", ["*"])

    params = {"name": "get_ad_user", "arguments": {"identity": "user"}}
    lookup.side_effect = DirectoryError("Active Directory user not found")
    result = (await rpc(client, token(), "tools/call", params)).json()["result"]
    assert result["isError"]
    assert "user not found" in result["content"][0]["text"]


async def test_untrusted_host_is_rejected(client, token):
    response = await client.post(
        "/mcp",
        headers={"Host": "attacker.example", "Authorization": f"Bearer {token()}"},
        json={},
    )
    assert response.status_code == 421


@pytest.mark.parametrize("host", ["mcp.internal.example", "mcp.internal.example:443"])
async def test_https_default_port_host_headers(settings, token, host):
    external = settings.model_copy(update={"mcp_resource_url": "https://mcp.internal.example/mcp"})
    app = create_server(external).streamable_http_app()
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://mcp.internal.example",
            headers={"Host": host},
        ) as client:
            response = await rpc(client, token(), "tools/list")
            assert response.status_code == 200
