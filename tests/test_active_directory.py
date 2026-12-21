import ssl
from unittest.mock import patch

import pytest
from ldap3 import MOCK_SYNC, OFFLINE_AD_2012_R2, Connection, Server
from ldap3.core.exceptions import LDAPSocketOpenError

from mcp_adapter.active_directory import ActiveDirectory, DirectoryError, json_value
from mcp_adapter.config import Settings

BASE = "DC=example,DC=com"
USER_DN = f"CN=Example User,{BASE}"


@pytest.fixture
def directory(settings):
    return ActiveDirectory(
        Settings(
            _env_file=None,
            **(
                settings.model_dump()
                | {
                    "ad_server": "dc.example.com",
                    "ad_base_dn": BASE,
                    "ad_bind_user": "reader@example.com",
                    "ad_bind_password": "secret",
                }
            ),
        )
    )


@pytest.fixture
def ldap_connection():
    connection = Connection(Server("mock", get_info=OFFLINE_AD_2012_R2), client_strategy=MOCK_SYNC)
    connection.strategy.add_entry(
        USER_DN,
        {
            "objectClass": ["top", "person", "user"],
            "objectCategory": "person",
            "sAMAccountName": "example",
            "userPrincipalName": "example@example.com",
            "displayName": "Example User",
            "mail": "example@example.com",
            "distinguishedName": USER_DN,
        },
    )
    connection.bind()
    return connection


@pytest.mark.anyio
async def test_search_exact_identity_and_requested_attributes(directory, ldap_connection):
    with patch("mcp_adapter.active_directory.Connection", return_value=ldap_connection) as create:
        result = await directory.get_user("example", ["mail"])
    assert result == {"distinguished_name": USER_DN, "attributes": {"mail": "example@example.com"}}
    server = create.call_args.args[0]
    assert server.ssl and server.port == 636 and server.tls.validate == ssl.CERT_REQUIRED
    assert create.call_args.kwargs["auto_referrals"] is False


@pytest.mark.anyio
@pytest.mark.parametrize("identity", ["example@example.com", USER_DN])
async def test_search_other_supported_identities(directory, ldap_connection, identity):
    with patch("mcp_adapter.active_directory.Connection", return_value=ldap_connection):
        assert (await directory.get_user(identity, ["mail"]))["distinguished_name"] == USER_DN


@pytest.mark.anyio
async def test_escaped_filter_and_not_found(directory, ldap_connection):
    with patch("mcp_adapter.active_directory.Connection", return_value=ldap_connection):
        with pytest.raises(DirectoryError, match="not found"):
            await directory.get_user("*)(objectClass=*", ["mail"])


@pytest.mark.anyio
async def test_literal_special_characters_in_identity(directory, ldap_connection):
    ldap_connection.strategy.add_entry(
        f"CN=Special,{BASE}",
        {
            "objectClass": ["top", "person", "user"],
            "objectCategory": "person",
            "sAMAccountName": "special*user",
            "mail": "special@example.com",
        },
    )
    with patch("mcp_adapter.active_directory.Connection", return_value=ldap_connection):
        result = await directory.get_user("special*user", ["mail"])
    assert result["attributes"]["mail"] == "special@example.com"


@pytest.mark.anyio
async def test_ambiguous_identity(directory, ldap_connection):
    ldap_connection.strategy.add_entry(
        f"CN=Second,{BASE}",
        {
            "objectClass": ["top", "person", "user"],
            "objectCategory": "person",
            "sAMAccountName": "other",
            "userPrincipalName": "example",
        },
    )
    with patch("mcp_adapter.active_directory.Connection", return_value=ldap_connection):
        with pytest.raises(DirectoryError, match="multiple users"):
            await directory.get_user("example", ["mail"])


@pytest.mark.anyio
async def test_connection_errors_are_generic(directory):
    with patch(
        "mcp_adapter.active_directory.Connection", side_effect=LDAPSocketOpenError("secret")
    ):
        with pytest.raises(DirectoryError, match="^Active Directory request failed$"):
            await directory.get_user("example", ["mail"])


@pytest.mark.anyio
async def test_bad_ca_bundle_error_is_generic(directory, tmp_path):
    directory.settings = directory.settings.model_copy(
        update={"ad_ca_bundle": tmp_path / "missing"}
    )
    with pytest.raises(DirectoryError, match="^Active Directory request failed$"):
        await directory.get_user("example", ["mail"])


@pytest.mark.anyio
async def test_unconfigured_directory(settings):
    with pytest.raises(DirectoryError, match="not configured"):
        await ActiveDirectory(settings).get_user("example", ["mail"])


def test_binary_values_are_json_serializable():
    assert json_value([b"\x00\xff"]) == [{"base64": "AP8="}]
