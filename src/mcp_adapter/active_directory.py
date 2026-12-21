import base64
import ssl
from datetime import date, datetime
from typing import Any

import anyio
from ldap3 import SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from mcp_adapter.config import Settings


class DirectoryError(Exception):
    pass


def json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, list):
        return [json_value(item) for item in value]
    return value


class ActiveDirectory:
    def __init__(self, settings: Settings):
        self.settings = settings

    async def get_user(self, identity: str, attributes: list[str]) -> dict[str, Any]:
        return await anyio.to_thread.run_sync(self._get_user, identity, attributes)

    def _get_user(self, identity: str, attributes: list[str]) -> dict[str, Any]:
        settings = self.settings
        if not settings.ad_server:
            raise DirectoryError("Active Directory is not configured")
        escaped = escape_filter_chars(identity)
        search_filter = (
            "(&(objectCategory=person)(objectClass=user)"
            f"(|(sAMAccountName={escaped})(userPrincipalName={escaped})"
            f"(distinguishedName={escaped})))"
        )
        try:
            server = Server(
                settings.ad_server,
                port=settings.ad_port,
                use_ssl=True,
                tls=Tls(
                    validate=ssl.CERT_REQUIRED,
                    ca_certs_file=str(settings.ad_ca_bundle) if settings.ad_ca_bundle else None,
                ),
                connect_timeout=settings.ad_timeout_seconds,
            )
            connection = Connection(
                server,
                user=settings.ad_bind_user,
                password=settings.ad_bind_password.get_secret_value(),
                auto_bind=True,
                auto_referrals=False,
                raise_exceptions=True,
                receive_timeout=settings.ad_timeout_seconds,
            )
            try:
                connection.search(
                    settings.ad_base_dn,
                    search_filter,
                    search_scope=SUBTREE,
                    attributes=attributes,
                    size_limit=2,
                )
                entries = [item for item in connection.response if item["type"] == "searchResEntry"]
                if not entries:
                    raise DirectoryError("Active Directory user not found")
                if len(entries) != 1:
                    raise DirectoryError("Active Directory identity matched multiple users")
                entry = entries[0]
                return {
                    "distinguished_name": entry["dn"],
                    "attributes": {
                        key: json_value(value) for key, value in entry["attributes"].items()
                    },
                }
            finally:
                connection.unbind()
        except (LDAPException, OSError) as exc:
            raise DirectoryError("Active Directory request failed") from exc
