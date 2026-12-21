import pytest
from pydantic import ValidationError

from mcp_adapter.config import Settings


@pytest.mark.parametrize(
    "updates",
    [
        {"entra_jwks_file": None},
        {"entra_jwks_url": "https://identity.example/keys"},
        {"entra_jwks_url": "http://identity.example/keys", "entra_jwks_file": None},
        {"entra_issuer": "http://identity.example/tenant"},
        {"entra_required_scopes": []},
        {"entra_required_scopes": [""]},
        {"mcp_resource_url": "http://remote.example/mcp"},
        {"mcp_resource_url": "https://remote.example/another-path"},
    ],
)
def test_invalid_configuration_fails_at_startup(settings, updates):
    values = settings.model_dump()
    values.update(updates)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **values)


def test_exact_issuer_preserves_trailing_slash(settings):
    values = settings.model_dump()
    values["entra_issuer"] = "https://issuer.example/tenant/"
    assert Settings(_env_file=None, **values).entra_issuer == values["entra_issuer"]


@pytest.mark.parametrize(
    "updates",
    [
        {"ad_server": "dc.example.com"},
        {
            "ad_server": "ldap://dc.example.com",
            "ad_base_dn": "DC=example,DC=com",
            "ad_bind_user": "reader@example.com",
            "ad_bind_password": "secret",
        },
        {
            "ad_server": "dc.example.com",
            "ad_base_dn": "DC=example,DC=com",
            "ad_bind_user": "reader@example.com",
            "ad_bind_password": "",
        },
    ],
)
def test_incomplete_ad_configuration_fails(settings, updates):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **(settings.model_dump() | updates))


def test_downstream_configuration_is_optional(settings):
    assert (
        Settings(
            _env_file=None, **(settings.model_dump() | {"downstream_api_base_url": None})
        ).downstream_api_base_url
        is None
    )
