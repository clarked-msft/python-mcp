import pytest
from pydantic import ValidationError

from legacy_api_mcp.config import Settings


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
