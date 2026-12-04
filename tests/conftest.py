import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from legacy_api_mcp.config import Settings

TENANT = "00000000-0000-0000-0000-000000000000"
AUDIENCE = "11111111-1111-1111-1111-111111111111"
ISSUER = f"https://identity.example/{TENANT}/v2.0"
SCOPE = f"api://{AUDIENCE}/access_as_user"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="session")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def jwks(key):
    public_key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    return {"keys": [{**public_key, "kid": "test-key", "use": "sig", "alg": "RS256"}]}


@pytest.fixture
def settings(tmp_path, jwks):
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps(jwks), encoding="utf-8")
    return Settings(
        _env_file=None,
        entra_tenant_id=TENANT,
        entra_authority_url=ISSUER,
        entra_issuer=ISSUER,
        entra_audience=AUDIENCE,
        entra_required_scopes=[SCOPE],
        entra_jwks_file=path,
        legacy_api_base_url="https://legacy.example/api/",
    )


@pytest.fixture
def token(key):
    def create(**overrides):
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "tid": TENANT,
            "azp": "client-id",
            "sub": "user-id",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "scp": "access_as_user",
        }
        claims.update(overrides)
        claims = {name: value for name, value in claims.items() if value is not None}
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test-key"})

    return create
