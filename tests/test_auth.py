import io
import json
import time
import urllib.error
import urllib.request
from unittest.mock import Mock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from legacy_api_mcp.auth import EntraTokenVerifier


@pytest.mark.anyio
async def test_offline_validation_never_fetches(settings, token, monkeypatch):
    fetch = Mock(side_effect=AssertionError("Offline verification must not fetch keys"))
    monkeypatch.setattr(urllib.request, "urlopen", fetch)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fetch)
    verifier = EntraTokenVerifier(settings)
    result = await verifier.verify_token(token())
    assert result is not None
    assert result.client_id == "client-id"
    assert result.subject == "user-id"
    assert result.scopes == settings.entra_required_scopes
    assert await verifier.verify_token(token(appid="v1-client", azp=None)) is not None
    fetch.assert_not_called()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://other.example/"},
        {"aud": "some-other-api"},
        {"aud": ["11111111-1111-1111-1111-111111111111", "some-other-api"]},
        {"tid": "another-tenant"},
        {"exp": 1},
        {"exp": None},
        {"nbf": int(time.time()) + 3600},
        {"iat": int(time.time()) + 3600},
        {"nbf": None},
        {"sub": None},
        {"azp": None},
        {"scp": ["access_as_user"]},
    ],
)
async def test_rejects_invalid_claims(settings, token, overrides):
    assert await EntraTokenVerifier(settings).verify_token(token(**overrides)) is None


@pytest.mark.anyio
async def test_rejects_wrong_keys_and_algorithms(settings, token, key):
    verifier = EntraTokenVerifier(settings)
    claims = jwt.decode(token(), options={"verify_signature": False})
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    bad_signature = jwt.encode(claims, other_key, algorithm="RS256", headers={"kid": "test-key"})
    unknown_key = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "unknown"})
    wrong_algorithm = jwt.encode(claims, "x" * 32, algorithm="HS256", headers={"kid": "test-key"})
    unsigned = jwt.encode(claims, key=None, algorithm="none", headers={"kid": "test-key"})
    for candidate in (bad_signature, unknown_key, wrong_algorithm, unsigned, "not-a-jwt"):
        assert await verifier.verify_token(candidate) is None


@pytest.mark.anyio
async def test_online_keys_cache_and_rotation(settings, token, jwks, monkeypatch):
    document = jwks.copy()
    fetch = Mock(side_effect=lambda *args, **kwargs: io.BytesIO(json.dumps(document).encode()))
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fetch)
    clock = Mock(return_value=1000)
    monkeypatch.setattr("jwt.jwks_client.time.monotonic", clock)
    online = settings.model_copy(
        update={"entra_jwks_file": None, "entra_jwks_url": "https://identity.example/keys"}
    )
    verifier = EntraTokenVerifier(online)
    assert await verifier.verify_token(token()) is not None
    assert await verifier.verify_token(token()) is not None
    assert fetch.call_count == 1
    assert fetch.call_args.kwargs["timeout"] == 5

    new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(new_key.public_key()))
    document = {"keys": [{**public, "kid": "rotated", "alg": "RS256", "use": "sig"}]}
    claims = jwt.decode(token(), options={"verify_signature": False})
    rotated = jwt.encode(claims, new_key, algorithm="RS256", headers={"kid": "rotated"})
    assert await verifier.verify_token(rotated) is None
    assert fetch.call_count == 1
    clock.return_value = 1031  # Unknown-key refreshes have a 30-second cooldown.
    assert await verifier.verify_token(rotated) is not None
    assert fetch.call_count == 2
    clock.return_value = 1400
    assert await verifier.verify_token(rotated) is not None
    assert fetch.call_count == 3


@pytest.mark.anyio
async def test_key_service_failure_rejects_token(settings, token, monkeypatch):
    monkeypatch.setattr(
        urllib.request.OpenerDirector,
        "open",
        Mock(side_effect=urllib.error.URLError("unreachable")),
    )
    online = settings.model_copy(
        update={"entra_jwks_file": None, "entra_jwks_url": "https://identity.example/keys"}
    )
    assert await EntraTokenVerifier(online).verify_token(token()) is None
