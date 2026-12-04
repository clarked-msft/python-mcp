import logging
import ssl
from functools import partial

import anyio
import jwt
from jwt import PyJWKClient, PyJWKSet
from mcp.server.auth.provider import AccessToken

from legacy_api_mcp.config import Settings

logger = logging.getLogger(__name__)


class EntraTokenVerifier:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._keys: PyJWKSet | None = None
        self._client: PyJWKClient | None = None
        if settings.entra_jwks_file is not None:
            self._keys = PyJWKSet.from_json(settings.entra_jwks_file.read_text(encoding="utf-8"))
        else:
            self._client = PyJWKClient(
                settings.entra_jwks_url,
                cache_jwk_set=True,
                lifespan=settings.entra_jwks_cache_seconds,
                timeout=5,
                ssl_context=ssl.create_default_context(cafile=settings.entra_ca_bundle),
            )

    def _verify(self, token: str) -> AccessToken | None:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            return None

        if self._keys is not None:
            signing_key = self._keys[header["kid"]]
        else:
            assert self._client is not None
            signing_key = self._client.get_signing_key_from_jwt(token)
        if signing_key.algorithm_name != "RS256" or signing_key.public_key_use not in (None, "sig"):
            return None

        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=self.settings.entra_audience,
            issuer=self.settings.entra_issuer,
            options={
                "require": ["exp", "iat", "nbf", "iss", "aud", "tid", "sub"],
                "strict_aud": True,
            },
        )
        if claims["tid"] != self.settings.entra_tenant_id:
            return None
        client_id = claims.get("azp") or claims.get("appid")
        if not isinstance(client_id, str) or not client_id:
            return None
        scopes = claims.get("scp", "")
        if not isinstance(scopes, str):
            return None
        granted = set(scopes.split())
        # Entra puts short names in scp; OAuth metadata advertises full scope identifiers.
        authorized_scopes = [
            scope
            for scope in self.settings.entra_required_scopes
            if scope.rsplit("/", 1)[-1] in granted
        ]
        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=authorized_scopes,
            expires_at=int(claims["exp"]),
            resource=claims["aud"],
            subject=claims["sub"],
            claims={"iss": claims["iss"], "tid": claims["tid"]},
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            # PyJWKClient performs blocking I/O; never block the MCP event loop.
            return await anyio.to_thread.run_sync(partial(self._verify, token))
        except (jwt.PyJWTError, KeyError, ValueError, TypeError, OSError):
            logger.debug("Bearer token rejected or signing keys unavailable")
            return None
