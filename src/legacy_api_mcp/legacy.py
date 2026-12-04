from typing import Any

import httpx


class LegacyAPI:
    def __init__(self, http: httpx.AsyncClient):
        self.http = http

    async def get_record(self, record_id: str) -> dict[str, Any]:
        """Implement the legacy API call here; self.http has base URL, TLS, and timeout set."""
        raise NotImplementedError("Implement LegacyAPI.get_record in legacy.py")
