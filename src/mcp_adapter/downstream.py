from typing import Any

import httpx


class DownstreamAPI:
    def __init__(self, http: httpx.AsyncClient):
        self.http = http

    async def get_record(self, record_id: str) -> dict[str, Any]:
        """Implement the REST API call here; self.http has base URL, TLS, and timeout set."""
        raise NotImplementedError("Implement DownstreamAPI.get_record in downstream.py")
