from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address

from security import hash_api_key


def ingest_rate_limit_key(request: Request) -> str:
    """Rate-limit /ingest per hashed X-API-Key when provided, falling back to IP."""
    api_key = request.headers.get("X-API-Key")
    if api_key:
        return f"key:{hash_api_key(api_key)}"
    return f"ip:{get_remote_address(request)}"


limiter = Limiter(key_func=get_remote_address)
