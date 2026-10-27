from __future__ import annotations

import re
import time
from typing import Any

import httpx

from .cache import Cache, make_key
from .config import VERSION

# Provider keys travel in query strings (Shodan's `key`, IPinfo's `token`),
# and httpx embeds the request URL in some error messages. Anything built
# from an exception string must be scrubbed before it reaches a run record,
# credential-test history, the database, or an API response.
_SECRET_PARAM = re.compile(
    r"(?i)\b(key|token|api_key|apikey|secret|password|auth)=([^&\s\"']+)"
)
_BEARER_TOKEN = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{8,})")


def redact_secrets(text: Any) -> str:
    """Replace credential-bearing query parameters and bearer tokens."""
    cleaned = str(text or "")
    cleaned = _SECRET_PARAM.sub(lambda m: f"{m.group(1)}=<redacted>", cleaned)
    return _BEARER_TOKEN.sub(lambda m: f"{m.group(1)} <redacted>", cleaned)


class HttpClient:
    def __init__(
        self,
        *,
        timeout: float = 10.0,
        user_agent: str = f"Spyglass-Crimson/{VERSION}",
        retries: int = 1,
        proxy: str | None = None,
    ):
        self.retries = max(0, retries)
        # An explicit proxy replaces any HTTP_PROXY/ALL_PROXY from the
        # environment: once routing is configured, it is not overridden by
        # ambient settings the operator never chose.
        self.proxy = proxy
        try:
            self._client = httpx.Client(
                timeout=httpx.Timeout(timeout),
                follow_redirects=True,
                proxy=proxy,
                headers={
                    "User-Agent": user_agent,
                    "Accept": "application/json",
                },
            )
        except ImportError as exc:  # socksio is optional in httpx
            raise RuntimeError(
                "SOCKS proxy support is missing; install it with "
                "`pip install 'httpx[socks]'`"
            ) from exc

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def get(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                if timeout is None:
                    response = self._client.get(url, params=params, headers=headers)
                else:
                    response = self._client.get(
                        url, params=params, headers=headers, timeout=timeout
                    )
            except httpx.TransportError as exc:
                last_error = exc
                if attempt < self.retries:
                    time.sleep(0.25 * (attempt + 1))
                    continue
                raise
            if response.status_code in {429, 500, 502, 503, 504} and attempt < self.retries:
                retry_after = response.headers.get("Retry-After")
                try:
                    delay = min(float(retry_after), 2.0) if retry_after else 0.35
                except (TypeError, ValueError):
                    delay = 0.35
                time.sleep(delay * (attempt + 1))
                continue
            return response
        if last_error is not None:
            raise last_error
        raise RuntimeError("HTTP request failed without a response")

    def get_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        cache: Cache | None = None,
        ttl: int | None = None,
        cache_key: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        if cache is not None and cache_key:
            cached = cache.get(cache_key)
            if cached is not None:
                return cached
        response = self.get(url, params=params, headers=headers, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        if cache is not None and cache_key and ttl:
            cache.set(cache_key, data, ttl)
        return data

    def get_text(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> str:
        response = self.get(url, params=params, headers=headers, timeout=timeout)
        response.raise_for_status()
        return response.text


def cached_json(
    client: HttpClient,
    cache: Cache,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    ttl: int = 3600,
) -> Any:
    key = make_key("http", url, repr(sorted((params or {}).items())))
    return client.get_json(
        url,
        params=params,
        headers=headers,
        cache=cache,
        ttl=ttl,
        cache_key=key,
    )
