# develope by frog
import asyncio
import time

import aiohttp


class AsyncEngine:
    def __init__(self, method="GET", data=None, cookie=None, headers=None,
                 proxy=None, timeout=15, delay=0.0, user_agent=None,
                 threads=10, retries=2):
        self.method = method.upper()
        self.data = data
        self.cookie = cookie
        self.headers = headers or {}
        if user_agent:
            self.headers["User-Agent"] = user_agent
        self.proxy = proxy
        self.timeout = timeout
        self.delay = delay
        self._session = None
        self.semaphore = asyncio.Semaphore(max(1, threads))
        self.retries = retries
        self._rate_lock = asyncio.Lock()
        self._last_request = 0.0

    async def start(self) -> "AsyncEngine":
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            self._session = aiohttp.ClientSession(
                timeout=timeout,
                headers=self.headers,
                cookie_jar=aiohttp.CookieJar(unsafe=True),
            )
        return self

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def request(self, url, data=None, method=None, headers=None):
        await self.start()
        method = (method or self.method).upper()
        if method not in ("GET", "POST"):
            raise ValueError(f"unsupported method: {method}")
        async with self.semaphore:
            # v1.2: retry transient 429/503 with backoff (honour Retry-After)
            for attempt in range(self.retries + 1):
                status, text, resp_headers = await self._request(
                    url, data=data, method=method, headers=headers)
                if status not in (429, 503) or attempt == self.retries:
                    return status, text, resp_headers
                wait = resp_headers.get("Retry-After", "")
                delay = min(float(wait), 5.0) if wait.isdigit() else 0.5 * (2 ** attempt)
                await asyncio.sleep(delay)

    async def _request(self, url, data=None, method="GET", headers=None):
        data = data if data is not None else self.data
        if self.delay:  # v1.2: delay is a real rate limit, spaced across tasks
            async with self._rate_lock:
                wait = self._last_request + self.delay - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                self._last_request = time.monotonic()
        proxy = self.proxy or None
        merged = {}
        if self.cookie:
            merged["Cookie"] = self.cookie
        if headers:
            merged.update(headers)
        headers = merged
        try:
            if method == "GET":
                async with self._session.get(url, headers=headers, proxy=proxy) as resp:
                    raw = await resp.content.read(2_000_000)  # cap: avoid OOM on huge pages
                    return resp.status, raw.decode("utf-8", errors="ignore"), dict(resp.headers)
            else:
                async with self._session.post(url, data=data, headers=headers, proxy=proxy) as resp:
                    raw = await resp.content.read(2_000_000)
                    return resp.status, raw.decode("utf-8", errors="ignore"), dict(resp.headers)
        except Exception as e:
            return 0, f"__ERROR__: {e}", {}

    async def get(self, url: str) -> tuple[int, str, dict]:
        return await self.request(url, method="GET")

    async def post(self, url: str, data=None) -> tuple[int, str, dict]:
        return await self.request(url, data=data, method="POST")