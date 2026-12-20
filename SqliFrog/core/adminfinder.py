# SqliFrog — admin panel path finder
import asyncio
import urllib.parse

import aiohttp
from .style import progress_bar

ADMIN_PATHS = [
    "admin", "admin/", "admin.php", "admin/login", "admin/login.php",
    "administrator", "administrator/", "administrator/index.php",
    "wp-admin", "wp-admin/", "wp-login.php",
    "phpmyadmin", "phpmyadmin/", "pma", "pma/",
    "cpanel", "cpanel/", "whm", "webmail",
    "user/login", "login", "login/", "login.php",
    "manage", "manager", "manager/",
    "controlpanel", "controlpanel/",
    "dashboard", "dashboard/", "adminpanel",
    "admin_area", "admin_area/", "admin_area/admin.php",
    "moderator", "moderator/", "moderator.php",
    "admin1.php", "admin2.php", "admin3.php",
    "admin/index.php", "admin/config.php",
    ".git/HEAD", ".env", "config.php", "config.php.bak",
    "backup.zip", "backup.sql", "db.sql",
    "info.php", "phpinfo.php", "server-status", "server-info",
]


class AdminFinder:
    def __init__(self, url, user_agent=None, timeout=10, concurrency=30):
        parsed = urllib.parse.urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        self.base = base
        self.ua = user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        self.timeout = timeout
        self.concurrency = concurrency

    async def _check(self, session, sem, path, done, total):
        async with sem:
            url = f"{self.base}/{path.lstrip('/')}"
            result = None
            try:
                async with session.get(url, headers={"User-Agent": self.ua},
                                       allow_redirects=False) as r:
                    if r.status in (200, 301, 302, 401, 403):
                        result = (url, r.status)
            except Exception:
                pass
            done[0] += 1  # v1.1: hits were counted twice, progress >100%
            progress_bar(done[0] * 100 / total, label=path[:30])
            return result

    async def scan(self) -> list[tuple[str, int]]:
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        sem = asyncio.Semaphore(self.concurrency)
        done = [0]
        total = len(ADMIN_PATHS)
        results = []
        async with aiohttp.ClientSession(timeout=timeout) as session:
            coros = [self._check(session, sem, p, done, total) for p in ADMIN_PATHS]
            for res in await asyncio.gather(*coros):
                if res:
                    results.append(res)
        return results