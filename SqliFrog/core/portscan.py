# SqliFrog — async TCP port scanner
import asyncio
import socket
import urllib.parse

from .style import progress_bar, info, ok


TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2222, 2375, 2376,
    3000, 3306, 3389, 4444, 5000, 5432, 5900, 5984, 6379, 7001, 8000, 8008,
    8080, 8081, 8443, 8888, 9000, 9042, 9090, 9200, 9300, 11211, 27017,
]


async def _check_port(host: str, port: int, timeout: float = 1.5) -> tuple[int, bool]:
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return port, True
    except Exception:
        return port, False


async def scan_ports(url: str, extra_ports: list[int] | None = None,
                     timeout: float = 1.5, concurrency: int = 200) -> list[int]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if not host:
        return []

    ports = list(TOP_PORTS)
    if extra_ports:
        for p in extra_ports:
            if p not in ports:
                ports.append(p)

    info(f"resolving {host} ...")
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        info(f"resolve failed: {e}")
        return []

    info(f"target IP: {ip} — scanning {len(ports)} ports")
    sem = asyncio.Semaphore(concurrency)
    results = []
    done = 0
    total = len(ports)

    async def worker(p):
        nonlocal done
        async with sem:
            port, is_open = await _check_port(host, p, timeout)
            done += 1
            progress_bar(done * 100 / total, label=f"{host}:{port}")
            if is_open:
                results.append(port)

    await asyncio.gather(*[worker(p) for p in ports])
    results.sort()
    if results:
        ok(f"open ports: {results}")
    else:
        info("no open ports found in top list")
    return results

