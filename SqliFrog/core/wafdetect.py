# SqliFrog — WAF / CDN / firewall detection
import urllib.parse

import aiohttp

WAF_SIGNATURES = {
    "Cloudflare": ["cloudflare", "__cfduid", "cf-ray", "cf-cache-status"],
    "Akamai": ["akamai", "akamai-grn", "x-akamai"],
    "AWS WAF": ["awswaf", "x-amzn-errortype", "aws-waf"],
    "Sucuri": ["sucuri", "x-sucuri-id"],
    "Imperva": ["imperva", "incap_ses", "visid_incap"],
    "F5 BIG-IP": ["bigip", "bigipserver", "x-wa-info"],
    "Barracuda": ["barra", "barracuda"],
    "ModSecurity": ["mod_security", "modsecurity"],
    "Wordfence": ["wordfence"],
    "DDoS-Guard": ["ddos-guard"],
    "Fastly": ["fastly", "x-fastly"],
    "StackPath": ["stackpath"],
    "Google Cloud": ["gws"],
}

PAYLOAD_PROBES = [
    "' OR '1'='1",
    "<script>alert(1)</script>",
    "../../etc/passwd",
    "${7*7}",
    ";sleep 5",
]


class WafDetector:
    def __init__(self, url, user_agent=None, timeout=15):
        self.url = url
        self.ua = user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        self.timeout = timeout

    async def _fetch(self, session, url, data=None, method="GET"):
        headers = {"User-Agent": self.ua}
        try:
            if method == "GET":
                async with session.get(url, headers=headers) as r:
                    return r.status, dict(r.headers), await r.text(errors="ignore")
            async with session.post(url, data=data, headers=headers) as r:
                return r.status, dict(r.headers), await r.text(errors="ignore")
        except Exception as e:
            return 0, {}, str(e)

    async def detect(self) -> dict:
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            status, headers, body = await self._fetch(session, self.url)
            if status == 0:
                return {"error": body}

            found = []
            lowered = {k.lower(): str(v).lower() for k, v in headers.items()}
            body_low = body.lower() if body else ""

            header_blob = " ".join(f"{k}: {v}" for k, v in lowered.items())
            for name, sigs in WAF_SIGNATURES.items():
                for sig in sigs:
                    # v1.1: check header names too (cf-ray etc. live in the name)
                    if sig in header_blob or sig in body_low:
                        found.append(name)
                        break

            server = headers.get("Server", "unknown")
            powered = headers.get("X-Powered-By", "unknown")

            # active probe
            blocked = []
            for probe in PAYLOAD_PROBES:
                sep = "&" if "?" in self.url else "?"
                probe_url = self.url + sep + urllib.parse.urlencode({"x": probe})
                st, hd, bd = await self._fetch(session, probe_url)
                if st in (403, 406, 429, 503) or "blocked" in (bd or "").lower():
                    blocked.append(probe)

            return {
                "status": status,
                "server": server,
                "powered_by": powered,
                "waf": list(dict.fromkeys(found)) or ["none detected"],
                "probes_blocked": blocked,
            }