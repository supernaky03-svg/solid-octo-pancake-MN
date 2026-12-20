# develope by frog — v1.2: cookie/header injection points, original-value
# lookup (payloads preserve it), uniform (url, data, headers) results.
import copy
import json
import urllib.parse

from .utils import url_with_param


def unpack(result: tuple) -> tuple[str, object, dict | None]:
    """Normalise inject() results (older 2-tuples still accepted)."""
    if len(result) == 3:
        return result
    url, data = result
    return url, data, None


class Injector:
    def __init__(self, url, data=None, method="GET", json_body=None,
                 cookie=None, headers=None):
        self.url = url
        self.data = data
        self.method = method.upper()
        self.json_body = json_body
        self.cookie = cookie or ""
        self.headers = headers or {}

    def original(self, param, where) -> str:
        """The parameter's current value, so payloads can preserve it."""
        if where == "query":
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.url).query,
                                       keep_blank_values=True)
            return (qs.get(param) or [""])[0]
        if where == "form":
            return str((self.data or {}).get(param, ""))
        if where == "json":
            return str((self.json_body or {}).get(param, ""))
        if where == "cookie":
            for part in self.cookie.split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    if k == param:
                        return v
            return ""
        if where == "header":
            return str(self.headers.get(param, ""))
        return ""

    def params(self, where: str) -> list[str]:
        """All parameter names available at an injection point."""
        if where == "query":
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.url).query,
                                       keep_blank_values=True)
            return list(qs.keys())
        if where == "form":
            return list((self.data or {}).keys())
        if where == "json":
            return list((self.json_body or {}).keys())
        if where == "cookie":
            return [p.strip().split("=", 1)[0] for p in self.cookie.split(";") if "=" in p]
        if where == "header":
            return list(self.headers.keys())
        return []

    def inject(self, param: str, payload: str, where: str) -> tuple:
        if where == "query":
            return url_with_param(self.url, param, payload), self.data, None
        if where == "form":
            d = copy.deepcopy(self.data) if self.data else {}
            d[param] = payload
            return self.url, d, None
        if where == "json":
            d = copy.deepcopy(self.json_body) if self.json_body else {}
            d[param] = payload
            return self.url, json.dumps(d), {"Content-Type": "application/json"}
        if where == "cookie":
            parts, replaced = [], False
            for part in self.cookie.split(";"):
                if "=" in part and part.strip().split("=", 1)[0] == param:
                    parts.append(f"{param}={payload}")
                    replaced = True
                elif part.strip():
                    parts.append(part.strip())
            if not replaced:
                parts.append(f"{param}={payload}")
            return self.url, self.data, {"Cookie": "; ".join(parts)}
        if where == "header":
            headers = dict(self.headers)
            headers[param] = payload
            return self.url, self.data, headers
        raise ValueError(f"unknown where: {where}")
