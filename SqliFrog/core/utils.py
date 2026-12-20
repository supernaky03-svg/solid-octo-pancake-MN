# develope by frog 
import difflib
import re
import urllib.parse


_VOLATILE = [
    re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),  # UUID
    re.compile(r"\b(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{16,}\b"),  # hex tokens
    re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?\b"),  # timestamps
    re.compile(r"\b\d{1,2}:\d{2}(:\d{2})?\b"),              # clock times
    re.compile(r"(?i)(csrf|token|nonce|session)[^\s\"']{0,20}[=:\"']+[^\s\"'<>&]+"),
]


def normalize_dynamic(text: str) -> str:
    """Strip per-request noise (tokens, timestamps, session ids) so two
    loads of the same dynamic page compare as identical. (v1.2)"""
    if not text:
        return ""
    for pattern in _VOLATILE:
        text = pattern.sub("~", text)
    return text


def similarity(a: str, b: str) -> float:
    """Content similarity 0.0-1.0 (v1.1: was length-ratio only, so two
    completely different pages of equal length scored 1.0)."""
    a, b = normalize_dynamic(a), normalize_dynamic(b)
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    # SequenceMatcher is O(n^2)-ish on huge pages; cap the compared size.
    cap = 60000
    return difflib.SequenceMatcher(None, a[:cap], b[:cap], autojunk=False).ratio()


def content_diff_ratio(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    matcher = difflib.SequenceMatcher(None, a, b)
    return matcher.ratio()


def url_with_param(url: str, param: str, payload: str) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    new_query = urllib.parse.urlencode(qs, doseq=True)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def get_first_param(url: str) -> str | None:
    parsed = urllib.parse.urlparse(url)
    if not parsed.query:
        return None
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    return next(iter(qs), None)


def parse_post_data(data: str | None) -> dict[str, str] | None:
    if not data:
        return None
    # keep_blank_values: "b=" must survive; fields without "=" become "".
    return dict(urllib.parse.parse_qsl(data, keep_blank_values=True))
