#develope by frog
import random
import urllib.parse


class Tamper:
    STRATEGIES = [
        "raw",
        "url",
        "double_url",
        "comment",
        "case",
        "inline_comment",
        "whitespace",
    ]

    @staticmethod
    def raw(payload: str) -> str:
        return payload

    @staticmethod
    def url(payload: str) -> str:
        return urllib.parse.quote(payload, safe="")

    @staticmethod
    def double_url(payload: str) -> str:
        return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")

    @staticmethod
    def comment(payload: str) -> str:
        return payload.replace(" ", "/**/")

    @staticmethod
    def case(payload: str) -> str:
        return "".join(
            c.upper() if random.random() > 0.5 else c.lower()
            for c in payload
        )

    @staticmethod
    def inline_comment(payload: str) -> str:
        return payload.replace(" AND ", "/*!50000AND*/").replace(" OR ", "/*!50000OR*/")

    @staticmethod
    def whitespace(payload: str) -> str:
        return payload.replace(" ", random.choice(["\t", "\n", "\r", "+"]))

    @classmethod
    def apply(cls, payload: str, strategy: str) -> str:
        fn = getattr(cls, strategy, None)
        if fn is None:
            return payload
        return fn(payload)