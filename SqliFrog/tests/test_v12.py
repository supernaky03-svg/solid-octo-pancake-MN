"""v1.2 accuracy tests — fake oracles / local logic only, no external network."""
import asyncio
import re
import urllib.parse
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.context import InjectionContext, contexts_for
from core.detector import Detector
from core.fingerprint import Fingerprinter
from core.injector import Injector
from core.utils import normalize_dynamic, similarity

BASE = "<html><body>Product: frog toy, price 100, in stock yes</body></html>"
DIFF = "<html><body>No results found.</body></html>"


def run(coro):
    return asyncio.run(coro)


class FakeEngine:
    def __init__(self, handler):
        self.handler = handler
        self.payloads = []

    async def request(self, url, data=None, method=None, headers=None):
        self.payloads.append(url)
        return 200, self.handler(urllib.parse.unquote_plus(url)), {}


class TestContexts(unittest.TestCase):
    def test_numeric_value_tries_numeric_first(self):
        self.assertEqual(contexts_for("5")[0].name, "numeric")
        self.assertEqual(contexts_for("admin")[0].name, "single_quote")

    def test_payloads_preserve_original(self):
        ctx = InjectionContext("numeric")
        self.assertEqual(ctx.condition("5", "1=1"), "5 AND (1=1)")
        ctx = InjectionContext("paren_single")
        self.assertEqual(ctx.condition("admin", "1=2"), "admin') AND (1=2)-- -")


class TestNormalize(unittest.TestCase):
    def test_dynamic_noise_ignored(self):
        a = BASE + " csrf_token=abc123def456abc123def456 2026-12-20 19:53:01"
        b = BASE + " csrf_token=999888777666555444333222 2026-12-20 20:01:44"
        self.assertGreater(similarity(a, b), 0.99)
        self.assertEqual(normalize_dynamic(a), normalize_dynamic(b))


class TestInjectorPoints(unittest.TestCase):
    def test_cookie_header_json(self):
        inj = Injector("http://x.test/?id=1&cat=2", cookie="sess=abc; theme=dark",
                       headers={"User-Agent": "UA"}, json_body={"user": "admin"})
        self.assertEqual(inj.params("query"), ["id", "cat"])
        self.assertEqual(inj.params("cookie"), ["sess", "theme"])
        self.assertEqual(inj.original("theme", "cookie"), "dark")
        url, data, headers = inj.inject("theme", "PAY", "cookie")
        self.assertIn("theme=PAY", headers["Cookie"])
        self.assertIn("sess=abc", headers["Cookie"])
        _, data, headers = inj.inject("user", "PAY", "json")
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertIn("PAY", data)


class TestDetectorV12(unittest.TestCase):
    def test_numeric_context_detected(self):
        # Only numeric-context payloads behave boolean; quoted ones error/differ
        def handler(payload):
            if re.search(r"id=5 AND \((1=1|2>1)\)$", payload):
                return BASE
            return DIFF
        inj = Injector("http://x.test/p?id=5")
        det = Detector(FakeEngine(handler), inj, BASE)
        self.assertTrue(run(det.run("id", "query", technique="boolean")))
        self.assertEqual(det.context.name, "numeric")

    def test_one_off_match_not_confirmed(self):
        # First pair looks boolean, confirmation pair does not -> reject
        state = {"n": 0}
        def handler(payload):
            state["n"] += 1
            if "1=1" in payload:
                return BASE
            return DIFF
        inj = Injector("http://x.test/p?id=5")
        det = Detector(FakeEngine(handler), inj, BASE)
        self.assertFalse(run(det.detect_boolean("id", "query")))


class TestFingerprintV12(unittest.TestCase):
    def test_mssql_wins_tie_over_mysql(self):
        # Both @@version checks return baseline-like page; MSSQL is specific
        def handler(payload):
            return BASE if "@@version" in payload else DIFF
        inj = Injector("http://x.test/p?id=5")
        fp = Fingerprinter(FakeEngine(handler), inj, BASE,
                           context=InjectionContext("numeric"))
        self.assertEqual(run(fp.fingerprint("id", "query")), "MSSQL")


if __name__ == "__main__":
    unittest.main()
