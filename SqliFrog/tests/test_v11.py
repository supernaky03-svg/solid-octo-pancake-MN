"""v1.1 regression tests — no external network, fake oracles only.
Run: python -m unittest discover -s tests -v
"""
import asyncio
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.blind import BlindExtractor
from core.detector import Detector
from core.extractor import Extractor
from core.utils import parse_post_data, similarity
from core.xss_xxe import XssXxeTester  # v1.0: ModuleNotFoundError (xxs_xxe typo)

BASE = "<html><body>Product: frog toy, price 100, in stock yes</body></html>"
DIFF = "<html><body>No results found.</body></html>"


class FakeInjector:
    def inject(self, param, payload, where):
        return payload, None  # payload travels as the "url" for the fake engine


class FakeEngine:
    def __init__(self, handler):
        self.handler = handler
        self.payloads = []

    async def request(self, url, data=None, method=None, headers=None):
        self.payloads.append(url)
        return 200, self.handler(url), {}


def run(coro):
    return asyncio.run(coro)


class TestUtils(unittest.TestCase):
    def test_similarity_is_content_based(self):
        self.assertEqual(similarity("A" * 500, "B" * 500), 0.0)  # v1.0 gave 1.0
        self.assertEqual(similarity(BASE, BASE), 1.0)

    def test_parse_post_keeps_blank_fields(self):
        self.assertEqual(parse_post_data("a=1&b=&c"), {"a": "1", "b": "", "c": ""})


class TestExtractor(unittest.TestCase):
    def test_column_count_not_off_by_one(self):
        def handler(payload):
            n = int(re.search(r"ORDER BY (\d+)", payload).group(1))
            return "error: unknown column" if n > 4 else BASE
        ex = Extractor(FakeEngine(handler), FakeInjector(), BASE)
        self.assertEqual(run(ex.column_count("id", "query")), 4)  # v1.0 gave 3

    def test_union_markers_are_quoted(self):
        engine = FakeEngine(lambda p: "row: FRG2 visible")
        ex = Extractor(engine, FakeInjector(), BASE)
        visible = run(ex.union_markers("id", "query", 3))
        self.assertIn("'FRG1'", engine.payloads[0])  # v1.0 sent bare FRG1
        self.assertEqual(visible, ["FRG2"])


class TestBlind(unittest.TestCase):
    def test_extract_stops_at_real_length(self):
        secret = "frogdb"
        def handler(payload):
            m = re.search(r"LENGTH\(\(.+\)\)>(\d+)", payload)
            if m:
                return BASE if len(secret) > int(m.group(1)) else DIFF
            m = re.search(r"ASCII\(SUBSTRING\(\(.+\),(\d+),1\)\)>(\d+)", payload)
            pos, mid = int(m.group(1)), int(m.group(2))
            return BASE if ord(secret[pos - 1]) > mid else DIFF
        blind = BlindExtractor(FakeEngine(handler), FakeInjector(), BASE)
        out = run(blind.extract_string("id", "query", "SELECT database()"))
        self.assertEqual(out, secret)  # v1.0 returned 64 chars of padding


class TestDetector(unittest.TestCase):
    def test_boolean_true_false(self):
        def handler(payload):
            return BASE if ("1=1" in payload or "2>1" in payload) else DIFF
        det = Detector(FakeEngine(handler), FakeInjector(), BASE)
        self.assertTrue(run(det.run("id", "query", technique="boolean")))
        self.assertEqual(det.technique, "boolean")

    def test_dynamic_page_not_flagged(self):
        # Both conditions return near-identical pages (timestamp noise only)
        counter = {"n": 100}
        def handler(p):
            counter["n"] += 1
            return BASE.replace("100", str(counter["n"]))
        det = Detector(FakeEngine(handler), FakeInjector(), BASE)
        self.assertFalse(run(det.detect_boolean("id", "query")))


class TestXssModule(unittest.TestCase):
    def test_no_param_returns_list(self):
        tester = XssXxeTester("http://127.0.0.1/", param=None)
        self.assertEqual(run(tester.run(None)), [])  # v1.0 returned a dict


if __name__ == "__main__":
    unittest.main()
