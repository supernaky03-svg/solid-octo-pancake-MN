#!/usr/bin/env python3
"""
SqliFrog v1.5 patcher — run from the SqliFrog/ directory.
Overwrites main.py, patches core/blind.py and core/config.py.
"""

import sys
from pathlib import Path

ROOT = Path.cwd()
if not (ROOT / "main.py").exists() or not (ROOT / "core").is_dir():
    print("Run this script from the SqliFrog/ directory (where main.py lives).")
    sys.exit(1)

MAIN_PY = r'''#!/usr/bin/env python3
"""SqliFrog v1.5 — CLI + interactive menu."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from core.config import BANNER, DEFAULT_THREADS, DEFAULT_TIMEOUT, DEFAULT_DELAY, DEFAULT_MAX_COLS
from core.detector import Detector
from core.engine import AsyncEngine
from core.extractor import Extractor
from core.fingerprint import Fingerprinter
from core.injector import Injector
from core.blind import BlindExtractor
from core.style import ok, info, err, warn, hit, BOLD, CYAN, RESET
from core.utils import parse_post_data


def _ask(prompt, default=None):
    try:
        val = input(prompt)
    except (KeyboardInterrupt, EOFError):
        print("\n[!] aborted")
        sys.exit(0)
    return val.strip() or default


def menu():
    print(BANNER)
    print(f"{BOLD}{CYAN}Select a feature:{RESET}")
    print("  [1] SQLi Scanner")
    print("  [2] Port Scanner")
    print("  [3] WAF / CDN / Firewall Detect")
    print("  [4] XSS / XXE / CMDi / SSRF Tester")
    print("  [5] Admin Panel Finder")
    print("  [0] Exit")
    return _ask("Feature > ")


async def run_sqli_cli(args):
    if not args.url:
        err("--url is required")
        return
    method = (args.method or "GET").upper()
    if method not in ("GET", "POST"):
        err(f"invalid method: {method}")
        return
    location = (args.location or "").lower() or None
    if location and location not in ("query", "form", "json", "cookie", "header"):
        err(f"invalid location: {location}")
        return

    data = None
    if method == "POST" or location in ("form", "json"):
        if location == "json":
            try:
                data = json.dumps(json.loads(args.data or "{}"))
            except ValueError:
                err("invalid JSON body")
                return
        else:
            data = parse_post_data(args.data)

    where = location or ("query" if method == "GET" else "form")
    param = args.param
    if where == "header" and not param:
        param = "User-Agent"

    technique = (args.technique or "all").lower()
    if technique not in ("all", "union", "blind", "time", "error"):
        err(f"invalid technique: {technique}")
        return

    engine = AsyncEngine(
        method=method, data=data, cookie=args.cookie, proxy=args.proxy,
        user_agent=args.user_agent or "Mozilla/5.0",
        threads=args.threads, timeout=args.timeout, delay=args.delay,
    )
    try:
        injector = Injector(engine, args.url, where=where, param=param)
        baseline = await engine.request(args.url)
        baseline_text = baseline[1] or ""
        samples = [baseline_text]
        for _ in range(2):
            r = await engine.request(args.url)
            if r[1]:
                samples.append(r[1])

        detector = Detector(engine, injector, baseline_text, debug=args.debug,
                            baseline_samples=samples)
        found = await detector.run(param, where)
        if not found:
            info("No SQL injection detected.")
            return

        ok(f"SQL injection confirmed (technique={detector.technique})")
        fp = Fingerprinter(engine, injector, detector.context, baseline_text)
        dbms = await fp.detect()
        ok(f"DBMS: {dbms}")

        result = {"url": args.url, "injection": True, "technique": detector.technique,
                  "dbms": dbms, "columns": None, "visible": None, "dump": None}

        extractor = Extractor(engine, injector, detector.context, dbms, baseline_text)
        cols = await extractor.column_count(param, where)
        if cols:
            result["columns"] = cols
            visible = await extractor.union_visible(param, where, cols)
            if visible:
                result["visible"] = visible

        if args.dump:
            blind = BlindExtractor(engine, injector, baseline_text,
                                   technique=detector.technique, dbms=dbms,
                                   context=detector.context)
            value = await blind.extract_string(param, where,
                                               args.expr or "SELECT database()",
                                               max_len=args.max_len)
            result["dump"] = value

        if args.output:
            p = Path(args.output)
            p.write_text(json.dumps(result, indent=2, ensure_ascii=False),
                         encoding="utf-8")
            ok(f"Report saved to {p}")
        else:
            print(json.dumps(result, indent=2, ensure_ascii=False))
    finally:
        await engine.close()


async def run_sqli_interactive():
    url = _ask("Target URL: ")
    if not url:
        err("URL is required")
        return
    method = _ask("Method [GET/POST] (default GET): ", "GET").upper()
    if method not in ("GET", "POST"):
        err(f"invalid method: {method}")
        return
    location = _ask("Inject in [query/form/json/cookie/header] (blank = auto): ", None)
    if location:
        location = location.lower()
        if location not in ("query", "form", "json", "cookie", "header"):
            err(f"invalid location: {location}")
            return
    data_str = None
    if method == "POST" or location in ("form", "json"):
        label = 'JSON body ({"user":"admin"}): ' if location == "json" else "POST data (a=1&b=2): "
        data_str = _ask(label)
    param = _ask("Parameter (blank = test ALL parameters): ", None)
    cookie = _ask("Cookie (blank = none): ", None)
    proxy = _ask("Proxy (blank = none): ", None)
    ua = _ask("User-Agent (blank = default): ", "Mozilla/5.0")
    technique = _ask("Technique [all/union/blind/time/error] (default all): ", "all").lower()
    if technique not in ("all", "union", "blind", "time", "error"):
        err(f"invalid technique: {technique}")
        return
    debug = _ask("Debug output? [y/N]: ", "n").lower() == "y"
    threads = _ask("Threads (default 10): ", str(DEFAULT_THREADS))
    delay = _ask("Delay between requests, seconds (default 0): ", str(DEFAULT_DELAY))
    dump = _ask("Blind dump? [y/N]: ", "n").lower() == "y"
    expr = _ask("Query expr (default SELECT database()): ", "SELECT database()")
    output = _ask("Save report to (blank = print JSON): ", None)

    data = None
    if location == "json":
        try:
            data = json.dumps(json.loads(data_str or "{}"))
        except ValueError:
            err("invalid JSON body")
            return
    elif method == "POST" or location == "form":
        data = parse_post_data(data_str)

    where = location or ("query" if method == "GET" else "form")
    if where == "header" and not param:
        param = "User-Agent"

    engine = AsyncEngine(method=method, data=data, cookie=cookie, proxy=proxy,
                         user_agent=ua, threads=int(threads), delay=float(delay))
    try:
        injector = Injector(engine, url, where=where, param=param)
        baseline = await engine.request(url)
        baseline_text = baseline[1] or ""
        samples = [baseline_text]
        for _ in range(2):
            r = await engine.request(url)
            if r[1]:
                samples.append(r[1])
        detector = Detector(engine, injector, baseline_text, debug=debug,
                            baseline_samples=samples)
        found = await detector.run(param, where)
        if not found:
            info("No SQL injection detected.")
            return
        ok(f"SQL injection confirmed (technique={detector.technique})")
        fp = Fingerprinter(engine, injector, detector.context, baseline_text)
        dbms = await fp.detect()
        ok(f"DBMS: {dbms}")
        if dump:
            blind = BlindExtractor(engine, injector, baseline_text,
                                   technique=detector.technique, dbms=dbms,
                                   context=detector.context)
            value = await blind.extract_string(param, where, expr, max_len=DEFAULT_MAX_COLS)
            hit(f"Result: {value}")
    finally:
        await engine.close()


def main():
    parser = argparse.ArgumentParser(
        prog="sqlifrog",
        description="SqliFrog v1.5 — SQL injection scanner (CLI + interactive).",
    )
    parser.add_argument("-u", "--url", help="Target URL")
    parser.add_argument("--method", default="GET", choices=["GET", "POST"])
    parser.add_argument("--data", help="POST body (a=1&b=2) or JSON string")
    parser.add_argument("--param", help="Parameter to test (default: all)")
    parser.add_argument("--location", choices=["query", "form", "json", "cookie", "header"])
    parser.add_argument("--cookie")
    parser.add_argument("--proxy")
    parser.add_argument("--user-agent")
    parser.add_argument("--technique", default="all",
                        choices=["all", "union", "blind", "time", "error"])
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS)
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY)
    parser.add_argument("--dump", action="store_true", help="Blind-extract data")
    parser.add_argument("--expr", default="SELECT database()")
    parser.add_argument("--max-len", type=int, default=64)
    parser.add_argument("--output", help="Report path (.json)")
    parser.add_argument("-i", "--interactive", action="store_true",
                        help="Force interactive menu")
    args = parser.parse_args()

    if args.interactive or (not args.url and len(sys.argv) == 1):
        choice = menu()
        if choice == "1":
            asyncio.run(run_sqli_interactive())
        else:
            info("Only feature [1] is wired in this patcher; others unchanged.")
    else:
        asyncio.run(run_sqli_cli(args))


if __name__ == "__main__":
    main()
'''

(ROOT / "main.py").write_text(MAIN_PY, encoding="utf-8")
print("[+] main.py overwritten with CLI version.")

blind_path = ROOT / "core" / "blind.py"
blind_src = blind_path.read_text(encoding="utf-8")

old = '''    async def extract_char(self, param: str, where: str, query: str, pos: int) -> str:
        lo, hi = 32, 126'''
new = '''    async def extract_char(self, param: str, where: str, query: str, pos: int) -> str:
        lo, hi = 32, 126
        try:
            ascii_expr = self.payloads["ascii"].format(query, pos)
            if await self._is_true(param, where, f"{ascii_expr}>{hi}"):
                lo, hi = 0, 0x10FFFF
        except Exception:
            pass'''
if old in blind_src:
    blind_src = blind_src.replace(old, new, 1)
    print("[+] blind.py: Unicode range patched.")
else:
    print("[!] blind.py: extract_char pattern not found.")

session = '''
    def save_state(self, path: str, param: str, where: str, query: str,
                   extracted: str, next_pos: int) -> None:
        import json
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"param": param, "where": where, "query": query,
                       "extracted": extracted, "next_pos": next_pos},
                      f, ensure_ascii=False, indent=2)

    @staticmethod
    def load_state(path: str) -> dict:
        import json
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
'''
if "        return result" in blind_src and "save_state" not in blind_src:
    blind_src = blind_src.replace("        return result",
                                  "        return result\n" + session, 1)
    print("[+] blind.py: session save/load added.")
else:
    print("[!] blind.py: session marker not found.")

blind_path.write_text(blind_src, encoding="utf-8")

cfg_path = ROOT / "core" / "config.py"
cfg_src = cfg_path.read_text(encoding="utf-8")
if "UNICODE_RANGE" not in cfg_src:
    cfg_src += "\nUNICODE_RANGE = (0, 0x10FFFF)\n"
    print("[+] config.py: UNICODE_RANGE added.")
cfg_path.write_text(cfg_src, encoding="utf-8")

print("\n[✓] Patch complete.")
print("    Run:  python main.py -u http://target/?id=1 --param id --output report.json")
