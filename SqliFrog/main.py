# SqliFrog — multi-feature interactive launcher
import asyncio
import sys

from core.config import BANNER
from core.detector import Detector
from core.engine import AsyncEngine
from core.extractor import Extractor
from core.fingerprint import Fingerprinter
from core.injector import Injector
from core.reporter import Reporter
from core.style import ok, info, err, warn, hit, BOLD, CYAN, RESET
from core.utils import parse_post_data, get_first_param


def _ask(prompt, default=None):
    try:
        val = input(prompt)
    except (KeyboardInterrupt, EOFError):  # Ctrl-C / Ctrl-D
        print("\n[!] aborted")
        sys.exit(0)
    return val.strip() or default


def menu():
    print(BANNER)
    print(f"{BOLD}{CYAN}Select a feature:{RESET}")
    print("  [1] SQLi Scanner")
    print("  [2] Port Scanner (internal + external)")
    print("  [3] WAF / CDN / Firewall Detect")
    print("  [4] XSS / XXE / CMDi / SSRF Tester")
    print("  [5] Admin Panel Finder")
    print("  [0] Exit")
    return _ask("Feature > ")


async def run_sqli():
    url = _ask("Target URL: ")
    if not url:
        err("URL is required")
        return
    method = _ask("Method [GET/POST] (default GET): ", "GET").upper()
    if method not in ("GET", "POST"):
        err(f"invalid method: {method} (use GET or POST)")
        return
    location = _ask("Inject in [query/form/json/cookie/header] (blank = auto): ", None)
    if location:
        location = location.lower()
        if location not in ("query", "form", "json", "cookie", "header"):
            err(f"invalid location: {location}")
            return
    data_str = None
    if method == "POST" or location in ("form", "json"):
        label = "JSON body ({\"user\":\"admin\"}): " if location == "json" else "POST data (a=1&b=2): "
        data_str = _ask(label)
    param = _ask("Parameter (blank = test ALL parameters): ", None)
    cookie = _ask("Cookie (blank = none): ", None)
    proxy = _ask("Proxy (blank = none): ", None)
    ua = _ask("User-Agent (blank = default): ",
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36")
    technique = _ask("Technique [all/union/blind/time/error] (default all): ", "all").lower()
    if technique not in ("all", "union", "blind", "time", "error"):
        err(f"invalid technique: {technique}")
        return
    debug = _ask("Debug output? [y/N]: ", "n").lower() == "y"
    threads = _ask("Threads (default 10): ", "10")
    delay = _ask("Delay between requests, seconds (default 0): ", "0")
    dump = _ask("Blind dump? [y/N]: ", "n").lower() == "y"
    expr = _ask("Query expr (default SELECT database()): ", "SELECT database()")

    import json as _json
    data, json_body = None, None
    if location == "json":
        try:
            json_body = _json.loads(data_str or "{}")
        except ValueError:
            err("invalid JSON body")
            return
        data = _json.dumps(json_body)
    else:
        data = parse_post_data(data_str)
    where = location or ("query" if method == "GET" else "form")
    if where == "header" and not param:
        param = "User-Agent"

    engine = AsyncEngine(method=method, data=data, cookie=cookie,
                         proxy=proxy, user_agent=ua,
                         threads=int(threads) if threads.isdigit() else 10,
                         delay=float(delay) if delay.replace(".", "", 1).isdigit() else 0.0)
    injector = Injector(url, data=data if where == "form" else parse_post_data(data_str),
                        method=method, json_body=json_body, cookie=cookie,
                        headers={"User-Agent": ua})
    params = [param] if param else injector.params(where)
    if not params:
        err(f"no parameter found in {where}")
        return

    reporter = Reporter()
    try:
        await engine.start()
        # Baseline sampled 3x so dynamic-page noise can be measured (v1.2).
        samples, status = [], 0
        for _ in range(3):
            status, text, _ = await engine.request(url, data=data)
            samples.append(text)
        baseline = samples[0]
        if status == 0:
            err(f"target unreachable: {baseline}")
            return
        if not baseline.strip():
            warn("empty baseline response (0 bytes) — check URL/method/cookie/UA")
            return
        info(f"target     : {url}")
        info(f"location   : {where}, parameters: {', '.join(params)}")
        info(f"baseline   : {len(baseline)} bytes (3 samples)")

        found_any = False
        for param in params:
            detector = Detector(engine, injector, baseline, debug=debug,
                                baseline_samples=samples, baseline_status=status)
            if not await detector.run(param, where, technique=technique):
                err(f"{param}: no injection detected")
                continue
            found_any = True
            ctx_name = detector.context.name if detector.context else "?"
            ok(f"{param}: injection found — {detector.technique}, context={ctx_name}")

            fingerprinter = Fingerprinter(engine, injector, baseline,
                                          context=detector.context)
            dbms = await fingerprinter.fingerprint(param, where)
            dbms_display = dbms or "unknown"
            ok(f"DBMS       : {dbms_display}")
            reporter.add(url, param, detector.technique, "DETECTED",
                         f"DBMS={dbms_display} context={ctx_name}")

            if technique in ("union", "all") and dbms:
                extractor = Extractor(engine, injector, baseline, dbms=dbms,
                                      context=detector.context)
                cols = await extractor.column_count(param, where)
                ok(f"columns    : {cols}")
                if cols:
                    visible = await extractor.union_markers(param, where, cols)
                    ok(f"visible    : {visible}")
                    reporter.add(url, param, "union", f"COLS={cols}",
                                 f"visible={visible}")

            if dump and dbms:
                from core.blind import BlindExtractor
                blind = BlindExtractor(engine, injector, baseline,
                                       technique=detector.technique, dbms=dbms,
                                       context=detector.context)
                info(f"blind extraction starting ({param})...")
                data_out = await blind.extract_string(param, where, expr)
                ok(f"extracted  : {data_out}")
                reporter.add(url, param, "blind", "EXTRACTED", data_out[:120])

        if found_any:
            print()
            print(reporter.table("SqliFrog Results"))
            save = _ask("Save report to file (.json/.html, blank = skip): ", None)
            if save:
                with open(save, "w", encoding="utf-8") as fh:
                    if save.lower().endswith((".html", ".htm")):
                        fh.write(reporter.dump_html())
                    else:
                        _json.dump(reporter.dump_json(), fh, indent=2)
                ok(f"report saved: {save}")
    finally:
        await engine.close()


async def run_portscan():
    url = _ask("Target URL (e.g. http://example.com): ")
    if not url:
        err("URL is required")
        return
    extra = _ask("Extra ports (comma separated, blank = top only): ", "")
    extra_ports = [int(x) for x in extra.split(",") if x.strip().isdigit() and 1 <= int(x) <= 65535] if extra else None
    from core.portscan import scan_ports
    await scan_ports(url, extra_ports=extra_ports)


async def run_waf():
    url = _ask("Target URL: ")
    if not url:
        err("URL is required")
        return
    ua = _ask("User-Agent (blank = default): ", None)
    from core.wafdetect import WafDetector
    det = WafDetector(url, user_agent=ua)
    info("probing WAF/CDN signatures ...")
    res = await det.detect()
    print(f"\n{BOLD}WAF Result{RESET}")
    for k, v in res.items():
        if isinstance(v, list):
            print(f"  {k:<16}: {', '.join(v) if v else 'none'}")
        else:
            print(f"  {k:<16}: {v}")


async def run_xss_xxe():
    url = _ask("Target URL: ")
    if not url:
        err("URL is required")
        return
    param = _ask("Parameter (blank = auto from query): ", None)
    if not param:
        from core.utils import get_first_param
        param = get_first_param(url)
    if not param:
        err("no parameter — supply one")
        return
    from core.xss_xxe import XssXxeTester
    tester = XssXxeTester(url, param=param)
    info("running aggressive payload probes ...")
    findings = await tester.run(param)
    if not findings:
        warn("no findings")
    else:
        for kind, payload, st in findings:
            hit(f"{kind}: {payload[:60]} (HTTP {st})")


async def run_adminfinder():
    url = _ask("Target URL (base): ")
    if not url:
        err("URL is required")
        return
    from core.adminfinder import AdminFinder
    finder = AdminFinder(url)
    info("scanning admin paths ...")
    res = await finder.scan()
    if not res:
        err("no admin path found")
        return
    print()
    for u, st in res:
        hit(f"{st}  {u}")


async def main_loop():
    while True:
        choice = menu()
        if choice == "0":
            info("bye")
            return
        elif choice == "1":
            await run_sqli()
        elif choice == "2":
            await run_portscan()
        elif choice == "3":
            await run_waf()
        elif choice == "4":
            await run_xss_xxe()
        elif choice == "5":
            await run_adminfinder()
        else:
            warn("invalid feature")
        print()


def main():
    try:
        asyncio.run(main_loop())
    except KeyboardInterrupt:
        print("\n[!] interrupted")


if __name__ == "__main__":
    main()