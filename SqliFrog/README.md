# SqliFrog v1.4

Interactive SQL injection scanner with extra utilities (port scan, WAF/CDN
detect, XSS/XXE/CMDi/SSRF probes, admin path finder).
Original author: MRFROG (Myanmar Hack Community) — free release.
v1.1 bug fixes, v1.2 detection accuracy, v1.3 HTML report + logging, v1.4 type hints + dead-code cleanup. See CHANGELOG.md.

> Use only on systems you own or have written permission to test.

## Install & run

```bash
pip install -r requirements.txt   # aiohttp + tabulate
python main.py                    # interactive menu
```

Python 3.10+ recommended. There is no CLI yet — the flags in
`backup/howtouse.txt` describe a planned interface, not the current one.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests use fake oracles only; they make no external network requests.

## What v1.2/v1.3 does

- Injection contexts: numeric, single/double quote, parenthesised —
  payloads preserve the parameter's original value.
- Injection points: query, form, JSON body, cookie, header.
  Blank parameter = test every parameter at that point.
- Baseline sampled 3x; dynamic noise (CSRF tokens, timestamps, session
  ids) is normalised before comparing pages. Boolean hits must pass a
  second confirmation pair. Time-based hits are measured against the
  target's own baseline latency (median of repeats).
- Column counting falls back to UNION NULL probing when the app hides
  SQL errors. Requests retry on 429/503 with backoff; threads and
  inter-request delay are configurable at the prompt.

## Known limitations

- Blind extraction is ASCII-only; time-based mode is MySQL syntax
  (other DBMS fall back to the boolean oracle).
- Tamper (WAF bypass) module exists but is not wired in yet.
- No CLI yet; interactive menu only. Reports save as JSON or HTML
  (choose by file extension at the save prompt).
