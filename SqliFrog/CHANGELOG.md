# Changelog

## v1.4.0 — code quality
- Type hints across public APIs (detector, extractor, blind, injector,
  engine, reporter, portscan, adminfinder, wafdetect, xss_xxe, log).
- Removed dead code: utils.content_hash/escape_sql_string/
  extract_json_path/gather_limited, style.spinner, portscan.scan_ports_sync
  (defined but never called), and their now-unused imports.
- No behaviour change; 18 unit tests still pass.

## v1.3.0 — reporting & logging
- Structured `Finding` dataclass behind Reporter (rows/JSON unchanged).
- HTML report export (save prompt: .html extension), values HTML-escaped.
- Central logging (`core/log.py`) with levels; detector debug output
  goes through it instead of ad-hoc prints.
- 18 unit tests.

## v1.2.0 — accuracy
- Injection contexts (numeric / single / double quote / parenthesised)
  with original value preserved; detector finds and reuses the context
  for fingerprint, UNION and blind extraction.
- Injection points: query, form, JSON, cookie, header; blank parameter
  tests all parameters.
- Baseline sampled 3x, dynamic content normalised (tokens/timestamps),
  boolean confirmation round, time-based vs measured baseline latency.
- Fingerprint: most-specific DBMS check first (MSSQL before MySQL),
  blocked (403/429/503) responses ignored.
- Column count UNION-NULL fallback for apps that hide SQL errors.
- Engine: 429/503 retry with backoff + Retry-After, real rate-limit
  delay, configurable threads.
- Verified end-to-end against a local SQLite lab app (numeric context,
  dynamic CSRF token): detection, fingerprint, column count, visible
  UNION columns and blind extraction all correct; safe parameter not
  flagged. 15 unit tests.

## v1.1.0 — bug fixes
- Fixed crash in feature [4]: `core/xxs_xxe.py` renamed to `core/xss_xxe.py`
  (main imported `xss_xxe`); `run()` now returns `[]`, not a dict, on no param.
- UNION markers are quoted string literals (`'FRG1'`); bare `FRG1` was a
  column name and always errored, so no visible column was ever found.
- Column count off-by-one fixed (4 columns were reported as 3).
- `dump_query()` builds valid UNION SQL (was `UNION SELECT SELECT ...`).
- Blind extraction discovers string length first and stops there
  (was: always 64 chars, waiting for a chr(0) it could never produce).
  ASCII expression now uses the per-DBMS template.
- `similarity()` compares content, not just length (different pages of
  equal length scored 1.0). Boolean detection no longer fires on any
  length change; error detection ignores keywords already in the baseline.
- Technique choice (all/union/blind/time/error) is honoured and validated;
  method validated (GET/POST).
- Fingerprint picks the best-scoring DBMS; MySQL check works on 5.7/MariaDB/8.x.
- Admin finder progress counted hits twice; fixed.
- WAF detector checks header names (cf-ray etc.), URL-encodes probes and
  joins them with `&` when the URL already has a query string; dropped
  over-broad `google`/`f5` signatures.
- Engine concurrency semaphore actually used; response size capped at 2 MB.
- Debug output is opt-in and never logs form values (passwords/tokens).
- Ctrl-D/EOF handled; engine session always closed (try/finally);
  optional JSON report saving; "future" -> "feature".
- `parse_post_data` keeps blank fields; port input range-validated.
- Removed `__pycache__` from the package; requirements trimmed to
  aiohttp + tabulate; added README, CHANGELOG, .gitignore and tests.

## v1.0.0
- Initial free release.
