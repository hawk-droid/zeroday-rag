# holdout6 (blind confirmation set)

Written on 2026-12-07 (07:30–07:45), **before** any run of the candidate chat-prompt variants it is meant to check,
and committed before those runs. It is used only for a final confirmation; nothing is tuned on it. Each of these
configurations is run on it exactly once (fixed list, written before any of them ran here):

1. the shipped configuration: `qwen3.5:4b-q4_K_M`, shipped system prompt, RAG template and query template;
2. the same with `qwen3.5:9b` as the base model (model comparison);
3. at most one system-prompt candidate (with the 4B model), and only if it first passes the screening and the
   full comparison on the older sets.

Honest caveat: it was written by the same team (with the same AI assistant) after quality tuning had started on the
older sets, so it is independent of the tuning runs but not of the authors' knowledge of the system's weak spots.

9 vulnerable programs (one root cause each) and 4 clean programs with correct defences that look dangerous:

| File | Pattern | CWE |
|---|---|---|
| telemetry_echo.c | echo reply copies `claimed_len` bytes from a datagram without checking the real length (Heartbleed pattern) | CWE-125/126/130 |
| record_store.c | signed 32-bit lengths: the upper-bound checks let negative values through to `memcpy` | CWE-195/787 |
| theme_import.py | tar member names joined to the destination (extension allow-list only, no path check) | CWE-22 |
| billing_webhook.py | signature verified only when the header is present | CWE-347 |
| SupplierFeedImport.java | `DocumentBuilderFactory` without disabling DTDs/external entities (XInclude/validation flags only) | CWE-611 |
| invoice.php | PDF download looks the invoice up by id only; the HTML view checks the owner | CWE-639/862 |
| search_page.js | search text written into HTML unescaped (other values are escaped) | CWE-79 |
| link_preview.go | URL fetch with only a scheme/host check | CWE-918 |
| reset_tokens.js | password-reset token from `Math.random()` | CWE-338 |
| frame_copy_clean.c | clean: length bounded by the slot size and the available bytes before `memcpy` | — |
| convert_clean.py | clean: `subprocess.run` argument list, `fullmatch` allow-list file name, UUID folder | — |
| LoginPageClean.java | clean: OWASP encoder for attributes, redirect target from a fixed set | — |
| avatar_upload_clean.php | clean: MIME + image check, random file name, storage outside the web root | — |
