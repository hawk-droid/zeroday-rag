# Vulnerability analysis methodology


## Vulnerability analysis methodology for source code review

- **Type:** methodology / checklist
- **Use:** step-by-step procedure for finding previously unknown (zero-day) vulnerabilities in a given source file, rating severity and reporting findings
- **Keywords:** audit, code review, taint analysis, source, sink, sanitizer, data flow, attack surface, false positive, severity, CVSS, report format

### Methodology step 1: identify entry points and attacker-controlled data (sources)
List every place where data enters the code from outside the trust boundary: HTTP parameters, headers, cookies, bodies, path segments; command-line arguments and environment variables (especially in setuid/privileged programs); files, archives and images supplied by users; network packets and length/count fields inside them; database rows that users can write; IPC messages. Ask: who can call this function, and can they choose its arguments? Library functions (parsers, decoders) must assume all input is hostile.

### Methodology step 2: find dangerous operations (sinks)
Look for operations whose behaviour is changed by the data they receive: memory copies and array writes (C/C++), format functions, shell/command execution, SQL/NoSQL/LDAP/XPath queries, file system paths, `include`/`require`, deserializers, XML parsers, template engines and `eval`, outbound HTTP requests, HTML output, redirects, reflection/dynamic class loading, crypto and random number APIs, authorization decisions, and size calculations used for allocation.

### Methodology step 3: trace data flow from source to sink
For each sink, trace its arguments backwards. Is any part derived from a source (directly, through string concatenation, through struct fields, function parameters, globals, or stored and read back)? Follow helper functions: vulnerabilities often hide in a small utility (merge, copy, join, log, render) that is called with user data elsewhere. Note implicit conversions (signed/unsigned, int truncation, type juggling) along the path.

### Methodology step 4: check validation, sanitization and bounds
Between source and sink, is there a check that actually prevents the attack?
- Is the check complete (allow-list vs. incomplete deny-list such as removing `../` once or blocking `<script>` only)?
- Is it applied to the same value that reaches the sink (not to a decoded/normalized/different copy; no TOCTOU)?
- Are length checks correct (off-by-one, `<=` vs `<`, signed comparison, integer overflow in `a + b > max`)?
- Is escaping matched to the sink context (HTML vs attribute vs URL vs SQL identifier vs shell)?
- Is the check on the server side, and is it applied on every path (error paths, alternate endpoints)?
Code that uses safe APIs correctly (parameterized queries, argument arrays without a shell, bounded copies with checked lengths, `realpath` + prefix check) is not vulnerable: do not report it.

### Methodology step 5: check security logic (authentication, authorization, crypto, state)
Missing or wrong checks are vulnerabilities even without a classic sink: an endpoint that changes data without verifying the user is logged in (CWE-306) or owns the object (CWE-639/862); trusting client-supplied roles, prices or IDs; JWT/signatures not verified (CWE-347); predictable tokens (CWE-330); hard-coded credentials (CWE-798); secrets compared non-constant-time (CWE-208); race windows between check and use (CWE-367); state machines where steps can be skipped (CWE-841).

### Methodology step 6: decide, classify and rate
Report a finding only when attacker-controlled data reaches a dangerous operation without adequate protection, or when a required security check is missing. Choose the most specific CWE (Base/Variant level, e.g. CWE-121 stack overflow rather than CWE-119, CWE-89 rather than CWE-74). Severity:
- **Critical:** remote code execution, authentication bypass, or arbitrary file write reachable by unauthenticated remote attackers.
- **High:** RCE/privilege escalation requiring some access, SQL injection, arbitrary file read, memory corruption on network input, deserialization of untrusted data.
- **Medium:** XSS, CSRF, SSRF with limited impact, information disclosure, DoS (ReDoS, resource exhaustion).
- **Low:** issues that need unlikely preconditions, hardening gaps, verbose errors.

### Methodology step 7: report format
For each finding give: CWE ID and name; affected function and line(s); the source and the sink; root cause in one or two sentences; a high-level attack scenario (what an attacker sends and what happens, no working exploit); severity; a concrete fix (code-level change); confidence (high/medium/low). If no vulnerability is found, say so explicitly and list what was checked. Avoid reporting the same root cause multiple times.

### Methodology: incomplete defences in escaping and input validation (SQL identifiers, unanchored regex, shell arguments)
A check on the path does not make code safe unless it fits the sink. Each pattern below is still vulnerable:
- Escaping for the wrong context: `real_escape_string`/`addslashes` on a value used as an SQL identifier, `ORDER BY` column or unquoted number (CWE-89); HTML escaping of a value placed in a JavaScript or URL context (CWE-79); `escapeshellcmd` on one argument (argument injection, CWE-88).
- Regexes that are not anchored: `/[a-z0-9.-]+/.test(host)` or `re.search` succeeds if any part matches, so `x; rm -rf /` passes (CWE-78, CWE-20). Only `^...$` / `fullmatch` validates the whole value.

### Methodology: incomplete defences for file paths, uploads, redirects and outbound URLs (path traversal, open redirect, SSRF)
A check on the path does not make code safe unless it fits the sink. Each pattern below is still vulnerable:
- File name checks that look only at the end: `filename.endswith(".png")` or an extension allow-list does not stop `../../etc/cron.d/x.png`; joining a user file name to a directory needs `basename`/`secure_filename` or a generated name (CWE-22, CWE-434).
- Path deny-lists: `contains("../")`, removing `../` once, checking before URL-decoding or before normalising `\` on Windows (CWE-22).
- Redirect checks with `startsWith("/")`: `//evil.example` and `/\evil.example` are absolute URLs to another host (CWE-601). Parse the URL and compare the host, or allow only relative paths that do not start with `//`.
- URL checks that look only at the scheme: `^https?://` still allows `http://169.254.169.254/` and `http://localhost:6379/`; a URL stored earlier and fetched later by the server is SSRF (CWE-918). Resolve the host and block private, loopback and link-local addresses.

### Methodology: incomplete defences in memory sizes, indexes, deserialization and object merging
A check on the path does not make code safe unless it fits the sink. Each pattern below is still vulnerable:
- Key block-lists in recursive merges: skipping `__proto__` only still lets `constructor.prototype` pollute `Object.prototype` (CWE-1321).
- Type checks after deserialization: `if (!(o instanceof Layout))` after `ObjectInputStream.readObject()` runs too late, gadget chains execute inside `readObject` (CWE-502). Use a look-ahead `ObjectInputFilter` or a data format such as JSON.
- Size checks on an overflowed product: `count * sizeof(item) > MAX` with 32-bit arithmetic wraps to a small number, the allocation is small while the loop still runs `count` times (CWE-190 leading to CWE-787).
- Bounds checks that miss negative values: `if (idx >= MAX)` with a signed `idx` from `atoi`/`strtol` lets `-5` index before the array (CWE-129, CWE-787).

### Methodology: incomplete defences in authorization, stored data and randomness (IDOR, stored injection, weak tokens)
A check on the path does not make code safe unless it fits the sink. Each pattern below is still vulnerable:
- Authentication without ownership: a login decorator proves who the user is, but an endpoint that loads an object by id must also check that it belongs to that user (`WHERE id = ? AND owner_id = ?`), otherwise any user can read any object (IDOR, CWE-639). Compare with sibling endpoints that do filter by owner.
- Data from the database is attacker-controlled when a user wrote it earlier (stored XSS, stored template injection, stored SSRF URL). "It came from our database" is not a defence.
- Random values from `math/rand`, `random`, `Math.random`, `java.util.Random` or a time seed are predictable; tokens, reset codes and session ids need a CSPRNG (CWE-338, CWE-330).

### Methodology: common false positives to avoid
- Constant strings passed to dangerous functions (`system("clear")`, `printf("%s", x)`).
- Values validated with a strict allow-list or regex anchored at both ends before use.
- Parameterized queries where only values (not identifiers) come from input.
- Paths resolved and verified to stay inside the base directory.
- `strncpy`/`snprintf`/`memcpy` with a length bounded by the destination size and proper NUL termination.
- Test code, dead code, or data only controlled by the administrator in configuration files (mention as low risk at most).

### Methodology: zero-day hunting heuristics
New vulnerabilities usually repeat known patterns in new code: a hand-written parser that trusts a length field (Heartbleed), a function that executes trailing data after a definition (Shellshock), a logger or template that evaluates expressions inside data (Log4Shell), an unescape loop that walks past the end of a string (Baron Samedit), a path check performed before URL decoding (Apache CVE-2021-41773), a recursive merge without key filtering (prototype pollution), a data binder that reaches internal objects (Spring4Shell), a deserializer fed from a cookie. Look for custom re-implementations of standard functionality (own string copy, own URL decoder, own merge, own auth check) — they are the most likely to be wrong.
