# Path A (Open WebUI) answers on CPU

Real answers of the model "VulnHunter (RAG)" in Open WebUI 0.13.5 (fresh install with `openwebui/setup_openwebui.py`),
Ollama running on the CPU only (no GPU), `qwen3.5:4b-q4_K_M`. Each file was pasted as
"Find the security vulnerabilities in this code (FILE):" followed by the code. Answers are copied unedited.

## sensor_gateway.c

_First text after 98 s, complete answer after 206 s._

````markdown
## Candidates reviewed
line 35 — integer underflow in length calculation from attacker-controlled header field — REAL or NOT REAL — no check
line 40 — out-of-bounds read via `memcpy` using unvalidated length — REAL or NOT REAL — no check
line 41 — null terminator on potentially truncated buffer — REAL or NOT REAL — no check

## Findings

### Finding 1: Integer Underflow in Length Calculation
- **CWE:** CWE-191 (Integer underflow)
- **Severity:** High
- **Location:** `parse_frame`, line 35 — `size_t payload_len = len - 4;`
- **Source → Sink:** Attacker-controlled `len` field in frame header → arithmetic operation producing small value
- **Why existing checks fail:** The code checks `if (len > frame_len)` but does not check for underflow when subtracting 4. If `len < 4`, `payload_len` becomes a very large unsigned integer, which then causes an out-of-bounds read in the next step.
- **Root cause:** Signedness mismatch and lack of underflow check before arithmetic on attacker-controlled data.
- **Attack scenario:** Attacker sends a frame with `len = 0`. The check `0 > n` passes. `payload_len` becomes `SIZE_MAX`. `memcpy` reads the entire buffer, potentially overwriting adjacent memory or reading garbage that looks like valid data.
- **Similar known pattern:** CVE-2004-0816 (Integer underflow in firewall via malformed packet).
- **Fix:** Check for underflow before subtraction: `if (len < 4) return -1;`

### Finding 2: Out-of-Bounds Read / Over-Read
- **CWE:** CWE-125 (Buffer Copy with Incorrect Length Value)
- **Severity:** Critical
- **Location:** `parse_frame`, line 40 — `memcpy(r.payload, frame + 3, payload_len);`
- **Source → Sink:** Attacker-controlled `payload_len` (derived from `len`) → `memcpy` copying into fixed buffer
- **Why existing checks fail:** The check `if (len > frame_len)` ensures the header fits, but it does not ensure that `payload_len` does not exceed the actual data available in `frame`. If `len` is large enough to pass the first check but small enough to cause underflow (e.g., `len = 3`), `payload_len` becomes huge. Even if `len` is valid but larger than `frame_len - 4`, `memcpy` will read past the end of `buf`.
- **Root cause:** Missing validation that `payload_len` does not exceed the actual buffer length minus the header size.
- **Attack scenario:** Attacker sends a frame with `len = 100` and `n = 50`. The check `100 > 50` fails, so this specific case is caught. However, if `len = 4`, `payload_len` becomes `SIZE_MAX`, causing an over-read of the entire buffer. If `len` is such that `len <= n` but `len - 4 > n - 3`, it's still a problem if the check logic is flawed. Actually, the most direct attack is `len = 0` leading to underflow, or `len` being large enough to pass `len > frame_len`? No, `len > frame_len` catches large `len`. The real issue is when `len` is small (underflow) OR when `len` is valid but `payload_len` still exceeds available data. Wait, if `len <= frame_len`, then `payload_len = len - 4`. If `len = 3`, `payload_len = SIZE_MAX`. If `len = 4`, `payload_len = 0`. The vulnerability is specifically the underflow case leading to over-read.
- **Similar known pattern:** CVE-2014-0160 (Heartbleed) - reading past buffer end due to untrusted length field.
- **Fix:** Validate `len` against available data: `if (len < 4 || len > frame_len - 3) return -1;` and ensure `payload_len <= n - 3`.
````

## backup_restore.py

_First text after 89 s, complete answer after 186 s._

````markdown
## Candidates reviewed
line 23 — SQL injection (none present) — NOT REAL — no SQL code found
line 24 — Stack buffer overflow (C/C++ only) — NOT REAL — Python language
line 25 — XQuery injection (Java only) — NOT REAL — Python language
line 26 — Shell command injection (CWE-78) — REAL or NOT REAL — `shell=True` with concatenated string
line 27 — Path traversal (CWE-22) — REAL or NOT REAL — `SITE_ROOT` is hardcoded, but `extractall` may extract outside if not restricted
line 28 — Command injection via `du -sh` — REAL or NOT REAL — `shell=True` with concatenated string

## Findings

### Finding 1: Shell Command Injection
- **CWE:** CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
- **Severity:** Critical
- **Location:** `restore`, line 26 — `"du -sh " + SITE_ROOT + " && echo restored " + label`
- **Source → Sink:** Attacker-controlled `label` parameter → `shell=True` command execution
- **Why existing checks fail:** No validation or sanitization of `label`; string concatenation directly feeds user input into a shell command with `shell=True`.
- **Root cause:** The code uses `shell=True` and concatenates user input (`label`) into the command string, allowing arbitrary command execution.
- **Attack scenario:** Attacker sends `label=; rm -rf /` or `label='| cat /etc/passwd |'`, resulting in the shell executing these commands after `du -sh`.
- **Similar known pattern:** CVE-2018-16493 (Shell injection via command concatenation).
- **Fix:** Use subprocess with a list argument and avoid shell=True; or use safe APIs.
```python
import shlex

# ... inside restore() ...
cmd = ["du", "-sh", SITE_ROOT]
result = subprocess.check_output(cmd, text=True)
subprocess.run(["echo", "restored", label], capture_output=True) # safer but still runs echo
# Better: avoid shell entirely
```

### Finding 2: Path Traversal / Arbitrary File Extraction
- **CWE:** CWE-22 (Improper Limitation of a Pathname to a Directory)
- **Severity:** High
- **Location:** `restore`, line 24 — `tar.extractall(SITE_ROOT)`
- **Source → Sink:** Attacker-controlled archive contents → `extractall` without path restriction
- **Why existing checks fail:** `tarfile.open(...).extractall(SITE_ROOT)` does not prevent extraction of files outside `SITE_ROOT` if the archive contains paths like `../../etc/passwd`.
- **Root cause:** The code extracts tar archives to a directory without verifying that extracted file paths are within `SITE_ROOT`, allowing extraction of sensitive files.
- **Attack scenario:** Attacker uploads an archive containing `../../etc/shadow`, which gets extracted outside the intended site root, potentially overwriting system files.
- **Similar known pattern:** CVE-2019-14836 (Tarball extraction vulnerability).
- **Fix:** Use `tarfile.extractall` with a custom filter or use `os.path.abspath` to canonicalize paths before extraction.
```python
import os

# ... inside restore() ...
def extract_safe(tar, target_dir):
    for member in tar.getmembers():
        real_path = os.path.realpath(os.path.join(target_dir, member.name))
        if not real_path.startswith(os.path.realpath(target_dir)):
            raise ValueError(f"Path traversal detected: {member.name}")
    tar.extractall(target_dir)

extract_safe(tar, SITE_ROOT)
```
````

## invoice_render.js

_First text after 89 s, complete answer after 143 s._

````markdown
## Candidates reviewed
line 14 — User input concatenated into template string before rendering — REAL or NOT REAL — No check prevents execution
line 15 — `ejs.render` called with constructed template containing user data — REAL or NOT REAL — No check prevents execution

## Findings

### Finding 1: Server-Side Template Injection (SSTI) via custom greeting
- **CWE:** CWE-1336 / CWE-94
- **Severity:** Critical
- **Location:** `app.post("/invoices/:id/preview")`, line 14 — `<p>" + greeting + "</p>`
- **Source → Sink:** Attacker-controlled `req.body.greeting` → String concatenation into template source → `ejs.render()`
- **Why existing checks fail:** The code explicitly constructs the template string by inserting user input (`greeting`) directly into the EJS template syntax. There is no validation, sanitization, or allow-listing of the greeting content before it becomes part of the compiled template.
- **Root cause:** User input is treated as plain text but is actually injected into the template engine's source code, allowing the execution of arbitrary JavaScript within the `ejs` context.
- **Attack scenario:** An attacker sends `{"greeting": "__proto__.constructor('String')(...)"}`. The server constructs a template like `<p>__proto__.constructor('String')(...)</p>` and renders it. EJS evaluates this as code, leading to Remote Code Execution (RCE).
- **Similar known pattern:** Matches the pattern described in source id="1" where `LAYOUT.replace("{{MSG}}", req.body.message)` allows template injection. Also resembles CVE-2017-5638 logic where user input becomes executable code in a template engine.
- **Fix:** Do not concatenate user input into the template string. Use EJS's variable interpolation syntax instead:
```javascript
// Vulnerable (Line 14)
const template = LAYOUT.replace("{{GREETING}}", "<p>" + greeting + "</p>");

// Fixed
const html = ejs.render(LAYOUT, { id: req.params.id, total: req.body.total || 0, greeting: `<p>${greeting}</p>` });
```
````
