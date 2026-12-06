# VulnHunter report

- Model: `qwen3.5:4b-q4_K_M` (Ollama, local) — knowledge base: CWE/CVE RAG index
- Files analyzed: 3 — findings: 4

## examples\backup_restore.py
_Language: Python, 28 lines, 7 scanner signals, 220.4s_

### Finding 1: Tarfile Extractall Path Traversal into Web Root
- **CWE:** CWE-22 Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)
- **Severity:** High  —  **Confidence:** High
- **Location:** `restore`, line 25
- **Source → Sink:** upload (line 18) → tar.extractall(SITE_ROOT) (line 25)
- **Root cause:** The code extracts archive members directly into the web root without validating that their paths remain within the target directory.
- **Attack scenario:** An attacker uploads a malicious tar.gz containing a file named '../../etc/shadow' or an absolute path, which gets extracted outside the intended site directory.
- **Similar known pattern:** CVE-2007-4559
- **Fix:** Resolve both the target directory and each archive member's final path using `Path.resolve()` and verify the member is relative to the resolved base before extraction.
- _Knowledge used: python, CVE-2007-4559, go, CWE-22, CWE-552, CWE-284, CVE-2017-18342_

### Finding 2: Shell Injection via User-Controlled Label
- **CWE:** CWE-78 Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)
- **Severity:** High  —  **Confidence:** High
- **Location:** `restore`, line 27
- **Source → Sink:** label → subprocess.check_output(..., shell=True)
- **Root cause:** The code concatenates the user-controlled `label` variable directly into a shell command string without validation or sanitization.
- **Attack scenario:** An attacker can supply a malicious label containing shell metacharacters (e.g., `'; rm -rf /; #`) to execute arbitrary commands on the server when the script runs.
- **Similar known pattern:** CVE-2014-6271
- **Fix:** Replace string concatenation with a list argument and set `shell=False`, ensuring the label is passed as a separate argument rather than part of the command string.
- _Knowledge used: CWE-78, python, CWE-88, go, java, CWE-250, CVE-2014-6271_

## examples\invoice_render.js
_Language: JavaScript/TypeScript, 18 lines, 2 scanner signals, 111.0s_

### Finding 1: Reflected XSS via EJS Template Injection
- **CWE:** CWE-79 Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)
- **Severity:** High  —  **Confidence:** High
- **Location:** `app.post("/invoices/:id/preview", ...)`, line 14
- **Source → Sink:** req.body.greeting → ejs.render(template, { id: req.params.id, total: req.body.total || 0 })
- **Root cause:** The greeting string from `req.body` is directly concatenated into the EJS template string at line 13 without any sanitization or escaping.
- **Attack scenario:** An attacker can supply a malicious greeting containing JavaScript code (e.g., `<script>alert(1)</script>`), which will be rendered as executable HTML/JavaScript in the response sent to the client.
- **Similar known pattern:** none
- **Fix:** Use EJS's built-in escaping by passing the greeting as a variable instead of concatenating it into the template string, or manually escape the input using `html.escape` before rendering.
- _Knowledge used: CWE-79, CWE-1336, javascript, go, python, CVE-2019-5418, CVE-2019-10744_

## examples\sensor_gateway.c
_Language: C, 52 lines, 4 scanner signals, 246.5s_

### Finding 1: Heartbleed-like Buffer Overflow in Sensor Gateway
- **CWE:** CWE-787 Out-of-bounds Write (related: CWE-125)
- **Severity:** High  —  **Confidence:** High
- **Location:** `parse_frame`, line 31
- **Source → Sink:** frame (via len field) → memcpy(r.payload, frame + 3, payload_len);
- **Root cause:** The code calculates `payload_len` based on the `len` field in the untrusted frame header without verifying that `payload_len` fits within the fixed-size `r.payload` buffer.
- **Attack scenario:** An attacker sends a UDP packet with a valid frame length but claims a payload size larger than MAX_READING (256 bytes). The parser copies this oversized data into the local buffer, overwriting adjacent memory or causing a crash.
- **Similar known pattern:** CVE-2014-0160
- **Fix:** Validate that `payload_len` does not exceed `sizeof(r.payload)` before calling memcpy. Use snprintf-style checks to ensure the calculated length is safely bounded by the buffer size.
- _Knowledge used: CWE-787, CVE-2014-0160, CWE-805, CWE-121, c-cpp, CWE-252, CVE-2016-5195_
