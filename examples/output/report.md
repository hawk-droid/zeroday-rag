# VulnHunter report

- Model: `qwen3.5:4b-q4_K_M` (Ollama, local) — knowledge base: CWE/CVE RAG index
- Files analyzed: 3 — findings: 5

## examples\backup_restore.py
_Language: Python, 28 lines, 7 scanner signals, 484.7s_

### Finding 1: OS Command Injection via Unsanitized Form Input
- **CWE:** CWE-78 Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)
- **Severity:** Critical  —  **Confidence:** High
- **Location:** `restore`, line 27
- **Source → Sink:** label (line 19) → subprocess.check_output("du -sh " + SITE_ROOT + " && echo restored " + label, shell=True)
- **Root cause:** The 'label' variable obtained from user-controlled form input is concatenated directly into a shell command string without any sanitization or validation. The use of `shell=True` allows the shell to interpret special characters (such as semicolons, pipes, backticks, or parentheses) in the 'label' string, enabling the execution of arbitrary system commands.
- **Attack scenario:** An attacker submits a form with a 'label' value containing a command separator and an executable, such as '; rm -rf /'. When the server processes this request, the shell interprets the semicolon to execute the `rm` command after the intended `du` command, leading to potential system compromise or data destruction.
- **Similar known pattern:** CVE-2014-6271
- **Fix:** Replace the shell-based command execution with a safe subprocess call using a list of arguments and `shell=False`. Additionally, validate the 'label' input to ensure it contains only alphanumeric characters and basic punctuation if it must be displayed in the output.
- _Knowledge used: CWE-78, python, CVE-2014-6271, go, CWE-88, java, CVE-2016-3714_

### Finding 2: Unrestricted Archive Extraction Leading to Arbitrary Code Execution
- **CWE:** CWE-434 Unrestricted Upload of File with Dangerous Type (related: CWE-22)
- **Severity:** Critical  —  **Confidence:** High
- **Location:** `restore`, line 25
- **Source → Sink:** upload (line 18) → tar.extractall(SITE_ROOT) (line 25)
- **Root cause:** The code accepts any file uploaded via `request.files` without validating its extension or content type before extracting it. It blindly calls `tarfile.open()` and `extractall()`, which can process malicious archives containing executable scripts or symlinks pointing to sensitive locations.
- **Attack scenario:** An attacker uploads a file named 'backup.tar.gz' that is actually a crafted archive containing an executable script (e.g., a Python shell or bash script) with the shebang `#!/usr/bin/env python` and code to read `/etc/passwd` or execute system commands. When `tar.extractall()` runs, it executes this script within the context of the application server, leading to arbitrary code execution.
- **Similar known pattern:** CVE-2017-18342
- **Fix:** Validate the uploaded file extension strictly against an allowlist (e.g., only '.tar.gz') and verify the content type before extraction. Additionally, sanitize member names within the archive to prevent path traversal (Zip Slip) by resolving paths relative to the target directory.
- _Knowledge used: CWE-434, CVE-2007-4559, python, CWE-22, go, CWE-552, CVE-2017-18342_

## examples\invoice_render.js
_Language: JavaScript/TypeScript, 18 lines, 2 scanner signals, 551.7s_

### Finding 1: Server-Side Template Injection via EJS and String Concatenation
- **CWE:** CWE-79 Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) (related: CWE-95)
- **Severity:** High  —  **Confidence:** High
- **Location:** `app.post("/invoices/:id/preview", ...)`, line 13
- **Source → Sink:** req.body.greeting → template.replace("{{GREETING}}", "<p>" + greeting + "</p>")
- **Root cause:** The code concatenates user-controlled input (`greeting`) directly into a string that is then passed to `ejs.render()`. While EJS generally escapes output, the manual string replacement bypasses this escaping mechanism by inserting raw HTML/JavaScript tags (e.g., `<script>`, `</script>`) into the template structure before rendering.
- **Attack scenario:** An attacker sends a POST request with a `greeting` parameter containing malicious JavaScript code wrapped in script tags, such as `<script>alert('XSS')</script>`. The server replaces `{{GREETING}}` with this raw string. When `ejs.render()` processes the template, it outputs the malicious script tag as part of the HTML response. If a user views this invoice page, their browser executes the injected script.
- **Similar known pattern:** CVE-2017-5638
- **Fix:** Replace the string concatenation with EJS's built-in interpolation syntax which automatically escapes output. Change line 13 to: `const template = LAYOUT.replace("{{GREETING}}", "<p>{{greeting}}</p>");`
- _Knowledge used: CWE-79, CWE-1336, javascript, CWE-829, CVE-2022-22965, go, CVE-2017-5638_

## examples\sensor_gateway.c
_Language: C, 52 lines, 4 scanner signals, 591.5s_

### Finding 1: Unvalidated Length Parameter in memcpy Leading to Buffer Overflow
- **CWE:** CWE-787 Out-of-bounds Write (related: CWE-125, CWE-129)
- **Severity:** High  —  **Confidence:** High
- **Location:** `parse_frame`, line 31
- **Source → Sink:** frame (from recvfrom) → memcpy(r.payload, frame + 3, payload_len);
- **Root cause:** The code calculates `payload_len` based on the length declared in the network packet header (`len`) without verifying that this value actually fits within the fixed-size buffer `r.payload` (which is limited to MAX_READING=256 bytes). If an attacker sends a frame with a large `len` value, `memcpy` will write past the end of `r.payload`, corrupting adjacent memory.
- **Attack scenario:** An attacker crafts a UDP packet with a valid header structure but sets the length field (`len`) to a very large value (e.g., 65000). The parser reads this length, calculates `payload_len` as approximately 65000 bytes, and passes it to `memcpy`. Since `r.payload` is only 256 bytes, the write operation overflows the buffer, potentially overwriting the stack frame pointer or adjacent variables.
- **Similar known pattern:** CVE-2014-0160
- **Fix:** Validate that `payload_len` does not exceed the size of `r.payload` before copying. Use `snprintf` for string operations or add a bounds check using `sizeof(r.payload)`.
- _Knowledge used: CWE-787, CVE-2014-0160, CWE-805, CWE-252, CWE-121, c-cpp, CVE-2016-5195_

### Finding 2: Unauthenticated Access via IP Spoofing
- **CWE:** CWE-290 Authentication Bypass by Spoofing
- **Severity:** High  —  **Confidence:** High
- **Location:** `main`, line 50
- **Source → Sink:** from.sin_addr.s_addr → parse_frame(buf, (size_t)n, ntohl(from.sin_addr.s_addr))
- **Root cause:** The code accepts any IP address from the network without verifying if the sender is a trusted source or authenticated. The `sensor_id` derived directly from the attacker-controlled packet header (`from.sin_addr.s_addr`) is used to store readings, allowing an attacker to impersonate any sensor.
- **Attack scenario:** An attacker sends a UDP packet with a spoofed source IP address corresponding to a known legitimate sensor ID (e.g., sensor 1). The gateway accepts this packet and stores the payload as if it came from that trusted sensor, potentially exposing sensitive data or allowing injection of false readings into the system.
- **Similar known pattern:** CVE-2014-0160
- **Fix:** Implement authentication before processing the frame. Do not trust the source IP address alone. Require a valid cryptographic signature or token in the payload, or maintain an allowlist of trusted sensor IDs and verify the packet's integrity (e.g., via CRC) against expected values for known sensors.
- _Knowledge used: CWE-20, CWE-350, CWE-290, CWE-354, c-cpp, CVE-2014-0160_
