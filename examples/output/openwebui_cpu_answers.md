# Path A (Open WebUI) answers on CPU

Real answers of the model "VulnHunter (RAG)" in Open WebUI 0.13.5 (fresh install with `openwebui/setup_openwebui.py`),
Ollama running on the CPU only (no GPU), `qwen3.5:4b-q4_K_M`, the shipped system prompt. Each file was pasted as
"Find the security vulnerabilities in this code (FILE):" followed by the code. Answers are copied unedited,
including their mistakes (see TUTORIAL.md section 3.1).

## sensor_gateway.c

_First text after 105 s, complete answer after 245 s._

````markdown
## Candidates reviewed
line 28 — integer underflow in payload length calculation — REAL — no check for len < 4
line 30 — buffer over-read via memcpy with untrusted length — REAL — no bounds check against frame_len or payload_len
line 31 — null terminator on potentially non-terminated data — NOT REAL — string is treated as binary, '\0' is just a byte value

## Findings

### Finding 1: Integer Underflow and Buffer Over-Read in Frame Parsing
- **CWE:** CWE-191 (Integer Underflow) / CWE-125 (Buffer Over-read)
- **Severity:** Critical
- **Location:** `parse_frame`, line 28 — `size_t payload_len = len - 4;`
- **Source → Sink:** Attacker-controlled `len` field in UDP packet → `memcpy` with calculated size
- **Why existing checks fail:** The code checks `frame_len < 3` and `len > frame_len`, but it does not check if `len < 4`. If `len` is small (e.g., 0), `payload_len` wraps around to a huge value, causing `memcpy` to read far beyond the packet buffer.
- **Root cause:** Signed integer underflow logic (`len - 4`) on an unsigned type when `len` is less than 4, combined with a lack of bounds checking before the memory copy. This matches the pattern of CVE-2005-1891 (malformed icon causing underflow) and CWE-680 (incorrect calculation leading to overflow/underflow).
- **Attack scenario:** An attacker sends a UDP packet with `len` set to 0 or 1. The calculation `payload_len = len - 4` results in a large positive number due to unsigned underflow. The `memcpy` then attempts to copy that many bytes from the buffer, reading past the end of the received data and potentially overwriting adjacent memory or causing undefined behavior if the destination buffer is small.
- **Similar known pattern:** CVE-2005-1891 (integer underflow in loop counter), CWE-680 examples.
- **Fix:** Add a check to ensure `len >= 4` before calculating `payload_len`.
```c
    if (frame_len < 3 || len > frame_len || len < 4)
        return -1;
    size_t payload_len = len - 4;
```

### Finding 2: Buffer Over-Read via Untrusted Length Field
- **CWE:** CWE-125 (Buffer Over-read) / CWE-190 (Integer Overflow)
- **Severity:** Critical
- **Location:** `parse_frame`, line 30 — `memcpy(r.payload, frame + 3, payload_len);`
- **Source → Sink:** Attacker-controlled `len` field in UDP packet → `memcpy` destination source address
- **Why existing checks fail:** The check `if (len > frame_len)` ensures the length doesn't exceed the total packet size, but it does not ensure that `payload_len` (which is `len - 4`) doesn't exceed the actual available data after the header. If `len` is exactly 3, `payload_len` becomes -1 (wrapped to huge), and `memcpy` reads garbage. Even if `len` is valid but small (e.g., 3), the logic fails. The check should be `payload_len <= frame_len - 3`.
- **Root cause:** The validation of `len` against `frame_len` is insufficient because it ignores the fixed header size (4 bytes). This allows a crafted `len` that results in an underflow or a length that exceeds the remaining data, leading to reading uninitialized memory.
- **Attack scenario:** An attacker sends a packet with `len = 3`. The check `len > frame_len` passes if `frame_len >= 3`. Then `payload_len = 3 - 4` wraps around to a large value (e.g., `SIZE_MAX`). The `memcpy` reads from `frame + 3` for that huge number of bytes, overreading the buffer and potentially accessing adjacent heap memory or stack data.
- **Similar known pattern:** CVE-2005-1891 (malformed icon causing underflow), CWE-125 examples.
- **Fix:** Validate `payload_len` explicitly against the available data space before copying.
```c
    if (frame_len < 3 || len > frame_len || len < 4)
        return -1;
    size_t payload_len = len - 4;
    if (payload_len > frame_len - 3)
        return -1; // Ensure we don't read past the end of the packet
    memcpy(r.payload, frame + 3, payload_len);
```
````

## backup_restore.py

_First text after 81 s, complete answer after 131 s._

````markdown
## Candidates reviewed
line 25 — `tar.extractall()` with unvalidated archive member names — REAL — no path validation or symlink check
line 30 — shell command constructed from constant string (no user input) — NOT REAL — hardcoded, safe context
line 28 — temporary directory creation — NOT REAL — standard secure practice

## Findings

### Finding 1: Path Traversal via Tarfile Extraction
- **CWE:** CWE-22 (Path Traversal)
- **Severity:** Critical
- **Location:** `restore`, line 25 — `tar.extractall(SITE_ROOT)`
- **Source → Sink:** Attacker-controlled archive member names → `tar.extractall()` writes files outside target directory
- **Why existing checks fail:** No validation of archive member paths; `extractall` follows symlinks and uses member names directly as output paths without canonicalization or containment checks.
- **Root cause:** The code calls `tarfile.extractall()` on an untrusted archive without filtering or validating the destination paths of extracted members, allowing arbitrary file writes.
- **Attack scenario:** An attacker uploads a malicious `.tar.gz` containing a member named `../../etc/passwd`. Upon extraction, this file is written to `/etc/passwd`, overwriting the system password file.
- **Similar known pattern:** CVE-2007-4559 (Python tarfile path traversal) / Zip Slip vulnerability
- **Fix:** Use `tar.extractall(path, filter="data")` or manually resolve and validate each member's destination before extraction:
```python
with tarfile.open(archive) as tar:
    for member in tar.getmembers():
        dest = os.path.join(SITE_ROOT, member.name)
        if not os.path.isabs(dest):
            real_dest = os.path.realpath(dest)
            if not real_dest.startswith(os.path.realpath(SITE_ROOT)):
                raise ValueError(f"Path traversal detected: {member.name}")
        # proceed with extraction or write logic
    tar.extractall(path=SITE_ROOT, filter="data")
```
- **Confidence:** High
````

## invoice_render.js

_First text after 91 s, complete answer after 152 s._

````markdown
## Candidates reviewed
line 13 — User input concatenated into template string before rendering — REAL — no allow-list or sanitization
line 14 — Template engine receives attacker-controlled text — REAL — no parameterization of template source

## Findings

### Finding 1: Server-Side Template Injection (SSTI) via Input Concatenation
- **CWE:** CWE-1336
- **Severity:** Critical
- **Location:** `app.post("/invoices/:id/preview")`, line 13 — `<p>" + greeting + "</p>`
- **Source → Sink:** `req.body.greeting` (attacker-controlled) → `ejs.render(template, ...)` (sink)
- **Why existing checks fail:** The code concatenates the user-provided `greeting` directly into the template string. There is no validation to ensure `greeting` contains only safe HTML/text characters, nor is it passed as a variable to the EJS engine where it would be treated as data rather than code.
- **Root cause:** Attacker-controlled input is merged into the template source text, allowing the execution of arbitrary JavaScript within the EJS engine context.
- **Attack scenario:** An attacker sends `{"greeting": "<%= process.mainModule.require('child_process').execSync('id') %>"}`. The server constructs the template string containing this malicious code and passes it to `ejs.render`, which executes the injected JavaScript on the server.
- **Similar known pattern:** CVE-2017-5638 (Apache Struts 2 OGNL injection) / CWE-1336 SSTI patterns where input is spliced into template strings.
- **Fix:** Pass user data as variables to the template engine instead of concatenating it into the template source. Use a fixed layout with `<%= greeting %>` and pass `greeting` in the options object.

```javascript
// Vulnerable:
const template = LAYOUT.replace("{{GREETING}}", "<p>" + greeting + "</p>");
res.send(ejs.render(template, { id: req.params.id, total: req.body.total || 0 }));

// Fixed:
const html = ejs.render(LAYOUT, { 
  id: req.params.id, 
  total: req.body.total || 0,
  greeting: greeting // Pass as variable, EJS will output it safely
});
```
````
