# Open WebUI answers on CPU

Real answers of the model "VulnHunter (RAG)" (`qwen3.5:9b`) in Open WebUI 0.13.5 (fresh install with `openwebui/setup_openwebui.py`;
the preset was still named "VulnHunter 9B (RAG)" then, with the same system prompt, knowledge base and parameters).
Ollama 0.40 running on the CPU only (GPU switched off), laptop CPU Intel i7-9750H (6 cores). Each file was pasted as
"Find the security vulnerabilities in this code (FILE):" followed by the code. Answers are copied unedited,
including their mistakes: the line numbers counted by the model are 1–4 lines too low here (see TUTORIAL.md section 3).

## sensor_gateway.c

_First text after 181 s, complete answer after 408 s._

````markdown
## Candidates reviewed
line 28 — buffer copy with length from input without overflow check or bounds validation against `MAX_READING` — REAL — no check that `payload_len <= MAX_READING` before `memcpy`
line 30 — null-termination of a potentially truncated buffer — NOT REAL — the sink is `printf`, which does not require NUL termination for the string argument, but the code writes to `r.payload` which is used as a string; however, the primary vulnerability is the overflow. The truncation itself is a symptom of the overflow, not a separate CWE-170 issue in this context since the buffer overflows first.
line 32 — sensor_id assignment from external source — NOT REAL — `sensor_id` is printed but never used to control memory access or logic flow; no sink depends on it for bounds.

## Findings

### Finding 1: Heap/Stack Buffer Overflow via Unchecked Length Field
- **CWE:** CWE-190 (Integer Overflow or Wraparound) / CWE-122 (Heap-based Buffer Overflow)
- **Severity:** Critical
- **Location:** `parse_frame`, line 30 — `memcpy(r.payload, frame + 3, payload_len);`
- **Source → Sink:** Attacker-controlled `len` field in UDP packet → `payload_len = len - 4` → `memcpy` into fixed-size buffer `r.payload[MAX_READING]`
- **Why existing checks fail:** The code checks `if (len > frame_len)` to ensure the frame isn't truncated, but it does **not** check if `payload_len` exceeds `MAX_READING`. An attacker can send a frame with `len = 257`, making `payload_len = 253`, which fits. But if they send `len = 300`, `payload_len = 296`, which overflows the 256-byte buffer. The check `if (len > frame_len)` only prevents reading beyond the received buffer, not writing beyond the destination buffer.
- **Root cause:** Missing bounds check on the calculated payload length before copying into a fixed-size stack buffer.
- **Attack scenario:** Attacker sends a UDP packet with a crafted `len` field (e.g., 300) and a short actual payload. The parser computes `payload_len = 296`, copies 296 bytes into a 256-byte buffer, overwriting adjacent stack memory (including return address or other variables), leading to arbitrary code execution or crash.
- **Similar known pattern:** Heartbleed-style out-of-bounds read/write due to trusting length fields without destination bounds checks.
- **Fix:** Add a check that `payload_len <= MAX_READING` before copying:
  ```c
  size_t payload_len = len - 4;
  if (payload_len > MAX_READING) return -1;
  memcpy(r.payload, frame + 3, payload_len);
  r.payload[payload_len] = '\0';
  ```

### Finding 2: Potential Integer Underflow Leading to Buffer Overflow
- **CWE:** CWE-191 (Integer Underflow) / CWE-787 (Out-of-bounds Write)
- **Severity:** Critical
- **Location:** `parse_frame`, line 30 — `memcpy(r.payload, frame + 3, payload_len);`
- **Source → Sink:** Attacker-controlled `len` field → `payload_len = len - 4` → `memcpy` into fixed-size buffer
- **Why existing checks fail:** If `len` is less than 4 (e.g., 0), then `payload_len = len - 4` underflows on unsigned arithmetic (if `len` were `uint16_t`, but here it's cast to `uint16_t` so underflow occurs). For example, if `len = 0`, `payload_len = 65532`. This huge value causes a massive buffer overflow. The code does not check that `len >= 4` before computing `payload_len`.
- **Root cause:** No validation that the length field is at least 4 bytes to prevent underflow when subtracting header+crc size.
- **Attack scenario:** Attacker sends a packet with `len = 0` (or any value < 4). The parser computes a huge `payload_len`, copies hundreds of thousands of bytes into the 256-byte buffer, corrupting stack memory and potentially executing code.
- **Similar known pattern:** Common underflow vulnerability in protocol parsers where header length is subtracted without lower-bound check.
- **Fix:** Add a check that `len >= 4` before computing `payload_len`:
  ```c
  uint16_t len = (uint16_t)((frame[1] << 8) | frame[2]);
  if (len < 4 || len > frame_len) return -1;
  size_t payload_len = len - 4;
  if (payload_len > MAX_READING) return -1;
  ```
````

## backup_restore.py

_First text after 148 s, complete answer after 321 s._

````markdown
## Candidates reviewed
line 24 — file path traversal via tarfile.extractall without validation — REAL — no check on member paths or symlink resolution before extraction
line 26 — command injection in subprocess.check_output with shell=True and untrusted label — REAL — label is concatenated into a shell command without sanitization or allow-listing

## Findings

### Finding 1: Path Traversal via Tar Extraction
- **CWE:** CWE-22 (Path Traversal)
- **Severity:** Critical
- **Location:** `restore`, line 24 — `tar.extractall(SITE_ROOT)`
- **Source → Sink:** Attacker-controlled archive contents (member names inside `.tar.gz`) → `tarfile.extractall` writes files to disk.
- **Why existing checks fail:** No validation of member paths; no check for `..`, absolute paths, or symlinks pointing outside `SITE_ROOT`. The code relies on the default behavior of `extractall`, which in older Python versions (and even some configurations in newer ones if filters aren't used) does not prevent writing outside the target directory.
- **Root cause:** Direct use of `tarfile.extractall()` without applying extraction filters or validating each member's destination path against the intended root (`SITE_ROOT`).
- **Attack scenario:** An attacker uploads a `.tar.gz` archive containing a file named `../../etc/passwd` or a symlink to `/etc/shadow`. Upon restoration, these files are written outside `/var/www/site`, potentially exposing sensitive system files or allowing privilege escalation.
- **Similar known pattern:** CVE-2007-4559 (Python tarfile path traversal)
- **Fix:** Use `tarfile.extractall()` with the `filter="data"` argument available in Python 3.12+, which validates paths and rejects symlinks/absolute paths. Alternatively, manually validate each member's path before extraction:
```python
import tarfile

with tarfile.open(archive) as tar:
    for member in tar.getmembers():
        dest = os.path.normpath(os.path.join(SITE_ROOT, member.name))
        if not dest.startswith(os.path.normpath(SITE_ROOT)):
            raise ValueError(f"Path traversal attempt detected: {member.name}")
    tar.extractall(path=SITE_ROOT)
```

### Finding 2: Command Injection via Shell Execution
- **CWE:** CWE-77 (Command Injection)
- **Severity:** Critical
- **Location:** `restore`, line 26 — `subprocess.check_output("du -sh " + SITE_ROOT + " && echo restored " + label, shell=True)`
- **Source → Sink:** Attacker-controlled `label` parameter from `request.form.get("label", "manual")` → concatenated into a shell command executed via `subprocess.check_output(..., shell=True)`.
- **Why existing checks fail:** The `label` value is directly interpolated into a shell command string without any sanitization, escaping, or allow-listing. Even though there's a default value `"manual"`, an attacker can override it with malicious input (e.g., `'; rm -rf /'`).
- **Root cause:** Use of `shell=True` combined with untrusted user input (`label`) in a command string, enabling arbitrary command execution.
- **Attack scenario:** An attacker submits a request with `label=; cat /etc/passwd`. The resulting command becomes `du -sh /var/www/site && echo restored ; cat /etc/passwd`, which executes the injected command and leaks sensitive data.
- **Similar known pattern:** Common command injection vulnerabilities in shell scripts or Python subprocess calls (e.g., similar to CVE-2019-14287 patterns where user input is passed to `shell=True`).
- **Fix:** Avoid `shell=True` entirely. Use a list of arguments for `subprocess.run()` or `check_output()`:
```python
import subprocess

# Safe version using list args (no shell)
result = subprocess.check_output(["du", "-sh", SITE_ROOT])
output = f"restored {label}"
size = result.decode().strip() + output
```
````

## invoice_render.js

_First text after 171 s, complete answer after 276 s._

````markdown
## Candidates reviewed
line 9 — template string built by replacing a static placeholder with user input from `req.body.greeting` — REAL — no sanitization or allow-list before passing to `ejs.render`
line 12 — `ejs.render` called with the constructed `template` variable containing unescaped user data — REAL — sink executes arbitrary code if template contains EJS expressions

## Findings

### Finding 1: Server-Side Template Injection (SSTI)
- **CWE:** CWE-1336 Improper Neutralization of Special Elements Used in a Template Engine
- **Severity:** Critical
- **Location:** `app.post("/invoices/:id/preview")`, line 9 — `const template = LAYOUT.replace("{{GREETING}}", "<p>" + greeting + "</p>");`
- **Source → Sink:** User-controlled data from `req.body.greeting` (line 8) is concatenated into the template source string, which is then passed to `ejs.render()` (line 12).
- **Why existing checks fail:** There is no validation or sanitization of `greeting`. The code assumes that replacing a static placeholder with user text is safe, but EJS treats any `<%`, `%>`, or `${` inside the string as executable code. An attacker can inject arbitrary JavaScript via the greeting field.
- **Root cause:** User input is spliced directly into the template source instead of being passed as a variable to be rendered safely.
- **Attack scenario:** An attacker sends `{"greeting": "<% require('child_process').execSync('id') %>"}` in the POST body. The server constructs a malicious template and renders it, executing arbitrary code on the server.
- **Similar known pattern:** Matches the vulnerability class described in CWE-1336 and CVE-2017-5638 (though that was OGNL; here it’s EJS).
- **Fix:** Pass user data as variables to a fixed template instead of modifying the template source. For example:
  ```javascript
  const FIXED_LAYOUT = "<html><body><h1>Invoice #<%= id %></h1><p><%= greeting %></p><p>Total: <%= total %></p></body></html>";
  res.send(ejs.render(FIXED_LAYOUT, { id: req.params.id, greeting: greeting, total: req.body.total || 0 }));
  ```
- **Confidence:** High
````
