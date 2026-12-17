# Open WebUI answers on the CPU

Real answers of **VulnHunter 9B (RAG, CPU)** (`qwen3.5:9b`, set up with TUTORIAL Step 4) in Open WebUI 0.14.0
(Docker), with Ollama 0.40.21 computing on the processor only (desktop, Intel i5-11400F with 6 cores, 32 GB RAM).
Each file was sent exactly as in TUTORIAL Step 5: `Find the security vulnerabilities in this code:`, a new line and
the code. The answers are copied unedited, including their mistakes: line numbers a few lines off (the model counts
them itself) and two suggested fixes that are not quite right (TUTORIAL Appendix C points them out).

## sensor_gateway.c

_First words after 94 s, complete answer after 166 s. `ollama ps` during the answer:
qwen3.5:9b 100% CPU._

````markdown
## Candidates reviewed
line 28 — stack buffer overflow via `memcpy` into fixed-size array — REAL — check `len > frame_len` allows reading valid bytes but ignores that `payload_len = len - 4` can exceed `MAX_READING` (256), causing write past `r.payload` end.

## Findings

### Finding 1: Stack-based Buffer Overflow in Sensor Reading Storage
- **CWE:** CWE-121 Stack-based Buffer Overflow
- **Severity:** Critical
- **Location:** `parse_frame`, line 30 — `memcpy(r.payload, frame + 3, payload_len);`
- **Source → Sink:** Attacker-controlled UDP packet length field (`len`) → `memcpy` into fixed-size local buffer `r.payload[256]`
- **Why existing checks fail:** The check `if (len > frame_len)` ensures we don't read past the received buffer, but it does not verify that `payload_len = len - 4` is within bounds of `MAX_READING`. An attacker can send a frame with `len = 300`, making `payload_len = 296`, which overwrites 40 bytes beyond the 256-byte buffer, corrupting the stack (return address, saved registers).
- **Root cause:** Missing upper bound check on payload length relative to the fixed-size buffer capacity before copying.
- **Attack scenario:** Attacker sends a UDP packet with a crafted `len` field indicating a large payload (e.g., 300 bytes total frame). The parser copies 296 bytes into a 256-byte buffer, overwriting adjacent stack memory and potentially redirecting execution flow via return address overwrite.
- **Similar known pattern:** Matches classic CWE-121 patterns seen in many C network parsers (e.g., early versions of libxml2, custom protocol handlers). No direct CVE match for this exact code, but the mechanism is identical to Heartbleed-style over-reads adapted to writes.
- **Fix:** Add a bounds check ensuring `payload_len <= MAX_READING` before copying:
  ```c
  size_t payload_len = len - 4;
  if (payload_len > MAX_READING) return -1;
  memcpy(r.payload, frame + 3, payload_len);
  r.payload[payload_len] = '\0';
  ```
- **Confidence:** High
````

## backup_restore.py

_First words after 66 s, complete answer after 166 s. `ollama ps` during the answer:
qwen3.5:9b 100% CPU._

````markdown
## Candidates reviewed
line 20 — tarfile.extractall called on untrusted archive without path validation — REAL — no check for destination paths staying within SITE_ROOT (Zip Slip pattern)
line 21 — shell command built by string concatenation with user-controlled label and directory path — REAL — no sanitization or allow-list, vulnerable to injection

## Findings

### Finding 1: Path Traversal via Tar Extraction
- **CWE:** CWE-22 Path Traversal
- **Severity:** Critical
- **Location:** `restore`, line 20 — `tar.extractall(SITE_ROOT)`
- **Source → Sink:** Attacker-controlled archive member paths (e.g., `../../etc/passwd`) → `tarfile.extractall` writes files outside `SITE_ROOT`.
- **Why existing checks fail:** No validation of extracted member paths against the target directory; Python’s `tarfile.extractall` does not automatically prevent traversal unless explicitly filtered.
- **Root cause:** Direct use of `extractall` on untrusted input without applying a filter or canonical path check per CVE-2007-4559 pattern.
- **Attack scenario:** Attacker uploads a `.tar.gz` containing `../../etc/passwd`. The archive is extracted into `/var/www/site`, overwriting system files outside the intended directory.
- **Similar known pattern:** CVE-2007-4559 (Python tarfile path traversal)
- **Fix:** Use `extractall` with a filter function that resolves each member’s destination and rejects any path not under `SITE_ROOT`. Example:
  ```python
  def is_within_root(member):
      return member.name.startswith('backup') or os.path.realpath(member.name).startswith(os.path.realpath(SITE_ROOT))

  tar.extractall(path=SITE_ROOT, filter=is_within_root)
  ```

### Finding 2: Command Injection via Shell Command
- **CWE:** CWE-78 OS Command Injection
- **Severity:** Critical
- **Location:** `restore`, line 21 — `subprocess.check_output("du -sh " + SITE_ROOT + " && echo restored " + label, shell=True)`
- **Source → Sink:** Attacker-controlled `label` and `SITE_ROOT` (which may be influenced by prior traversal) → passed directly into a shell command with `shell=True`.
- **Why existing checks fail:** No sanitization or allow-listing of `label`; `SITE_ROOT` is hardcoded but could be modified in other contexts; string concatenation allows injection.
- **Root cause:** Building a shell command from untrusted input (`label`) and using `shell=True`, enabling arbitrary command execution.
- **Attack scenario:** Attacker sets `label` to `'; rm -rf /'`. The resulting command executes `rm -rf /` on the server.
- **Similar known pattern:** Common command injection via shell=True with user input (e.g., CVE-2016-5401, though language-specific)
- **Fix:** Avoid `shell=True`; use a list of arguments and pass them directly to `subprocess.run` or `check_output`. Also validate `label`:
  ```python
  import subprocess

  # Validate label: only alphanumeric and safe chars
  if not re.match(r'^[a-zA-Z0-9_-]+$', label):
      raise ValueError("Invalid label")

  cmd = ["du", "-sh", SITE_ROOT]
  result = subprocess.run(cmd, capture_output=True, text=True)
  output = f"restored {label}\n{result.stdout}"
  return jsonify(result=output)
  ```
````

## invoice_render.js

_First words after 84 s, complete answer after 217 s. `ollama ps` during the answer:
qwen3.5:9b 100% CPU._

````markdown
## Candidates reviewed
line 12 — greeting taken from request body and spliced into template source string — REAL — no allow-list or escaping check before splice
line 13 — modified template containing user data passed to ejs.render sink — REAL — ejs renders the constructed string which now contains executable code if input is malicious

## Findings

### Finding 1: Server-Side Template Injection via String Splicing
- **CWE:** CWE-1336 Improper Neutralization of Special Elements Used in a Template Engine
- **Severity:** Critical
- **Location:** `app.post("/invoices/:id/preview")`, line 12 — `const template = LAYOUT.replace("{{GREETING}}", "<p>" + greeting + "</p>");`
- **Source → Sink:** `req.body.greeting` (attacker-controlled input) → string concatenation into `template` variable → `ejs.render(template, ...)` sink on line 13.
- **Why existing checks fail:** The code uses `.replace()` to inject raw user input directly into the template source text. There is no sanitization, allow-listing, or escaping of the `greeting` string before it becomes part of the compiled template. The `ejs.render` function treats the entire `template` string as executable EJS code.
- **Root cause:** User-controlled data is concatenated into the template source string rather than being passed as a variable to a fixed template, allowing arbitrary JavaScript/HTML execution within the template engine context.
- **Attack scenario:** An attacker sends a POST request with `greeting` containing `<%= process.mainModule.require('child_process').execSync('id') %>`. The `.replace()` call substitutes this into the layout, resulting in a template that executes arbitrary Node.js code when rendered by `ejs.render`, leading to Remote Code Execution (RCE) on the server.
- **Similar known pattern:** Matches the vulnerable pattern described in [1#1] where `LAYOUT.replace("{{MSG}}", req.body.message)` is used, which is explicitly identified as vulnerable because user text becomes template code.
- **Fix:** Use a fixed template layout with a variable placeholder for the greeting and pass the user input as a variable to `ejs.render`. Do not modify the template source string with user data.

```javascript
const LAYOUT_WITH_GREETING_VAR = "<html><body><h1>Invoice #<%= id %></h1>{{GREETING}}<p>Total: <%= total %></p></body></html>";

app.post("/invoices/:id/preview", (req, res) => {
  const greeting = req.body.greeting || "Thank you for your business!";
  // Pass user data as a variable, not part of the template source
  const html = ejs.render(LAYOUT_WITH_GREETING_VAR, { 
    id: req.params.id, 
    total: req.body.total || 0,
    GREETING: "<p>" + greeting + "</p>" // Still needs escaping for HTML context if used in innerHTML, but here it's just text content.
  });
  // Better yet, use ejs escape by default or explicitly escape if needed for the specific context
  // However, since we are putting user data into a variable slot in EJS, we should ensure it is treated as text.
  // The safest fix is to use a fixed template and let EJS handle escaping unless we specifically want raw HTML.
  // If the intention is to allow custom HTML in the greeting, we must be careful. 
  // But for an invoice, usually plain text or escaped HTML is expected.
  // Let's assume the original intent was just text.
  
  // Corrected approach: Use a fixed template and pass the greeting as a variable.
  // If the layout expects {{GREETING}}, we should change the layout to <%= greeting %> if we want EJS to escape it,
  // or keep {{GREETING}} and ensure the value passed is safe text.
  
  // Actually, the safest fix is to use a fixed template string with a variable placeholder for the greeting section.
  const FIXED_LAYOUT = "<html><body><h1>Invoice #<%= id %></h1><p class='greeting'><%= greeting %></p><p>Total: <%= total %></p></body></html>";
  
  const html = ejs.render(FIXED_LAYOUT, { 
    id: req.params.id, 
    total: req.body.total || 0,
    greeting: greeting // EJS escapes by default for <%= %> tags
  });
  res.send(html);
});
```
````
