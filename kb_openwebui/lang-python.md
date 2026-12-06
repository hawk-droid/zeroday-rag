# Python security guide: sources, sinks and vulnerable patterns


## Python security guide: sources, sinks and vulnerable patterns

- **Language:** Python (Flask, Django, FastAPI, scripts)
- **Covers:** CWE-78, CWE-89, CWE-22, CWE-502, CWE-94, CWE-918, CWE-79, CWE-1336, CWE-611, CWE-330, CWE-295, CWE-327, CWE-798, CWE-367, CWE-1333, CWE-862
- **Look for in code:** `request.args`, `request.form`, `request.json`, `request.cookies`, `request.headers`, `sys.argv`, `input(`, `os.environ`, `subprocess`, `os.system`, `pickle.loads`, `yaml.load`, `eval(`, `exec(`, `cursor.execute`, `open(`, `send_file`, `requests.get`, `render_template_string`

### Python: untrusted input sources
Treat these as attacker-controlled unless proven otherwise: Flask `request.args`, `request.form`, `request.values`, `request.json`/`get_json()`, `request.files`, `request.cookies`, `request.headers` (including `Host`, `X-Forwarded-For`), URL path parameters (`<name>` in routes); Django `request.GET`, `request.POST`, `request.body`, `request.META`; FastAPI function parameters and Pydantic models (types are checked but string contents are not); `sys.argv`, `input()`, environment variables in setuid/CGI contexts, files and archives uploaded by users, message-queue payloads, and data read back from a database that users can write (second-order injection).

### Python: OS command injection (CWE-78)
Sink: a shell receives a string containing input. `os.system(cmd)`, `os.popen(cmd)`, `subprocess.run/call/check_output/Popen(cmd, shell=True)`, `commands.getoutput`, `pty.spawn`. With `shell=True`, `;`, `|`, `&&`, `$( )` and backticks in the input start new commands. Passing a list without a shell is safe from metacharacter injection but still vulnerable to argument injection (CWE-88) when input starts with `-` (e.g. `git`, `tar`, `curl` options).

Vulnerable:
```python
host = request.args["host"]
out = subprocess.check_output("nslookup " + host, shell=True)
```
Fixed:
```python
host = request.args["host"]
if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
    abort(400)
out = subprocess.check_output(["nslookup", "--", host], shell=False, timeout=5)
```

### Python: SQL injection (CWE-89)
Sink: a query string built with f-strings, `%`, `+` or `.format()` and passed to `cursor.execute`, `executescript`, `engine.execute(text(...))`, Django `raw()`, `extra()`, `RawSQL`. Placeholders (`%s`, `?`, `:name`) only protect values; table names, column names and `ORDER BY` / `LIMIT` fragments taken from input need an allow-list.

Vulnerable:
```python
cur.execute(f"SELECT * FROM users WHERE name = '{name}' ORDER BY {sort}")
```
Fixed:
```python
if sort not in {"name", "created"}:
    sort = "name"
cur.execute(f"SELECT * FROM users WHERE name = %s ORDER BY {sort}", (name,))
```

### Python: path traversal (CWE-22) and archive extraction (Zip Slip)
Sink: `open()`, `send_file`, `send_from_directory` with an unchecked path, `os.path.join(base, user)` (an absolute `user` replaces `base` entirely), `shutil.copy`, `os.remove`, `zipfile.ZipFile.extractall` and `tarfile.extractall` on untrusted archives (member names like `../../etc/cron.d/x` or absolute paths; tar also has symlink members). Checking `".." in name` is incomplete (encoded forms, absolute paths, symlinks). Correct check: resolve the final path and verify it is inside the resolved base directory.

Vulnerable:
```python
name = request.args["file"]
return send_file(os.path.join("/srv/files", name))
```
Fixed:
```python
base = Path("/srv/files").resolve()
target = (base / request.args["file"]).resolve()
if not target.is_relative_to(base):
    abort(403)
return send_file(target)
```
For tar files use `tarfile.extractall(path, filter="data")` (Python 3.12+); for zip files validate each member path the same way before writing.

### Python: unsafe deserialization (CWE-502)
Sink: `pickle.loads/load`, `cPickle`, `dill`, `shelve`, `jsonpickle.decode`, `marshal.loads`, `yaml.load(data)` without `SafeLoader` / `yaml.unsafe_load`, `numpy.load(allow_pickle=True)`, `torch.load` on untrusted files. Unpickling attacker bytes runs arbitrary code via `__reduce__`; no gadget hunting is needed. Typical sources: cookies, hidden form fields, cache entries, uploaded model files, message queues. Base64 or compression around the data does not help; HMAC signing only helps if the key is secret and verified before loading.

Vulnerable:
```python
state = pickle.loads(base64.b64decode(request.cookies["state"]))
```
Fixed:
```python
state = json.loads(base64.b64decode(request.cookies["state"]))  # data-only format
config = yaml.safe_load(text)
```

### Python: code injection and template injection (CWE-94, CWE-95, CWE-1336)
Sink: `eval`, `exec`, `compile`, `__import__`, `getattr(obj, user_name)` used for dispatch, `importlib.import_module(user)`. `ast.literal_eval` is the safe alternative for literals. Server-side template injection: `render_template_string(user_text)`, `jinja2.Template(user_text).render()`, `Environment().from_string(user)`; the template language reaches Python objects (`{{ ''.__class__.__mro__ }}`) and leads to code execution. Passing user data as a *variable* to a fixed template is safe; making it *part of the template* is not.

Vulnerable:
```python
return render_template_string("<h1>Hello " + request.args["name"] + "</h1>")
```
Fixed:
```python
return render_template_string("<h1>Hello {{ name }}</h1>", name=request.args["name"])
```

### Python: server-side request forgery (CWE-918)
Sink: `requests.get/post(url)`, `urllib.request.urlopen`, `httpx`, `aiohttp`, PDF/image renderers fetching URLs, webhooks, "import from URL" features, where `url` (or its host) comes from the user. Attackers reach `http://127.0.0.1`, internal services and cloud metadata (`169.254.169.254`). Prefix checks like `url.startswith("https://example.com")` are bypassed with `https://example.com.evil.net` or `https://example.com@evil.net`. Fix: parse the URL, allow-list scheme and host, resolve DNS and reject private/loopback/link-local addresses, disable redirects or re-validate each hop.

### Python: open redirect (CWE-601)
Sinks: `redirect(request.args.get("next"))` (Flask), `HttpResponseRedirect(request.GET["next"])` (Django), `RedirectResponse(url)` (FastAPI). Checks that do not work: `next.startswith("/")` (`//evil.example` is absolute), `"example.com" in next` (`https://example.com.evil.net`), `urlparse(next).netloc == ""` without rejecting `\` and leading `//`. Fix: Django `url_has_allowed_host_and_scheme(next, allowed_hosts={request.get_host()})`; otherwise accept only relative paths that start with a single `/` and contain no `\`, or map a short key to a fixed URL.

### Python: cross-site scripting (CWE-79)
Jinja2 autoescapes `.html` templates in Flask, but these bypass it: `Markup(user)`, the `|safe` filter, `{% autoescape false %}`, `render_template_string` with concatenation, returning `f"<p>{name}</p>"` directly from a view, Django `mark_safe`, `format_html` misuse. Values placed in `href`/`src` attributes need scheme validation (`javascript:` URLs) even when escaped.

### Python: XML external entities (CWE-611)
`lxml.etree.parse/fromstring` with `resolve_entities=True` or a parser that loads DTDs, `xml.dom.pulldom`/`xml.sax` with external entity features enabled. Use `defusedxml` or an `XMLParser(resolve_entities=False, no_network=True)`. Billion-laughs entity expansion (CWE-776) is a DoS variant.

### Python: weak randomness and crypto (CWE-330, CWE-338, CWE-327, CWE-916, CWE-295)
`random.random/randint/choice` (Mersenne Twister, predictable) used for tokens, password-reset codes, session IDs or OTPs: use `secrets.token_urlsafe` / `secrets.randbelow`. Password storage with `hashlib.md5/sha1/sha256(password)` (fast, often unsalted) instead of `bcrypt`, `argon2`, `hashlib.scrypt`, `pbkdf2_hmac` with a high iteration count. AES in ECB mode or with a constant IV. Comparing MACs or tokens with `==` instead of `hmac.compare_digest` (CWE-208). TLS verification disabled: `requests.get(url, verify=False)`, `ssl._create_unverified_context()`, `check_hostname=False`.

### Python: hard-coded secrets and debug exposure (CWE-798, CWE-215, CWE-209)
Literal `SECRET_KEY`, passwords, API tokens or private keys in source. Flask `app.run(debug=True)` or Django `DEBUG = True` reachable from the network exposes an interactive debugger (code execution) and stack traces. Returning `traceback.format_exc()` or exception text to clients leaks internals.

### Python: race conditions and temp files (CWE-367, CWE-377)
`if os.path.exists(p): open(p)` or `os.access(p, os.W_OK)` followed by `open(p)` in a privileged process lets an attacker swap `p` for a symlink between check and use. `tempfile.mktemp()` returns a name, not a file (race); use `tempfile.mkstemp()` / `NamedTemporaryFile`. Check-then-act on shared state (balance checks, coupon redemption) without locks or database transactions allows double spending.

### Python: regular expression DoS (CWE-1333) and resource exhaustion (CWE-400)
Patterns with nested or overlapping quantifiers like `(a+)+$`, `(\w+\s?)*$`, `(.*,)*` applied to user input backtrack exponentially in `re`. `re.compile(user_pattern)` lets users supply such patterns. Also: reading `request.data` without a size limit, unbounded `json.loads` nesting, decompression bombs (`zlib.decompress` without `max_length`).

### Python: authorization flaws (CWE-862, CWE-639, CWE-306)
Views that fetch objects by an ID from the URL (`Invoice.query.get(id)`) without checking `invoice.owner_id == current_user.id` (IDOR). Admin endpoints missing `@login_required` / permission decorators, or relying on a `role` value from the request body, a cookie or a JWT that is decoded without verification (`jwt.decode(token, options={"verify_signature": False})`, `algorithms=["none"]`).

### Python: mass assignment (CWE-915)
`for k, v in request.json.items(): setattr(user, k, v)` or `User(**request.json)` lets clients set fields like `is_admin`, `balance`, `owner_id`. Fix: explicit allow-list of updatable fields or a schema (Pydantic/Marshmallow) with only permitted fields.
