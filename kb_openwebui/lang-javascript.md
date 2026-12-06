# JavaScript / Node.js security guide: sources, sinks and vulnerable patterns


## JavaScript / Node.js security guide: sources, sinks and vulnerable patterns

- **Language:** JavaScript, TypeScript (Node.js, Express, browser front-end)
- **Covers:** CWE-1321, CWE-79, CWE-78, CWE-94, CWE-89, CWE-943, CWE-22, CWE-918, CWE-502, CWE-1333, CWE-915, CWE-346, CWE-601, CWE-347, CWE-330
- **Look for in code:** `req.query`, `req.params`, `req.body`, `req.headers`, `req.cookies`, `location.hash`, `postMessage`, `__proto__`, `merge(`, `Object.assign`, `innerHTML`, `dangerouslySetInnerHTML`, `eval(`, `new Function(`, `child_process`, `exec(`, `execSync`, `fs.readFile`, `path.join`, `res.sendFile`, `fetch(`, `axios`, `new RegExp(`, `jwt.decode`, `Math.random`

### JavaScript: untrusted input sources
Server: Express `req.query`, `req.params`, `req.body` (JSON can contain nested objects, arrays and keys like `__proto__`), `req.headers`, `req.cookies`, uploaded files, WebSocket messages. Browser: `location.href/hash/search`, `document.referrer`, `document.cookie`, `window.name`, `postMessage` event data, `localStorage`, URL parameters. Because JSON bodies are parsed into objects, a value expected to be a string may be an object or array (`{"$ne": null}`, `["a","b"]`), which changes comparisons and query semantics.

### JavaScript: prototype pollution (CWE-1321)
A recursive merge, deep clone, `extend`, or set-by-path (`set(obj, "a.b.c", v)`) function copies attacker-controlled keys onto objects. With the key `__proto__` (or `constructor` → `prototype`) the write lands on `Object.prototype`, so every object in the process inherits attacker properties: authorization flags (`isAdmin`), template options leading to RCE, `shell` options for `child_process`, or crashes (DoS). Iterating with `for (const key in source)` includes inherited and `__proto__` keys parsed by `JSON.parse`. Vulnerable library versions: lodash `merge`/`set`/`defaultsDeep` (old), jQuery `$.extend(true, ...)` (old), many small merge utilities.

Vulnerable:
```javascript
function merge(dst, src) {
  for (const k in src) {
    if (typeof src[k] === "object") merge(dst[k] = dst[k] || {}, src[k]);
    else dst[k] = src[k];
  }
}
merge({}, JSON.parse(req.body));   // {"__proto__": {"isAdmin": true}}
```
Fixed:
```javascript
const BLOCKED = new Set(["__proto__", "constructor", "prototype"]);
for (const k of Object.keys(src)) {
  if (BLOCKED.has(k)) continue;
  ...
}
// or use Object.create(null) / Map for dictionaries, Object.freeze(Object.prototype)
```

### JavaScript: DOM and server-side XSS (CWE-79)
Browser sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()`, `.append(htmlString)`, `$(userString)`, React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrustHtml`, `setAttribute("href", user)` with `javascript:` URLs, `eval`/`setTimeout(string)`. Server: `res.send("<p>" + req.query.q + "</p>")`, template engines with unescaped output (`<%- %>` in EJS, `{{{ }}}` in Handlebars, `!{}` in Pug).

### JavaScript: command injection (CWE-78) and code injection (CWE-94)
`child_process.exec(cmd)`, `execSync(cmd)`, and `spawn(cmd, {shell: true})` run a shell: input in `cmd` allows `;`, `&&`, `|`, `$( )`. `execFile`/`spawn` with an argument array and no shell are safe from metacharacters. Code injection: `eval(req.body.expr)`, `new Function(user)`, `vm.runInNewContext(user)` (the `vm` module is not a security sandbox), `setTimeout(userString)`, server-side template compilation of user strings (`ejs.render(user)`, `pug.compile(user)`).

Vulnerable:
```javascript
app.get("/convert", (req, res) => {
  exec(`convert ${req.query.file} out.png`, (e, out) => res.send(out));
});
```

### JavaScript: server-side template injection (CWE-1336, CWE-94)
Template engines compile their template text into JavaScript, so a template that *contains* user input lets the attacker write template code: `<%= process.mainModule.require('child_process').execSync('id') %>` in EJS, `{{#with}}`/constructor tricks in Handlebars, `#{}` in Pug, `${}` in lodash `_.template`. This is remote code execution on the server, not just XSS. Sinks: `ejs.render(str)`, `ejs.compile(str)`, `Handlebars.compile(str)`, `pug.render(str)` / `pug.compile(str)`, `_.template(str)`, `nunjucks.renderString(str)`, `doT.template(str)`, when `str` was built from request data (concatenation, `.replace()`, template literals). Data passed as the *variables* object (`ejs.render(fixedTemplate, {name: req.body.name})`) is safe; only the template text matters. Fix: keep templates as fixed files or constants and pass user data only as variables; never splice input into template source.

Vulnerable:
```javascript
const tpl = LAYOUT.replace("{{MSG}}", req.body.message);   // user text becomes template code
res.send(ejs.render(tpl, { user }));
```
Fixed: `res.send(ejs.render(LAYOUT_WITH_MSG_VAR, { user, message: req.body.message }))` with `<%= message %>` in the layout.

### JavaScript: SQL and NoSQL injection (CWE-89, CWE-943)
SQL: template literals in queries (`db.query(\`SELECT * FROM u WHERE id = ${id}\`)`), `sequelize.query` with concatenation, `knex.raw`. Use placeholders (`db.query("... WHERE id = ?", [id])`). NoSQL: passing `req.body` fields straight into MongoDB queries, e.g. `User.findOne({user: req.body.user, pass: req.body.pass})` where `pass` is `{"$ne": null}` bypasses login; `$where` with JavaScript strings; `$regex` from input. Fix: cast to strings (`String(x)`), schema validation, `mongo-sanitize`.

### JavaScript: path traversal (CWE-22)
`fs.readFile(path.join(__dirname, "uploads", req.query.name))`, `res.sendFile(req.params.file, {root})` misuse, `fs.createReadStream`, `express.static` on sensitive directories, archive extraction (`adm-zip`, `tar`) with `../` entries. `path.join` normalizes `..` but does not confine the result. Fix: `const p = path.resolve(base, name); if (!p.startsWith(base + path.sep)) reject;`.

### JavaScript: SSRF and open redirect (CWE-918, CWE-601)
`fetch(req.query.url)`, `axios.get(req.body.webhook)`, `http.get(url)`, `request(url)`, headless browsers rendering user URLs, image proxies. `res.redirect(req.query.next)` without validating the target host.

Vulnerable (a scheme check is not an SSRF defence; the URL is stored and fetched later by the server):
```js
if (!/^https?:\/\//.test(url)) return res.status(400).end();   // http://169.254.169.254/ still passes
await store.saveWebhook({ url });
// later, in another route:
const r = await fetch(hook.url, { method: "POST", body: JSON.stringify(event) });
```
Fixed: parse with `new URL()`, resolve the host with `dns.lookup` and reject loopback, private (10/8, 172.16/12, 192.168/16), link-local (169.254/16) and IPv6 local addresses before every request; disable redirects or re-check each hop; prefer an allow-list of destination hosts.

### JavaScript: unsafe deserialization (CWE-502)
`node-serialize` `unserialize()` executes functions marked with `_$$ND_FUNC$$_` (IIFE payloads), `serialize-javascript` output passed to `eval`, `funcster`, YAML `js-yaml` `load` with dangerous schemas in old versions.

### JavaScript: ReDoS (CWE-1333)
Regexes with nested quantifiers (`/^(\w+\s?)*$/`, `/(a|aa)+$/`, `/^(.*?,){n}/`) on request data block the single Node.js event loop, stopping the whole server. `new RegExp(req.query.pattern)` lets users supply catastrophic patterns. Fix: linear-time engines (`re2`), length limits, rewrite patterns.

### JavaScript: auth, JWT and origin checks (CWE-347, CWE-346, CWE-862, CWE-915)
`jwt.decode(token)` (no verification) used for authorization instead of `jwt.verify` with a fixed algorithm list; accepting `alg: none` or HS256 with a public key. `window.addEventListener("message", e => ...)` without checking `e.origin`. CORS that reflects any `Origin` with `Access-Control-Allow-Credentials: true`. Mass assignment: `User.update(req.body)` / `Object.assign(user, req.body)` lets clients set `role` or `isAdmin`. Missing auth middleware on admin routes.

### JavaScript: weak randomness and secrets (CWE-330, CWE-798)
`Math.random()` for tokens, IDs, password reset codes (use `crypto.randomBytes`, `crypto.randomUUID`); secrets and API keys hard-coded in front-end bundles or server code.
