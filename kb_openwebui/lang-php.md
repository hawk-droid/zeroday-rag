# PHP security guide: sources, sinks and vulnerable patterns


## PHP security guide: sources, sinks and vulnerable patterns

- **Language:** PHP (plain PHP, Laravel, Symfony, WordPress plugins)
- **Covers:** CWE-89, CWE-79, CWE-78, CWE-98, CWE-22, CWE-502, CWE-94, CWE-434, CWE-611, CWE-918, CWE-287, CWE-1287, CWE-330, CWE-352
- **Look for in code:** `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER`, `mysqli_query`, `->query(`, `echo`, `include`, `require`, `system(`, `exec(`, `shell_exec(`, `passthru(`, backticks, `unserialize(`, `eval(`, `file_get_contents(`, `fopen(`, `move_uploaded_file`, `extract(`, `==`, `strcmp(`

### PHP: untrusted input sources
`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES` (both `name` and content), `$_SERVER['HTTP_*']`, `$_SERVER['PHP_SELF']`, `$_SERVER['REQUEST_URI']`, `php://input`, `getallheaders()`, framework `$request->input()`. `extract($_GET)` and `parse_str($str)` without a result array create variables from input (variable overwrite). PHP arrays in parameters (`?id[]=1`) change types and break checks (CWE-1287).

### PHP: SQL injection (CWE-89)
`mysqli_query($db, "... WHERE id = $id")`, `$pdo->query("..." . $_GET['q'])`, `mysql_query`, WordPress `$wpdb->query("..." . $x)` without `$wpdb->prepare`, Laravel `DB::raw`, `whereRaw`, `orderByRaw` with input. `addslashes`/`mysqli_real_escape_string` do not protect unquoted numeric contexts (`WHERE id = $id`) or identifiers. Fix: prepared statements (`$stmt = $pdo->prepare("... WHERE id = ?"); $stmt->execute([$id]);`), allow-list identifiers, cast integers.

Vulnerable:
```php
$id = $_GET['id'];
$res = mysqli_query($conn, "SELECT * FROM posts WHERE id = $id");
```

Also vulnerable (escaping is not a defence for identifiers): `real_escape_string` only escapes quote characters, but an `ORDER BY`/column fragment is not inside quotes, so `sort=(CASE WHEN (SELECT ...) THEN id ELSE total END)` injects SQL without any quote:
```php
$sortSql = $mysqli->real_escape_string($_GET["sort"]);
$stmt = $mysqli->prepare("SELECT id, total FROM orders WHERE status = ? ORDER BY $sortSql");
```
Fixed: `$sortSql = in_array($_GET["sort"], ["id", "total", "created_at"], true) ? $_GET["sort"] : "created_at";`

### PHP: cross-site scripting (CWE-79)
`echo $_GET['q']`, `print`, `<?= $name ?>`, `printf` with input, Blade `{!! $x !!}` (unescaped) vs `{{ $x }}` (escaped). `htmlspecialchars($s)` without `ENT_QUOTES` (older PHP) does not escape `'` in single-quoted attributes; values in `href` still allow `javascript:`. `$_SERVER['PHP_SELF']` in a form action is reflected.

### PHP: file inclusion (CWE-98) and path traversal (CWE-22)
`include`, `require`, `include_once`, `require_once` with a path containing input: `include "pages/" . $_GET['page'] . ".php";` allows `../` traversal to local files (LFI), log poisoning, `php://filter` to read source, and with `allow_url_include` remote inclusion (RFI) of attacker code. Appending `.php` does not prevent traversal to other PHP files. File functions `fopen`, `file_get_contents`, `readfile`, `file`, `unlink`, `copy`, `file_put_contents` with user paths are path traversal sinks. Fix: map a page key to a fixed allow-list array; `basename()` plus `realpath()` prefix check.

Vulnerable:
```php
$lang = $_COOKIE['lang'];
include("lang/" . $lang . ".php");
```
Fixed:
```php
$allowed = ['en' => 'lang/en.php', 'tr' => 'lang/tr.php'];
include($allowed[$_COOKIE['lang'] ?? 'en'] ?? 'lang/en.php');
```

### PHP: command injection (CWE-78) and code injection (CWE-94)
Shell sinks: `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, `pcntl_exec`, backtick operator `` `cmd` ``, `mail()` fifth parameter. Use `escapeshellarg()` per argument (not `escapeshellcmd` on the whole string) or avoid the shell. Code sinks: `eval`, `assert($string)` (PHP < 8), `create_function`, `preg_replace` with `/e` (old PHP), `call_user_func($_GET['f'])`, variable functions `$f()`, dynamic `new $class`.

### PHP: unserialize and phar deserialization (CWE-502)
`unserialize($_COOKIE['data'])` instantiates arbitrary classes; magic methods `__wakeup`, `__destruct`, `__toString` in loaded classes form gadget chains (file write, SQL, RCE). `phar://` wrappers passed to file functions (`file_exists`, `is_file`, `fopen`) trigger deserialization of phar metadata (PHP < 8). Fix: `json_decode`, or `unserialize($s, ['allowed_classes' => false])`.

### PHP: unrestricted file upload (CWE-434)
`move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name'])` keeps the client-chosen name and extension: uploading `shell.php` into a web-served directory yields code execution; also `../` in the name. Checking only `$_FILES['f']['type']` (client-supplied MIME) or a blacklist of extensions (`.php5`, `.phtml`, `.phar`, `.htaccess`) is bypassable. Fix: generate random names, allow-list extensions, store outside the web root, verify content.

### PHP: type juggling and authentication bypass (CWE-287, CWE-697, CWE-1287)
Loose comparison `==`: `"0e123" == "0e456"` is true (magic hashes), `0 == "abc"` in PHP < 8, `null == false`. `strcmp($_GET['pw'], $secret) == 0` returns `NULL` (== 0) when an array is passed. `in_array($x, $list)` without strict mode. Fix: `===`, `hash_equals()` for secrets, `password_hash`/`password_verify`.

### PHP: SSRF and XXE (CWE-918, CWE-611)
`file_get_contents($_GET['url'])`, `curl_exec` with `CURLOPT_URL` from input, `fopen` on URLs, `getimagesize($url)`. XML parsing with `simplexml_load_string($xml, ..., LIBXML_NOENT)`, `DOMDocument::loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD)` expands external entities.

### PHP: sessions, CSRF and randomness (CWE-352, CWE-384, CWE-330)
State-changing actions without CSRF tokens; `session_regenerate_id()` not called after login (session fixation); `rand()`, `mt_rand()`, `uniqid()`, `md5(time())` used for tokens or password reset links (use `random_bytes`/`bin2hex`, `random_int`).

### PHP: authorization, IDOR and open redirect (CWE-639, CWE-862, CWE-601)
A session check (`if (!isset($_SESSION['user_id'])) exit;`) proves who the user is, not that the requested record is theirs: `SELECT * FROM invoices WHERE id = ?` with `$_GET['id']` lets any user read any invoice (IDOR). Fix: `WHERE id = ? AND user_id = ?` with `$_SESSION['user_id']`, or load the record and compare the owner. Admin pages need a role check on the server, not only a hidden menu link.
Open redirect: `header("Location: " . $_GET['return'])`; `strpos($url, "/") === 0` still allows `//evil.example`. Fix: accept only paths matching `#^/(?!/)[^\\]*$#` or redirect to a fixed map of targets.
