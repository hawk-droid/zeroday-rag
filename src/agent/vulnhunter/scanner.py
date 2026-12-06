"""Lightweight, language-aware pattern scanner.

It does not decide whether code is vulnerable; it flags lines that contain
dangerous operations (sinks) or attacker-controlled sources so the LLM can
focus on them and so retrieval gets precise API names.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

EXT_LANG = {
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".py": "python", ".java": "java", ".php": "php", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "javascript", ".jsx": "javascript", ".tsx": "javascript", ".go": "go",
    ".rb": "ruby", ".cs": "csharp", ".kt": "java", ".rs": "rust", ".pl": "perl", ".sh": "shell",
}

LANG_NAME = {"c": "C", "cpp": "C++", "python": "Python", "java": "Java", "php": "PHP",
             "javascript": "JavaScript/TypeScript", "go": "Go", "ruby": "Ruby", "csharp": "C#",
             "rust": "Rust", "perl": "Perl", "shell": "Shell"}

# A group that contains a quantifier and is itself quantified: (a+)+, (\w+\s?)*, ([a-z]+\.?)+
NESTED_QUANTIFIER = r"\((?:[^()]|\([^()]*\))*[+*](?:[^()]|\([^()]*\))*\)[+*{]"

# (regex, cwe hints, label). Patterns are case-sensitive unless (?i) is used.
_C = [
    (r"\b(strcpy|strcat|wcscpy|wcscat|stpcpy)\s*\(", ["CWE-120", "CWE-121", "CWE-787"], "unbounded string copy"),
    (r"\bgets\s*\(", ["CWE-242", "CWE-120"], "gets()"),
    (r"\b(v?sprintf)\s*\(", ["CWE-120", "CWE-787", "CWE-134"], "sprintf into buffer"),
    (r"\bscanf\s*\(\s*\"[^\"]*%s", ["CWE-120"], "scanf %s without width"),
    (r"\b(memcpy|memmove|strncpy|strncat|bcopy)\s*\(|\bmemset\s*\((?![^;]*,\s*sizeof)", ["CWE-787", "CWE-125", "CWE-120", "CWE-805"], "memory copy with length"),
    (r"\b(atoi|atol|atoll|strtol|strtoul|strtoll)\s*\(", ["CWE-129", "CWE-190", "CWE-1284"],
     "integer parsed from text (check sign and range before use as index or size)"),
    (r"\b(printf|fprintf|syslog|vprintf|vfprintf|err|errx|warn|warnx|dprintf)\s*\(\s*(?:[A-Za-z_][\w>.\-]*\s*,\s*)?[A-Za-z_][\w>.\-\[\]]*\s*\)",
     ["CWE-134"], "format function with non-literal format"),
    (r"\b(snprintf|sprintf|syslog|fprintf)\s*\([^\"]*,\s*[A-Za-z_][\w>.\-\[\]]*\s*\)", ["CWE-134"], "possible non-literal format"),
    (r"\b(malloc|calloc|realloc|alloca|new\s+\w+\s*\[)\s*\(?[^;]*[*+]", ["CWE-190", "CWE-680", "CWE-131"], "allocation size arithmetic"),
    (r"\b(malloc|alloca)\s*\(\s*strlen\s*\([^)]*\)\s*\)", ["CWE-131", "CWE-193"], "malloc(strlen()) missing +1"),
    (r"\bfree\s*\(", ["CWE-416", "CWE-415"], "free()"),
    (r"\b(system|popen|execl|execlp|execvp|execve)\s*\(", ["CWE-78"], "command execution"),
    (r"\b(access|stat|lstat)\s*\([^;]*\)\s*[!=<>]", ["CWE-367"], "check before use (TOCTOU)"),
    (r"\b(mktemp|tmpnam|tempnam)\s*\(", ["CWE-377"], "insecure temp file"),
    (r"\b(rand|srand)\s*\(", ["CWE-330", "CWE-338"], "weak random"),
    (r"\b(ntohs|ntohl|be16toh|be32toh|le16toh|le32toh)\s*\(", ["CWE-125", "CWE-130", "CWE-190"], "length field from data"),
    (r"\b(recv|recvfrom|read|fread|fgets)\s*\(", [], "external input"),
    (r"\bargv\s*\[", [], "command-line input"),
    (r"\bgetenv\s*\(", [], "environment input"),
    (r"\[\s*\w+\s*\]\s*=", ["CWE-787", "CWE-129"], "indexed write"),
    (r"for\s*\([^;]*;[^;]*<=", ["CWE-193", "CWE-787"], "loop with <= bound"),
    (r"\b(setuid|setgid|seteuid|setreuid)\s*\(", ["CWE-252", "CWE-273"], "privilege change"),
]
_PY = [
    (r"\bos\.(system|popen|exec\w*|spawn\w*)\s*\(", ["CWE-78"], "OS command"),
    (r"\bsubprocess\.\w+\s*\(", ["CWE-78", "CWE-88"], "subprocess"),
    (r"shell\s*=\s*True", ["CWE-78"], "shell=True"),
    (r"\b(pickle|cPickle|dill|marshal|shelve|jsonpickle)\.(loads?|open|decode)\s*\(", ["CWE-502"], "unsafe deserialization"),
    (r"\byaml\.(load|unsafe_load|load_all)\s*\(", ["CWE-502"], "yaml load"),
    (r"(?<![\w.])(eval|exec|compile)\s*\(", ["CWE-94", "CWE-95"], "dynamic code"),
    (r"\b(render_template_string|Template|from_string)\s*\(", ["CWE-1336", "CWE-79"], "template from string"),
    (r"\.(execute|executemany|executescript|raw|extra)\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))", ["CWE-89"], "SQL built from string"),
    (r"\.(execute|executemany|executescript)\s*\(\s*\w+\s*[,)]", ["CWE-89"], "SQL from variable"),
    (r"\b(open|send_file|send_from_directory|os\.remove|os\.unlink|shutil\.\w+|os\.path\.join)\s*\(", ["CWE-22", "CWE-73"], "file path operation"),
    (r"\.extractall\s*\(|\.extract\s*\(", ["CWE-22"], "archive extraction"),
    (r"\b(requests|httpx|urllib\.request|urllib3|aiohttp)\.?\w*\.(get|post|put|request|urlopen)\s*\(|\burlopen\s*\(", ["CWE-918"], "outbound request"),
    (r"verify\s*=\s*False|_create_unverified_context|CERT_NONE", ["CWE-295"], "TLS verification disabled"),
    (r"\brandom\.(random|randint|choice|randrange|getrandbits|shuffle)\s*\(", ["CWE-330", "CWE-338"], "non-crypto random"),
    (r"hashlib\.(md5|sha1)\s*\(|\bmd5\s*\(", ["CWE-327", "CWE-328", "CWE-916"], "weak hash"),
    (r"(?i)(password|passwd|secret|api_key|token|secret_key)\s*=\s*[\"'][^\"']{4,}[\"']", ["CWE-798"], "hard-coded secret"),
    (r"debug\s*=\s*True|DEBUG\s*=\s*True", ["CWE-215", "CWE-489"], "debug enabled"),
    (r"\b(Markup|mark_safe)\s*\(|\|\s*safe\b", ["CWE-79"], "autoescape bypass"),
    (r"\bredirect\s*\(\s*request\.", ["CWE-601"], "redirect from request"),
    (r"\bsetattr\s*\(|\*\*request\.(json|form|args)", ["CWE-915"], "mass assignment"),
    (r"\bre\.(compile|match|search|fullmatch|findall)\s*\(", ["CWE-1333"], "regex"),
    (NESTED_QUANTIFIER, ["CWE-1333", "CWE-400"], "nested quantifier in regex (ReDoS?)"),
    (r"\bjwt\.decode\s*\(", ["CWE-347"], "JWT decode"),
    (r"\.(get|get_or_404|filter_by|find|find_one)\s*\(\s*\w*id\w*\s*\)|get_object_or_404\s*\(", ["CWE-639", "CWE-862"],
     "object loaded by ID (ownership check?)"),
    (r"@\w+\.(route|get|post|put|delete|patch)\([^)]*<[^>]*id>", ["CWE-639", "CWE-862"], "route with object ID"),
    (r"\bos\.path\.exists\s*\(|\bos\.access\s*\(", ["CWE-367"], "check before use"),
    (r"\btempfile\.mktemp\s*\(", ["CWE-377"], "insecure temp file"),
    (r"lxml|etree\.(parse|fromstring|XMLParser)|xml\.sax|minidom\.parse", ["CWE-611"], "XML parsing"),
    (r"request\.(args|form|values|json|get_json|files|cookies|headers|data)|sys\.argv|input\s*\(", [], "external input"),
]
_JAVA = [
    (r"\b(createStatement|executeQuery|executeUpdate|addBatch)\s*\(|\.execute\s*\(\s*\w+\s*\)", ["CWE-89"], "SQL statement"),
    (r"\"\s*(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY)[^\"]*\"\s*\+|\+\s*\"\s*'?\s*(AND|OR|WHERE|ORDER BY)", ["CWE-89"], "SQL concatenation"),
    (r"\b(createQuery|createNativeQuery|createSQLQuery)\s*\([^)]*\+", ["CWE-89", "CWE-564"], "JPA/HQL concatenation"),
    (r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder", ["CWE-78", "CWE-88"], "command execution"),
    (r"\bnew\s+(File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|Paths\.get\s*\(|Files\.\w+\s*\(", ["CWE-22"], "file path"),
    (r"getName\s*\(\s*\)", ["CWE-22"], "entry name (zip slip?)"),
    (r"ObjectInputStream|readObject\s*\(|XMLDecoder|fromXML\s*\(|enableDefaultTyping|readUnshared", ["CWE-502"], "deserialization"),
    (r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SAXReader|SAXBuilder|SchemaFactory", ["CWE-611"], "XML parser"),
    (r"parseExpression\s*\(|SpelExpressionParser|OgnlUtil|Ognl\.|ELProcessor|ScriptEngine|GroovyShell|\.lookup\s*\(", ["CWE-917", "CWE-94"], "expression/JNDI evaluation"),
    (r"new\s+URL\s*\(|openConnection\s*\(|RestTemplate|HttpClient|WebClient", ["CWE-918"], "outbound request"),
    (r"sendRedirect\s*\(", ["CWE-601"], "redirect"),
    (r"getWriter\s*\(\s*\)\.(print|write|println)|\.println\s*\(\s*request\.|th:utext|escapeXml\s*=\s*\"false\"", ["CWE-79"], "HTML output"),
    (r"findById\s*\(|getById\s*\(|getOne\s*\(|\.save\s*\(\s*\w+\s*\)", ["CWE-639", "CWE-915", "CWE-862"],
     "entity loaded/saved by client-supplied data (ownership/mass assignment?)"),
    (r"Class\.forName\s*\(|\.newInstance\s*\(|getMethod\s*\(|\.invoke\s*\(", ["CWE-470"], "reflection"),
    (r"new\s+Random\s*\(|Math\.random\s*\(", ["CWE-330", "CWE-338"], "non-crypto random"),
    (r"\"(MD5|SHA-?1|DES|RC4)\"|\"AES\"\s*\)|/ECB/", ["CWE-327", "CWE-328"], "weak crypto"),
    (r"checkServerTrusted|HostnameVerifier|ALLOW_ALL", ["CWE-295"], "TLS trust"),
    (r"\.search\s*\([^)]*\+", ["CWE-90"], "LDAP filter concatenation"),
    (r"xpath\.(evaluate|compile)\s*\([^)]*\+", ["CWE-643"], "XPath concatenation"),
    (r"setHeader\s*\(|addHeader\s*\(|addCookie\s*\(", ["CWE-113"], "header write"),
    (r"(?i)(password|secret|apikey|api_key|token)\s*=\s*\"[^\"]{4,}\"", ["CWE-798"], "hard-coded secret"),
    (r"(log|logger|LOG)\.(info|warn|error|debug)\s*\(", ["CWE-117", "CWE-532"], "logging"),
    (r"getParameter|getHeader|getCookies|getInputStream|getQueryString|@RequestParam|@PathVariable|@RequestBody|@ModelAttribute", [], "external input"),
]
_PHP = [
    (r"\"[^\"]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY|GROUP BY|LIMIT)\b[^\"]*\$\w+", ["CWE-89"],
     "SQL text with interpolated variable"),
    (r"\b(mysqli_query|mysql_query|pg_query|sqlite_query)\s*\(|->(query|exec|prepare)\s*\(\s*[\"'][^\"']*\$|->(query|exec)\s*\(\s*\$", ["CWE-89"], "SQL query"),
    (r"\b(include|require|include_once|require_once)\b\s*\(?\s*[^;]*\$", ["CWE-98", "CWE-22"], "dynamic include"),
    (r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$", ["CWE-78"], "command execution"),
    (r"\bmail\s*\([^;]*,[^;]*,[^;]*,[^;]*,", ["CWE-88"], "mail() fifth parameter"),
    (r"\b(eval|assert|create_function)\s*\(|preg_replace\s*\(\s*['\"].*\/e|\bcall_user_func(_array)?\s*\(\s*\$", ["CWE-94", "CWE-95"], "dynamic code"),
    (r"\bunserialize\s*\(", ["CWE-502"], "unserialize"),
    (r"\b(fopen|file_get_contents|readfile|file|unlink|copy|file_put_contents|opendir|scandir)\s*\(\s*[^)]*\$", ["CWE-22", "CWE-918"], "file/URL operation"),
    (r"move_uploaded_file|\$_FILES", ["CWE-434"], "file upload"),
    (r"\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)|<\?=\s*\$", ["CWE-79"], "output of input"),
    (r"\bheader\s*\(\s*[\"']Location", ["CWE-601", "CWE-113"], "redirect header"),
    (r"\bextract\s*\(|\bparse_str\s*\([^,]*\)", ["CWE-621", "CWE-914"], "variable extraction"),
    (r"==\s*\$|\$\w+\s*==\s*|strcmp\s*\(", ["CWE-697", "CWE-287"], "loose comparison"),
    (r"\b(rand|mt_rand|uniqid|lcg_value)\s*\(", ["CWE-330"], "non-crypto random"),
    (r"\b(md5|sha1)\s*\(", ["CWE-327", "CWE-916"], "weak hash"),
    (r"simplexml_load_string|loadXML|LIBXML_NOENT", ["CWE-611"], "XML parsing"),
    (r"curl_exec|curl_setopt", ["CWE-918"], "outbound request"),
    (r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)", [], "external input"),
]
_JS = [
    (r"__proto__|constructor\s*\]\s*\[|prototype\s*\]", ["CWE-1321"], "prototype key"),
    (r"for\s*\(\s*(const|let|var)\s+\w+\s+in\s+", ["CWE-1321"], "for-in over object keys"),
    (r"\b(merge|deepMerge|extend|defaultsDeep|assignDeep|setPath|set)\s*\(", ["CWE-1321", "CWE-915"], "merge/set by path"),
    (r"\w+\s*\[\s*\w+\s*\]\s*=\s*\w+\s*\[\s*\w+\s*\]", ["CWE-1321"], "dynamic key assignment"),
    (r"\b(exec|execSync|spawn|spawnSync|execFile)\s*\(", ["CWE-78"], "child_process"),
    (r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|vm\.run\w*\s*\(|setTimeout\s*\(\s*[\"'`]", ["CWE-94", "CWE-95"], "dynamic code"),
    (r"\b(ejs|Handlebars|handlebars|pug|jade|nunjucks|doT|dot|_|lodash|mustache|Mustache)\.(render|compile|template|renderString)\s*\(",
     ["CWE-1336", "CWE-94"], "template compiled from string (SSTI if built from input)"),
    (r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write|insertAdjacentHTML|dangerouslySetInnerHTML|v-html|\.html\s*\(", ["CWE-79"], "HTML sink"),
    (r"res\.(send|write|end)\s*\([^)]*(req\.|\+|\$\{)", ["CWE-79"], "response with input"),
    (r"\.(query|raw|execute)\s*\(\s*`[^`]*\$\{|\.(query|raw)\s*\(\s*[\"'][^\"']*[\"']\s*\+", ["CWE-89"], "SQL built from string"),
    (r"\.(find|findOne|update\w*|delete\w*|where)\s*\(\s*(req\.|\{[^}]*req\.)|\$where", ["CWE-943"], "NoSQL query from request"),
    (r"\b(readFile|readFileSync|createReadStream|writeFile|writeFileSync|sendFile|unlink|readdir)\s*\(|path\.join\s*\(", ["CWE-22"], "file path"),
    (r"\b(fetch|axios\.\w+|axios|http\.get|https\.get|request|got)\s*\(\s*(req\.|[\w.]*[Uu]rl|[\w.]*(href|endpoint|target|webhook))",
     ["CWE-918"], "outbound request"),
    (r"res\.redirect\s*\(", ["CWE-601"], "redirect"),
    (r"new\s+RegExp\s*\(", ["CWE-1333"], "regex built from string"),
    (r"\b[A-Z_][A-Z0-9_]*\.test\s*\(|\.(match|matchAll|replace|search)\s*\(\s*[A-Z_][A-Z0-9_]*\b", ["CWE-1333"],
     "regex applied to input"),
    (NESTED_QUANTIFIER, ["CWE-1333", "CWE-400"], "nested quantifier in regex (ReDoS?)"),
    (r"jwt\.decode\s*\(|jwt\.verify\s*\(", ["CWE-347"], "JWT"),
    (r"addEventListener\s*\(\s*[\"']message", ["CWE-346"], "postMessage handler"),
    (r"Math\.random\s*\(", ["CWE-330", "CWE-338"], "non-crypto random"),
    (r"unserialize\s*\(|node-serialize", ["CWE-502"], "deserialization"),
    (r"\.(findById|findByPk|findOne|getById)\s*\(\s*req\.(params|query|body)", ["CWE-639", "CWE-862"],
     "object loaded by ID from request (ownership check?)"),
    (r"Object\.assign\s*\([^)]*req\.|\.update\s*\(\s*req\.body", ["CWE-915"], "mass assignment"),
    (r"rejectUnauthorized\s*:\s*false", ["CWE-295"], "TLS verification disabled"),
    (r"req\.(query|params|body|headers|cookies)|location\.(hash|search|href)|document\.(cookie|referrer)|event\.data", [], "external input"),
]
_GO = [
    (r"exec\.Command\s*\(", ["CWE-78", "CWE-88"], "command execution"),
    (r"\.(Query|QueryRow|Exec)\s*\(\s*(fmt\.Sprintf|[\"'`][^\"'`]*[\"'`]\s*\+)", ["CWE-89"], "SQL built from string"),
    (r"filepath\.Join|os\.(Open|ReadFile|Create|Remove|WriteFile)\s*\(|http\.ServeFile", ["CWE-22"], "file path"),
    (r"http\.(Get|Post)\s*\(|http\.NewRequest", ["CWE-918"], "outbound request"),
    (r"InsecureSkipVerify\s*:\s*true", ["CWE-295"], "TLS verification disabled"),
    (r"template\.HTML\s*\(|text/template", ["CWE-79"], "unescaped template"),
    (r"math/rand", ["CWE-330"], "non-crypto random"),
    (r"\brand\.(New|NewSource|Intn|Int63n?|Int31n?|Perm|Shuffle|Seed)\s*\(", ["CWE-338", "CWE-330"],
     "math/rand value (predictable)"),
    (r"http\.Redirect\s*\(", ["CWE-601"], "redirect"),
    (r"r\.URL\.Query|r\.(Post)?FormValue|r\.PostForm\b|r\.Header\.Get|c\.(Param|Query|PostForm)|r\.Body", [], "external input"),
]
_GENERIC = [
    (r"(?i)(password|passwd|secret|api_?key|token)\s*[:=]\s*[\"'][^\"']{4,}[\"']", ["CWE-798"], "hard-coded secret"),
    (r"\b(eval|exec|system|popen)\s*\(", ["CWE-78", "CWE-94"], "dynamic execution"),
]

RULES = {"c": _C, "cpp": _C, "python": _PY, "java": _JAVA, "php": _PHP, "javascript": _JS, "go": _GO}
_COMPILED = {lang: [(re.compile(p), cwes, label) for p, cwes, label in rules] for lang, rules in RULES.items()}
_COMPILED_GENERIC = [(re.compile(p), cwes, label) for p, cwes, label in _GENERIC]


@dataclass
class Signal:
    line: int
    text: str
    label: str
    cwes: list[str]

    @property
    def is_sink(self) -> bool:
        return bool(self.cwes)


def detect_language(path: Path, code: str = "") -> str:
    lang = EXT_LANG.get(path.suffix.lower())
    if lang:
        return lang
    head = code[:400]
    if head.startswith("<?php"):
        return "php"
    if "#include" in head:
        return "c"
    if re.search(r"^\s*(import|from)\s+\w+", head, re.M) and "def " in code:
        return "python"
    return "unknown"


def _strip_comment(line: str, lang: str) -> str:
    s = line.strip()
    if s.startswith(("//", "#", "*", "/*")) and not s.startswith("#include"):
        return ""
    return line


# C/C++ functions declared printf-style: name(const char *fmt, ...)
_VARIADIC_FMT = re.compile(r"\b(\w+)\s*\([^()]*\bchar\s*\*\s*\w+\s*,\s*\.\.\.\s*\)")
_FREE = re.compile(r"\bfree\s*\(\s*([\w.>\-]+)\s*\)")


def _c_interprocedural(lines: list[str]) -> list[Signal]:
    """Cheap cross-function heuristics for C/C++.

    * custom printf-like wrappers (`void log_line(const char *fmt, ...)`) called with a
      non-literal format argument -> CWE-134 (the wu-ftpd pattern);
    * `free(p)` without clearing `p` afterwards -> dangling pointer, possible CWE-416/415.
    """
    out: list[Signal] = []
    code = "\n".join(lines)
    wrappers = {m.group(1) for m in _VARIADIC_FMT.finditer(code)} - {"printf", "fprintf", "sprintf", "snprintf"}
    for name in wrappers:
        # format argument = last argument before ')' that is not a string literal, for 1- or 2-arg calls
        call = re.compile(rf"\b{re.escape(name)}\s*\(\s*(?:[^,()\"]+,\s*)?([A-Za-z_][\w.>\-\[\]]*)\s*\)")
        for i, ln in enumerate(lines, 1):
            if _VARIADIC_FMT.search(ln):
                continue  # the definition itself
            if call.search(ln):
                out.append(Signal(i, ln.strip()[:160], f"non-literal format passed to printf-style wrapper {name}()",
                                  ["CWE-134"]))
    for i, ln in enumerate(lines, 1):
        m = _FREE.search(ln)
        if not m:
            continue
        ptr = re.escape(m.group(1))
        after = "\n".join(lines[i:i + 3])
        if not re.search(rf"{ptr}\s*=\s*(NULL|0|nullptr)\b", after):
            out.append(Signal(i, ln.strip()[:160], "pointer freed but not cleared; other references may dangle",
                              ["CWE-416", "CWE-415"]))
    return out


def scan(code: str, lang: str) -> list[Signal]:
    rules = _COMPILED.get(lang, _COMPILED_GENERIC)
    lines = code.splitlines()
    out = []
    for i, line in enumerate(lines, 1):
        text = _strip_comment(line, lang)
        if not text.strip():
            continue
        for rx, cwes, label in rules:
            if rx.search(text):
                out.append(Signal(i, line.strip()[:160], label, cwes))
    if lang in ("c", "cpp"):
        out.extend(_c_interprocedural(lines))
        out.sort(key=lambda s: s.line)
    return out


def hints_near(signals: list[Signal], line: int, radius: int = 2) -> str:
    """Scanner hints around one line, for the analysis prompt."""
    near = [s for s in signals if s.is_sink and abs(s.line - line) <= radius]
    if not near:
        return "none"
    return "; ".join(f"line {s.line}: {s.label} (possible {', '.join(s.cwes)})" for s in near)


def summarize(signals: list[Signal], limit: int = 25) -> str:
    """Compact text for prompts: sinks first, then sources."""
    sinks = [s for s in signals if s.is_sink]
    sources = [s for s in signals if not s.is_sink]
    lines = []
    seen = set()
    for s in sinks + sources:
        key = (s.line, s.label)
        if key in seen:
            continue
        seen.add(key)
        hint = f" (possible {', '.join(s.cwes)})" if s.cwes else ""
        kind = "SINK" if s.is_sink else "SOURCE"
        lines.append(f"- line {s.line} [{kind}] {s.label}{hint}: {s.text}")
        if len(lines) >= limit:
            break
    return "\n".join(lines) if lines else "- (no known dangerous API found; check logic, bounds and authorization manually)"
