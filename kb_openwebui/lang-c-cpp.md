# C and C++ security guide: memory safety, integers, formats and system calls


## C and C++ security guide: memory safety, integers, formats and system calls

- **Language:** C, C++ (system software, network daemons, parsers, embedded, setuid tools)
- **Covers:** CWE-120, CWE-121, CWE-122, CWE-125, CWE-787, CWE-119, CWE-134, CWE-190, CWE-191, CWE-193, CWE-195, CWE-416, CWE-415, CWE-476, CWE-401, CWE-908, CWE-78, CWE-367, CWE-362, CWE-252, CWE-170
- **Look for in code:** `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`, `scanf("%s"`, `memcpy`, `memmove`, `strncpy`, `alloca`, `malloc(n * size)`, `free`, `printf(user)`, `syslog(LOG_*, user)`, `system(`, `popen(`, `access(`, `recv(`, `read(`, `ntohs`, `ntohl`, `argv`, `getenv`

### C/C++: untrusted input sources
`argv[]`, `getenv()` (especially in setuid programs), `stdin` (`fgets`, `scanf`, `read(0, ...)`), files (`fread`, `fgets`), network data (`recv`, `recvfrom`, `read` on sockets, `SSL_read`), length or count fields parsed from packets or file headers (`ntohs`, `ntohl`, `be32toh`, manual byte shifts), IPC/shared memory, and data copied from user space in kernel code (`copy_from_user`). A length field inside attacker data is the most important source: code often trusts it for `memcpy`/`malloc` sizes.

### C/C++: stack buffer overflow (CWE-121, CWE-120, CWE-787)
Writing more bytes into a fixed-size local array than it holds. Classic sinks: `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`, `scanf("%s")` without width, `memcpy(buf, src, len)` with `len` from input, manual copy loops (`while (*src) *dst++ = *src++;`). Overwrites adjacent locals (e.g. an `is_admin` flag next to a `name` buffer in the same struct), saved frame pointer and return address. `strncpy(dst, src, sizeof dst)` does not NUL-terminate when the source is long (CWE-170).

Vulnerable:
```c
void greet(const char *name) {
    char buf[64];
    sprintf(buf, "Hello, %s!", name);   /* name length unchecked */
    puts(buf);
}
```
Fixed:
```c
void greet(const char *name) {
    char buf[64];
    int n = snprintf(buf, sizeof buf, "Hello, %s!", name);
    if (n < 0 || (size_t)n >= sizeof buf) return;   /* reject truncation */
    puts(buf);
}
```

### C/C++: heap overflow and out-of-bounds write (CWE-122, CWE-787)
Heap buffers sized by one quantity and written with another: `buf = malloc(len); memcpy(buf, src, len2);`, `malloc(strlen(s))` without `+ 1` for the terminator (CWE-131), loops with `<=` instead of `<` (CWE-193 off-by-one), writing at `buf[idx]` where `idx` comes from input without `idx < count`, `realloc` growth that is not reflected in the stored capacity. Overflowing heap metadata or adjacent objects (function pointers, vtables) leads to code execution.

### C/C++: out-of-bounds read / over-read (CWE-125, CWE-126)
Reading past the end of a buffer, typically when a length field from the input is trusted: the Heartbleed pattern copies `payload_length` bytes from a record that is actually shorter, echoing adjacent heap memory (keys, passwords) back to the attacker.

Vulnerable:
```c
uint16_t len = ntohs(*(uint16_t *)(pkt + 1));   /* attacker-controlled */
memcpy(reply, pkt + 3, len);                    /* pkt may hold fewer bytes */
```
Fixed:
```c
if (pkt_len < 3 || len > pkt_len - 3 || len > sizeof reply) return -1;
memcpy(reply, pkt + 3, len);
```
Also: `strlen` on non-terminated data, reading `argv[i + 1]` without checking `i + 1 < argc`, negative indexes from signed values (CWE-124/127).

### C/C++: format string vulnerability (CWE-134)
User data passed as the *format* argument: `printf(msg)`, `fprintf(stderr, msg)`, `sprintf(buf, msg)`, `snprintf(buf, n, msg)`, `syslog(LOG_INFO, msg)`, `err(1, msg)`, `warn(msg)`, custom variadic logging wrappers that forward to `vprintf`. `%x`/`%p` leak stack memory, `%s` can crash, `%n` writes to memory. Fix: constant format strings, `printf("%s", msg)`; compile with `-Wformat -Wformat-security`.

### C/C++: integer overflow, underflow and truncation (CWE-190, CWE-191, CWE-195, CWE-197, CWE-680)
Size arithmetic on attacker-influenced values wraps around and produces a small allocation that is then overflowed: `malloc(count * sizeof(struct item))`, `malloc(len + 1)` with `len == SIZE_MAX`, `total = hdr_len + body_len` in 32-bit. Underflow: `len - 4` when `len < 4` on an unsigned type becomes huge. Signedness: an `int len` checked with `if (len > MAX)` passes for negative values and is then converted to a huge `size_t` in `memcpy`. Truncation: storing a `size_t` length in `unsigned short`. Fix: check before computing (`if (count > SIZE_MAX / size)`), use `size_t`, `calloc`, `__builtin_mul_overflow`, reject negative values.

Vulnerable:
```c
uint32_t n = read_u32(in);                 /* number of records */
struct rec *r = malloc(n * sizeof *r);     /* wraps for large n */
for (uint32_t i = 0; i < n; i++) read_rec(in, &r[i]);
```

### C/C++: use after free and double free (CWE-416, CWE-415)
A pointer is used after the memory is freed: the object is freed on an error path but still referenced by a list, callback or cache; `free(p)` followed by later `p->field`; freeing in one branch and again in a cleanup label (double free). In C++: deleting an object still held by another owner, iterator invalidation after `vector::push_back`/`erase`, returning references to temporaries, `std::string_view` / `c_str()` of a destroyed string. Fix: set pointers to `NULL` after `free`, single clear owner, `std::unique_ptr`/`shared_ptr`, avoid raw `new`/`delete`.

### C/C++: NULL dereference, uninitialized memory, leaks (CWE-476, CWE-908, CWE-401)
`malloc`/`fopen`/`strchr`/`getenv` results used without a NULL check; uninitialized stack variables or struct padding copied to users (`copy_to_user`, `send`), leaking pointers/keys; memory not freed on error paths in long-running daemons (DoS).

### C/C++: command injection and dangerous calls (CWE-78, CWE-676, CWE-426)
`system(cmd)` and `popen(cmd)` run `/bin/sh -c`; any input in `cmd` (built with `sprintf`/`strcat`) allows `;`, `|`, `$( )` injection. Prefer `execve` with an argument vector and an absolute path. In setuid programs also beware of `PATH`, `IFS`, `LD_PRELOAD` and relative executable names (CWE-426).

### C/C++: race conditions and TOCTOU (CWE-367, CWE-362, CWE-59)
`access(path, W_OK)` then `open(path)` in a setuid program; `stat` then `open`; creating files in `/tmp` with predictable names (`mktemp`, `tmpnam`) — an attacker swaps in a symlink between check and use. Fix: drop privileges and open directly, use `open(..., O_CREAT | O_EXCL | O_NOFOLLOW)`, `mkstemp`, `fstat` on the opened descriptor. Data races on shared globals between threads or in signal handlers calling non-async-signal-safe functions (CWE-364).

### C/C++: unchecked return values and privilege handling (CWE-252, CWE-273, CWE-269)
`setuid()`/`setgid()` return values ignored (privileges not actually dropped), `read()` returning fewer bytes or -1 treated as success, `snprintf` truncation ignored, `realloc` failure overwriting the original pointer (`p = realloc(p, n)` leaks and later NULL deref).
