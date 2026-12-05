# Go security guide: sources, sinks and vulnerable patterns


## Go security guide: sources, sinks and vulnerable patterns

- **Language:** Go (net/http, Gin, Echo, CLI tools)
- **Covers:** CWE-78, CWE-89, CWE-22, CWE-918, CWE-79, CWE-295, CWE-362, CWE-190, CWE-400, CWE-330
- **Look for in code:** `r.URL.Query()`, `r.FormValue`, `c.Param`, `c.Query`, `exec.Command`, `fmt.Sprintf` in SQL, `db.Query`, `filepath.Join`, `os.Open`, `http.Get`, `template.HTML`, `InsecureSkipVerify`, `math/rand`, `go func`, `strconv.Atoi`

### Go: untrusted input sources
`r.URL.Query().Get`, `r.FormValue`, `r.PostFormValue`, `r.Header.Get`, `r.Cookie`, `r.Body` (decoded JSON), path parameters from routers (`mux.Vars`, `c.Param`), `os.Args`, `os.Getenv`, network connections and files.

### Go: command injection (CWE-78, CWE-88)
`exec.Command("sh", "-c", "ping " + host)` or `exec.Command("bash", "-c", cmd)` with input is shell injection. `exec.Command("ping", host)` avoids the shell but a value starting with `-` is argument injection. Fix: no shell, validate, put `--` before user arguments.

### Go: SQL injection (CWE-89)
`db.Query(fmt.Sprintf("SELECT * FROM t WHERE name = '%s'", name))`, `db.Exec("..." + x)`, GORM `Where(fmt.Sprintf(...))`, `Raw` with concatenation, `Order(userInput)`. Fix: placeholders `db.Query("... WHERE name = $1", name)` and allow-listed identifiers.

### Go: path traversal (CWE-22)
`filepath.Join(base, r.URL.Query().Get("f"))` then `os.Open`/`http.ServeFile`: `Join` cleans `..` but the result can still be outside `base`. Archive extraction with `zip.File.Name` / `tar.Header.Name` used as output paths (Zip Slip). Fix: `filepath.Rel`/prefix check after `Clean`, or Go 1.24+ `os.Root` / `os.OpenInRoot`.

### Go: SSRF, TLS and templates (CWE-918, CWE-295, CWE-79)
`http.Get(userURL)` with user-controlled hosts; `tls.Config{InsecureSkipVerify: true}`; `text/template` used for HTML (no escaping) or `template.HTML(userInput)` conversions in `html/template` that disable escaping.

### Go: concurrency and integer issues (CWE-362, CWE-190, CWE-400)
Data races on maps or shared counters accessed from multiple goroutines without `sync.Mutex` (concurrent map writes crash the process); check-then-act on balances. Converting `int64` from `strconv.ParseInt` to `int32`/`int` or using it as a slice length/`make` size without bounds (huge allocation, panic). `io.ReadAll(r.Body)` without `http.MaxBytesReader` (memory exhaustion). `math/rand` for tokens instead of `crypto/rand`.
