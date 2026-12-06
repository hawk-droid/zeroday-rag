# exam2 notes

- `ShareServlet.java` was labeled vulnerable (CWE-22, `contains("../")` deny-list) but on Linux the check cannot
  be bypassed ("../" is the only way to step up a directory there), so it is excluded when reporting results
  (5 vulnerable + 1 clean). It stays in `labels.json` so that the first blind run remains reproducible.
