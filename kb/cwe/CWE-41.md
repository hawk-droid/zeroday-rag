# CWE-41: Improper Resolution of Path Equivalence

- **ID:** CWE-41
- **Abstraction:** Base
- **Look for in code:** `path equivalence`, `trailing dot`, `case-insensitive path`
- **Related:** ChildOf CWE-706 (Use of Incorrectly-Resolved Name or Reference); CanPrecede CWE-863 (Incorrect Authorization); CanPrecede CWE-1390 (Weak Authentication)

## CWE-41 description
The product is vulnerable to file system contents disclosure through path equivalence. Path equivalence involves the use of special characters in file and directory names. The associated manipulations are intended to generate multiple names for the same object.

Path equivalence is usually employed in order to circumvent access controls expressed using an incomplete set of file name or file path representations. This is different from path traversal, wherein the manipulations are performed to generate a name for a different object.

## CWE-41 consequences
- **Confidentiality/Integrity/Access Control:** Read Files or Directories; Modify Files or Directories; Bypass Protection Mechanism. An attacker may be able to traverse the file system to unintended locations and read or overwrite the contents of unexpected files. If the files are used for a security mechanism than an attacker may …

## CWE-41 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked.

## CWE-41 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

## CWE-41 observed examples (real CVEs)
- CVE-2000-1114: Source code disclosure using trailing dot
- CVE-2002-1986: Source code disclosure using trailing dot
- CVE-2004-2213: Source code disclosure using trailing dot (CWE-42) or trailing encoded space "%20" (CWE-46)
- CVE-2005-3293: Source code disclosure using trailing null (CWE-158) or trailing dot (CWE-42).
- CVE-2004-0061: Bypass directory access restrictions using trailing dot in URL

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
