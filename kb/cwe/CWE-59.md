# CWE-59: Improper Link Resolution Before File Access (Link Following)

- **ID:** CWE-59
- **Abstraction:** Base
- **Languages:** C
- **Also known as:** insecure temporary file, Zip Slip, Link Following
- **Look for in code:** `open( without O_NOFOLLOW`, `symlink`, `lstat`, `symlink following`, `/tmp`
- **Related:** ChildOf CWE-706 (Use of Incorrectly-Resolved Name or Reference)

## CWE-59 description
The product attempts to access a file based on the filename, but it does not properly prevent that filename from identifying a link or shortcut that resolves to an unintended resource.

## CWE-59 consequences
- **Confidentiality/Integrity/Access Control:** Read Files or Directories; Modify Files or Directories; Bypass Protection Mechanism. An attacker may be able to traverse the file system to unintended locations and read or overwrite the contents of unexpected files. If the files are used for a security mechanism then an attacker may …
- **Other:** Execute Unauthorized Code or Commands. Windows simple shortcuts, sometimes referred to as soft links, can be exploited remotely since a ".LNK" file can be uploaded like a normal file. This can enable remote execution.

## CWE-59 mitigations
- *Architecture and Design:* Follow the principle of least privilege when assigning access rights to entities in a software system. Denying access to a file can prevent an attacker from replacing that file with a link to a sensitive file. Ensure good compartmentalization in the system to provide protected areas that can be trusted.

## CWE-59 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

## CWE-59 observed examples (real CVEs)
- CVE-1999-1386: Some versions of Perl follow symbolic links when running with the -e option, which allows local users to overwrite arbitrary files via a symlink attack.
- CVE-2000-1178: Text editor follows symbolic links when creating a rescue copy during an abnormal exit, which allows local users to overwrite the files of other users.
- CVE-2004-0217: Antivirus update allows local users to create or append to arbitrary files via a symlink attack on a logfile.
- CVE-2003-0517: Symlink attack allows local users to overwrite files.
- CVE-2004-0689: Window manager does not properly handle when certain symbolic links point to "stale" locations, which could allow local users to create or truncate arbitrary files.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
