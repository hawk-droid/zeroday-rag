# CWE-36: Absolute Path Traversal

- **ID:** CWE-36
- **Abstraction:** Base
- **Languages:** Python
- **Look for in code:** `absolute path from user`
- **Related:** ChildOf CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)

## CWE-36 description
The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize absolute path sequences such as "/abs/path" that can resolve to a location that is outside of that directory.

## CWE-36 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. The attacker may be able to create or overwrite critical files that are used to execute code, such as programs or libraries.
- **Integrity:** Modify Files or Directories. The attacker may be able to overwrite or create critical files, such as programs, libraries, or important data. If the targeted file is used for a security mechanism, then the attacker may be able to …
- **Confidentiality:** Read Files or Directories. The attacker may be able to read the contents of unexpected files and expose sensitive data. If the targeted file is used for a security mechanism, then the attacker may be able to bypass that …
- **Availability:** DoS: Crash, Exit, or Restart. The attacker may be able to overwrite, delete, or corrupt unexpected critical files such as programs, libraries, or important data. This may prevent the product from working at all and in the case of …

## CWE-36 example 1 (Java)
In the example below, the path to a dictionary file is read from a system property and used to initialize a File object.

Vulnerable:
```java
String filename = System.getProperty("com.domain.application.dictionaryFile");
File dictionaryFile = new File(filename);
```

However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object. This allows anyone who can control the system property to determine what file is used. Ideally, the path should be resolved relative to some kind of application or user home directory.

## CWE-36 example 2 (Python)
This script intends to read a user-supplied file from the current directory. The user inputs the relative path to the file and the script uses Python's os.path.join() function to combine the path to the current working directory with the provided path to the specified file. This results in an absolute path to the desired file. If the file does not exist when the script attempts to read it, an …

Vulnerable:
```python
                  import os
                  import sys
                  def main():
                         filename = sys.argv[1]
                         path = os.path.join(os.getcwd(), filename)
                         try:
                                with open(path, 'r') as f:
                                       file_data = f.read()
                     except FileNotFoundError as e:
                                print("Error - file not found")
                  main()
```
Fixed:
```python
                     import os
                     import sys
                     def main():
                           filename = sys.argv[1]
                           path = os.path.normpath(f"{os.getcwd()}{os.sep}{filename}")
           if path.startswith("/home/cwe/documents/"):
         try:
                                       with open(path, 'r') as f:
                                             file_data = f.read()
 except FileNotFoundError as e:
                                       print("Error - file not found")
                     main()
```

However, if the user supplies an absolute path, the os.path.join() function will discard the path to the current working directory and use only the absolute path provided. For example, if the current working directory is /home/user/documents, but the user inputs /etc/passwd, os.path.join() will use only /etc/passwd, as it is considered an absolute … The constructed path string uses os.sep to add the appropriate separation character for the given operating system (e.g. '\' or '/') and the call to os.path.normpath() removes any additional slashes that may have been entered - this may occur particularly when using a Windows path. The path is checked against an expected directory …

## CWE-36 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked.

## CWE-36 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-36 observed examples (real CVEs)
- CVE-2024-0520: Product for managing datasets for AI model training and evaluation allows both relative (CWE-23) and absolute (CWE-36) path traversal to overwrite files via the Content-Disposition header
- CVE-2022-31503: Python package constructs filenames using an unsafe os.path.join call on untrusted input, allowing absolute path traversal because os.path.join resets the pathname to an absolute path that is …
- CVE-2002-1345: Multiple FTP clients write arbitrary files via absolute paths in server responses
- CVE-2001-1269: ZIP file extractor allows full path
- CVE-2002-1818: Path traversal using absolute pathname

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
