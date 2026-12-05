# CWE-73: External Control of File Name or Path

- **ID:** CWE-73
- **Abstraction:** Base
- **Look for in code:** `filename from request`
- **Related:** ChildOf CWE-642 (External Control of Critical State Data); ChildOf CWE-610 (Externally Controlled Reference to a Resource in Another Sphere); CanPrecede CWE-22 (Improper Limitation of a Pathname to a Restricted Directory); CanPrecede CWE-41 (Improper Resolution of Path Equivalence); CanPrecede CWE-98 (Improper Control of Filename for Include/Require Statement in PHP Program); CanPrecede CWE-434 (Unrestricted Upload of File with Dangerous Type)

## CWE-73 description
The product allows user input to control or influence paths or file names that are used in filesystem operations.

## CWE-73 consequences
- **Integrity/Confidentiality:** Read Files or Directories. The application can operate on unexpected files, such as system files or configuration files. Confidentiality is violated when the targeted filename is not directly readable by the attacker.
- **Integrity/Confidentiality/Availability:** Modify Files or Directories; Execute Unauthorized Code or Commands. The application can operate on unexpected files. This may violate integrity if the filename is written to, or if the filename is for a program or other form of executable code.
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (Other). The application can operate on unexpected files. Availability can be violated if the attacker specifies an unexpected file that the application modifies. Availability can also be affected if the …

## CWE-73 example 1 (Java)
The following code uses input from an HTTP request to create a file name. The programmer has not considered the possibility that an attacker could provide a file name such as "../../tomcat/conf/server.xml", which causes the application to delete one of its own configuration files (CWE-22).

Vulnerable:
```java
String rName = request.getParameter("reportName");
File rFile = new File("/usr/local/apfr/reports/" + rName);
...
rFile.delete();
```

## CWE-73 example 2 (Java)
The following code uses input from a configuration file to determine which file to open and echo back to the user. If the program runs with privileges and malicious users can change the configuration file, they can use the program to read any file on the system that ends with the extension .txt.

Vulnerable:
```java
fis = new FileInputStream(cfg.getProperty("sub")+".txt");
amt = fis.read(arr);
out.println(arr);
```

## CWE-73 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Use a built-in path canonicalization function (such as realpath() in C) that produces the canonical version of the pathname, which effectively removes ".." sequences and symbolic links (CWE-23, CWE-59).
- *Architecture and Design:* When the set of filenames is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames, and reject all other inputs. For example, ID 1 could map to "inbox.txt" and ID 2 could map to "profile.txt". Features such as the ESAPI AccessReferenceMap provide this capability.
- *Architecture and Design/Operation:* Run your code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict all access to files within a particular directory. Examples include the Unix chroot jail and AppArmor. In general, managed code may provide some protection. This may not be a feasible …

## CWE-73 detection
- *Automated Static Analysis:* The external control or influence of filenames can often be detected using automated static analysis that models data flow within the product. Automated static analysis might not be able to recognize when proper input validation is being performed, …

## CWE-73 observed examples (real CVEs)
- CVE-2022-45918: Chain: a learning management tool debugger uses external input to locate previous session logs (CWE-73) and does not properly validate the given path (CWE-20), allowing for filesystem path traversal …
- CVE-2008-5748: Chain: external control of values for user's desired language and theme enables path traversal.
- CVE-2008-5764: Chain: external control of user's target language enables remote file inclusion.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
