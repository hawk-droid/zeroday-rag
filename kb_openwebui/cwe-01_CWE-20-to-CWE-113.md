# CWE weakness cards CWE-20 to CWE-113


## CWE-20: Improper Input Validation

- **ID:** CWE-20
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go
- **Look for in code:** `missing input validation`, `request parameter used directly`
- **Related:** ChildOf CWE-707 (Improper Neutralization); PeerOf CWE-345 (Insufficient Verification of Data Authenticity); CanPrecede CWE-22 (Improper Limitation of a Pathname to a Restricted Directory); CanPrecede CWE-41 (Improper Resolution of Path Equivalence); CanPrecede CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component); CanPrecede CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-20 description
The product receives input or data, but it does not validate or incorrectly validates that the input has the properties that are required to process the data safely and correctly.

### CWE-20 consequences
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). An attacker could provide unexpected values and cause a program crash or arbitrary control of resource allocation, leading to excessive consumption of resources such as memory and CPU.
- **Confidentiality:** Read Memory; Read Files or Directories. An attacker could read confidential data if they are able to control resource references.
- **Integrity/Confidentiality/Availability:** Modify Memory; Execute Unauthorized Code or Commands. An attacker could use malicious input to modify data or possibly alter control flow in unexpected ways, including arbitrary command execution.

### CWE-20 example 1 (Java)
This example demonstrates a shopping interaction in which the user is free to specify the quantity of items to be purchased and a total is calculated.

Vulnerable:
```java
...
public static final double price = 20.00;
int quantity = currentUser.getAttribute("quantity");
double total = price * quantity;
chargeUser(total);
...
```

The user has no control over the price variable, however the code does not prevent a negative value from being specified for quantity. If an attacker were to provide a negative value, then the user would have their account credited instead of debited.

### CWE-20 example 2 (C)
This example asks the user for a height and width of an m X n game board with a maximum dimension of 100 squares.

Vulnerable:
```c
...
#define MAX_DIM 100
...
/* board dimensions */
int m,n, error;
board_square_t *board;
printf("Please specify the board height: \n");
error = scanf("%d", &m);
if ( EOF == error ){
    die("No integer passed: Die evil hacker!\n");
}
printf("Please specify the board width: \n");
error = scanf("%d", &n);
if ( EOF == error ){
    die("No integer passed: Die evil hacker!\n");
}
if ( m > MAX_DIM || n > MAX_DIM ) {
    die("Value too large: Die evil hacker!\n");
}
board = (board_square_t*) malloc( m * n * sizeof(board_square_t));
...
```

While this code checks to make sure the user cannot specify large, positive integers and consume too much memory, it does not check for negative values supplied by the user. As a result, an attacker can perform a resource consumption (CWE-400) attack against this program by specifying two, large negative values that will not overflow, resulting in …

### CWE-20 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* When your application combines data from multiple sources, perform the validation after the sources have been combined. The individual data elements may pass the validation step but violate the intended restrictions after they have been combined.
- *Implementation:* Be especially careful to validate all input when invoking code that crosses language boundaries, such as from an interpreted language to native code. This could create an unexpected interaction between the language boundaries. Ensure that you are not violating any of the expectations of the language with which you are interfacing. For example, …
- *Implementation:* Directly convert your input type into the expected data type, such as using a conversion function that translates a string into a number. After converting to the expected data type, ensure that the input's values fall within the expected range of allowable values and that multi-field consistencies are maintained.

### CWE-20 detection
- *Automated Static Analysis:* Some instances of improper input validation can be detected using automated static analysis. A static analysis tool might allow the user to specify which application-specific methods or functions perform input validation; the tool might also have …
- *Manual Static Analysis:* When custom input validation is required, such as when enforcing business rules, manual analysis is necessary to ensure that the validation is properly implemented.

### CWE-20 observed examples (real CVEs)
- CVE-2024-37032: Large language model (LLM) management tool does not validate the format of a digest value (CWE-1287) from a private, untrusted model registry, enabling relative path traversal (CWE-23), a.k.a. …
- CVE-2022-45918: Chain: a learning management tool debugger uses external input to locate previous session logs (CWE-73) and does not properly validate the given path (CWE-20), allowing for filesystem path traversal …
- CVE-2021-30860: Chain: improper input validation (CWE-20) leads to integer overflow (CWE-190) in mobile OS, as exploited in the wild per CISA KEV.
- CVE-2021-30663: Chain: improper input validation (CWE-20) leads to integer overflow (CWE-190) in mobile OS, as exploited in the wild per CISA KEV.
- CVE-2021-22205: Chain: backslash followed by a newline can bypass a validation step (CWE-20), leading to eval injection (CWE-95), as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-22: Improper Limitation of a Pathname to a Restricted Directory (Path traversal)

- **ID:** CWE-22
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, Go, Java, JavaScript, PHP, Python
- **Also known as:** Path traversal, Directory traversal, Path transversal
- **Look for in code:** `open(`, `os.path.join(`, `send_file(`, `send_from_directory`, `shutil.copy`, `zipfile.extractall`, `tarfile.extractall`, `new File(`, `Paths.get(`, `FileInputStream(`, `Files.readAllBytes`, `ZipEntry.getName`, `fopen(`, `file_get_contents(`, `readfile(`, `include`, `unlink(`, `fs.readFile(`, `path.join(`, `res.sendFile(`, `fs.createReadStream`, `realpath`, `filepath.Join(`, `os.Open(`, `../`, `..\`
- **Related:** ChildOf CWE-706 (Use of Incorrectly-Resolved Name or Reference); CanPrecede CWE-668 (Exposure of Resource to Wrong Sphere)

### CWE-22 description
The product uses external input to construct a pathname that is intended to identify a file or directory that is located underneath a restricted parent directory, but the product does not properly neutralize special elements within the pathname that can cause the pathname to resolve to a location that is outside of the restricted directory.

Many file operations are intended to take place within a restricted directory. By using special elements such as ".." and "/" separators, attackers can escape outside of the restricted location to access files or directories that are elsewhere on the system. One of the most common special elements is the "../" sequence, which in most modern operating systems is interpreted as the parent directory of the current location. This is referred to as relative path traversal. Path traversal also covers the use of absolute pathnames such as "/usr/local/bin" to access unexpected files. This is referred to as absolute path traversal.

### CWE-22 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. The attacker may be able to create or overwrite critical files that are used to execute code, such as programs or libraries.
- **Integrity:** Modify Files or Directories. The attacker may be able to overwrite or create critical files, such as programs, libraries, or important data. If the targeted file is used for a security mechanism, then the attacker may be able to …
- **Confidentiality:** Read Files or Directories. The attacker may be able to read the contents of unexpected files and expose sensitive data. If the targeted file is used for a security mechanism, then the attacker may be able to bypass that …
- **Availability:** DoS: Crash, Exit, or Restart. The attacker may be able to overwrite, delete, or corrupt unexpected critical files such as programs, libraries, or important data. This may prevent the product from working at all and in the case of …

### CWE-22 example 1 (Perl)
The following code could be for a social networking application in which each user's profile information is stored in a separate file. All files are stored in a single directory.

Vulnerable:
```perl
my $dataPath = "/users/cwe/profiles";
my $username = param("user");
my $profilePath = $dataPath . "/" . $username;
open(my $fh, "<", $profilePath) || ExitError("profile read error: $profilePath");
print "<ul>\n";
while (<$fh>) {
    print "<li>$_</li>\n";
}
print "</ul>\n";
```

### CWE-22 example 2 (Java)
In the example below, the path to a dictionary file is read from a system property and used to initialize a File object.

Vulnerable:
```java
String filename = System.getProperty("com.domain.application.dictionaryFile");
File dictionaryFile = new File(filename);
```

However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object. This allows anyone who can control the system property to determine what file is used. Ideally, the path should be resolved relative to some kind of application or user home directory.

### CWE-22 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked. Use a …
- *Implementation:* Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. …
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …

### CWE-22 detection
- *Automated Static Analysis:* Automated techniques can find areas where path traversal weaknesses exist. However, tuning or customization may be required to remove or de-prioritize path-traversal problems that are only exploitable by the product's administrator - or other …
- *Manual Static Analysis:* Manual white box techniques may be able to provide sufficient code coverage and reduction of false positives if all file access operations can be assessed within limited time constraints.

### CWE-22 observed examples (real CVEs)
- CVE-2024-37032: Large language model (LLM) management tool does not validate the format of a digest value (CWE-1287) from a private, untrusted model registry, enabling relative path traversal (CWE-23), a.k.a. …
- CVE-2024-4315: Chain: API for text generation using Large Language Models (LLMs) does not include the "\" Windows folder separator in its denylist (CWE-184) when attempting to prevent Local File Inclusion via path …
- CVE-2024-0520: Product for managing datasets for AI model training and evaluation allows both relative (CWE-23) and absolute (CWE-36) path traversal to overwrite files via the Content-Disposition header
- CVE-2022-45918: Chain: a learning management tool debugger uses external input to locate previous session logs (CWE-73) and does not properly validate the given path (CWE-20), allowing for filesystem path traversal …
- CVE-2019-20916: Python package manager does not correctly restrict the filename specified in a Content-Disposition header, allowing arbitrary file read using path traversal sequences such as "../"

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-23: Relative Path Traversal

- **ID:** CWE-23
- **Abstraction:** Base
- **Also known as:** Zip Slip
- **Look for in code:** `../ sequence`, `relative path traversal`
- **Related:** ChildOf CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)

### CWE-23 description
The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize sequences such as ".." that can resolve to a location that is outside of that directory.

### CWE-23 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. The attacker may be able to create or overwrite critical files that are used to execute code, such as programs or libraries.
- **Integrity:** Modify Files or Directories. The attacker may be able to overwrite or create critical files, such as programs, libraries, or important data. If the targeted file is used for a security mechanism, then the attacker may be able to …
- **Confidentiality:** Read Files or Directories. The attacker may be able to read the contents of unexpected files and expose sensitive data by traversing the file system to access files or directories that are outside of the restricted directory. …
- **Availability:** DoS: Crash, Exit, or Restart. The attacker may be able to overwrite, delete, or corrupt unexpected critical files such as programs, libraries, or important data. This may prevent the product from working at all and in the case of …

### CWE-23 example 1 (Other)
The following URLs are vulnerable to this attack:

Vulnerable:
```
http://example.com/get-files.jsp?file=report.pdf
http://example.com/get-page.php?home=aaa.html
http://example.com/some-page.asp?page=index.html
```

### CWE-23 example 2 (Perl)
The following code could be for a social networking application in which each user's profile information is stored in a separate file. All files are stored in a single directory.

Vulnerable:
```perl
my $dataPath = "/users/cwe/profiles";
my $username = param("user");
my $profilePath = $dataPath . "/" . $username;
open(my $fh, "<", $profilePath) || ExitError("profile read error: $profilePath");
print "<ul>\n";
while (<$fh>) {
    print "<li>$_</li>\n";
}
print "</ul>\n";
```

### CWE-23 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked. Use a …

### CWE-23 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-23 observed examples (real CVEs)
- CVE-2024-37032: Large language model (LLM) management tool does not validate the format of a digest value (CWE-1287) from a private, untrusted model registry, enabling relative path traversal (CWE-23), a.k.a. …
- CVE-2024-0520: Product for managing datasets for AI model training and evaluation allows both relative (CWE-23) and absolute (CWE-36) path traversal to overwrite files via the Content-Disposition header
- CVE-2022-45918: Chain: a learning management tool debugger uses external input to locate previous session logs (CWE-73) and does not properly validate the given path (CWE-20), allowing for filesystem path traversal …
- CVE-2019-20916: Python package manager does not correctly restrict the filename specified in a Content-Disposition header, allowing arbitrary file read using path traversal sequences such as "../"
- CVE-2022-24877: directory traversal in Go-based Kubernetes operator app allows accessing data from the controller's pod file system via ../ sequences in a yaml file

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-36: Absolute Path Traversal

- **ID:** CWE-36
- **Abstraction:** Base
- **Languages:** Python
- **Look for in code:** `absolute path from user`
- **Related:** ChildOf CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)

### CWE-36 description
The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize absolute path sequences such as "/abs/path" that can resolve to a location that is outside of that directory.

### CWE-36 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. The attacker may be able to create or overwrite critical files that are used to execute code, such as programs or libraries.
- **Integrity:** Modify Files or Directories. The attacker may be able to overwrite or create critical files, such as programs, libraries, or important data. If the targeted file is used for a security mechanism, then the attacker may be able to …
- **Confidentiality:** Read Files or Directories. The attacker may be able to read the contents of unexpected files and expose sensitive data. If the targeted file is used for a security mechanism, then the attacker may be able to bypass that …
- **Availability:** DoS: Crash, Exit, or Restart. The attacker may be able to overwrite, delete, or corrupt unexpected critical files such as programs, libraries, or important data. This may prevent the product from working at all and in the case of …

### CWE-36 example 1 (Java)
In the example below, the path to a dictionary file is read from a system property and used to initialize a File object.

Vulnerable:
```java
String filename = System.getProperty("com.domain.application.dictionaryFile");
File dictionaryFile = new File(filename);
```

However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object. This allows anyone who can control the system property to determine what file is used. Ideally, the path should be resolved relative to some kind of application or user home directory.

### CWE-36 example 2 (Python)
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

### CWE-36 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked.

### CWE-36 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-36 observed examples (real CVEs)
- CVE-2024-0520: Product for managing datasets for AI model training and evaluation allows both relative (CWE-23) and absolute (CWE-36) path traversal to overwrite files via the Content-Disposition header
- CVE-2022-31503: Python package constructs filenames using an unsafe os.path.join call on untrusted input, allowing absolute path traversal because os.path.join resets the pathname to an absolute path that is …
- CVE-2002-1345: Multiple FTP clients write arbitrary files via absolute paths in server responses
- CVE-2001-1269: ZIP file extractor allows full path
- CVE-2002-1818: Path traversal using absolute pathname

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-41: Improper Resolution of Path Equivalence

- **ID:** CWE-41
- **Abstraction:** Base
- **Look for in code:** `path equivalence`, `trailing dot`, `case-insensitive path`
- **Related:** ChildOf CWE-706 (Use of Incorrectly-Resolved Name or Reference); CanPrecede CWE-863 (Incorrect Authorization); CanPrecede CWE-1390 (Weak Authentication)

### CWE-41 description
The product is vulnerable to file system contents disclosure through path equivalence. Path equivalence involves the use of special characters in file and directory names. The associated manipulations are intended to generate multiple names for the same object.

Path equivalence is usually employed in order to circumvent access controls expressed using an incomplete set of file name or file path representations. This is different from path traversal, wherein the manipulations are performed to generate a name for a different object.

### CWE-41 consequences
- **Confidentiality/Integrity/Access Control:** Read Files or Directories; Modify Files or Directories; Bypass Protection Mechanism. An attacker may be able to traverse the file system to unintended locations and read or overwrite the contents of unexpected files. If the files are used for a security mechanism than an attacker may …

### CWE-41 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked.

### CWE-41 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-41 observed examples (real CVEs)
- CVE-2000-1114: Source code disclosure using trailing dot
- CVE-2002-1986: Source code disclosure using trailing dot
- CVE-2004-2213: Source code disclosure using trailing dot (CWE-42) or trailing encoded space "%20" (CWE-46)
- CVE-2005-3293: Source code disclosure using trailing null (CWE-158) or trailing dot (CWE-42).
- CVE-2004-0061: Bypass directory access restrictions using trailing dot in URL

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-59: Improper Link Resolution Before File Access (Link Following)

- **ID:** CWE-59
- **Abstraction:** Base
- **Languages:** C
- **Also known as:** insecure temporary file, Zip Slip, Link Following
- **Look for in code:** `open( without O_NOFOLLOW`, `symlink`, `lstat`, `symlink following`, `/tmp`
- **Related:** ChildOf CWE-706 (Use of Incorrectly-Resolved Name or Reference)

### CWE-59 description
The product attempts to access a file based on the filename, but it does not properly prevent that filename from identifying a link or shortcut that resolves to an unintended resource.

### CWE-59 consequences
- **Confidentiality/Integrity/Access Control:** Read Files or Directories; Modify Files or Directories; Bypass Protection Mechanism. An attacker may be able to traverse the file system to unintended locations and read or overwrite the contents of unexpected files. If the files are used for a security mechanism then an attacker may …
- **Other:** Execute Unauthorized Code or Commands. Windows simple shortcuts, sometimes referred to as soft links, can be exploited remotely since a ".LNK" file can be uploaded like a normal file. This can enable remote execution.

### CWE-59 mitigations
- *Architecture and Design:* Follow the principle of least privilege when assigning access rights to entities in a software system. Denying access to a file can prevent an attacker from replacing that file with a link to a sensitive file. Ensure good compartmentalization in the system to provide protected areas that can be trusted.

### CWE-59 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-59 observed examples (real CVEs)
- CVE-1999-1386: Some versions of Perl follow symbolic links when running with the -e option, which allows local users to overwrite arbitrary files via a symlink attack.
- CVE-2000-1178: Text editor follows symbolic links when creating a rescue copy during an abnormal exit, which allows local users to overwrite the files of other users.
- CVE-2004-0217: Antivirus update allows local users to create or append to arbitrary files via a symlink attack on a logfile.
- CVE-2003-0517: Symlink attack allows local users to overwrite files.
- CVE-2004-0689: Window manager does not properly handle when certain symbolic links point to "stale" locations, which could allow local users to create or truncate arbitrary files.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-73: External Control of File Name or Path

- **ID:** CWE-73
- **Abstraction:** Base
- **Look for in code:** `filename from request`
- **Related:** ChildOf CWE-642 (External Control of Critical State Data); ChildOf CWE-610 (Externally Controlled Reference to a Resource in Another Sphere); CanPrecede CWE-22 (Improper Limitation of a Pathname to a Restricted Directory); CanPrecede CWE-41 (Improper Resolution of Path Equivalence); CanPrecede CWE-98 (Improper Control of Filename for Include/Require Statement in PHP Program); CanPrecede CWE-434 (Unrestricted Upload of File with Dangerous Type)

### CWE-73 description
The product allows user input to control or influence paths or file names that are used in filesystem operations.

### CWE-73 consequences
- **Integrity/Confidentiality:** Read Files or Directories. The application can operate on unexpected files, such as system files or configuration files. Confidentiality is violated when the targeted filename is not directly readable by the attacker.
- **Integrity/Confidentiality/Availability:** Modify Files or Directories; Execute Unauthorized Code or Commands. The application can operate on unexpected files. This may violate integrity if the filename is written to, or if the filename is for a program or other form of executable code.
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (Other). The application can operate on unexpected files. Availability can be violated if the attacker specifies an unexpected file that the application modifies. Availability can also be affected if the …

### CWE-73 example 1 (Java)
The following code uses input from an HTTP request to create a file name. The programmer has not considered the possibility that an attacker could provide a file name such as "../../tomcat/conf/server.xml", which causes the application to delete one of its own configuration files (CWE-22).

Vulnerable:
```java
String rName = request.getParameter("reportName");
File rFile = new File("/usr/local/apfr/reports/" + rName);
...
rFile.delete();
```

### CWE-73 example 2 (Java)
The following code uses input from a configuration file to determine which file to open and echo back to the user. If the program runs with privileges and malicious users can change the configuration file, they can use the program to read any file on the system that ends with the extension .txt.

Vulnerable:
```java
fis = new FileInputStream(cfg.getProperty("sub")+".txt");
amt = fis.read(arr);
out.println(arr);
```

### CWE-73 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Use a built-in path canonicalization function (such as realpath() in C) that produces the canonical version of the pathname, which effectively removes ".." sequences and symbolic links (CWE-23, CWE-59).
- *Architecture and Design:* When the set of filenames is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames, and reject all other inputs. For example, ID 1 could map to "inbox.txt" and ID 2 could map to "profile.txt". Features such as the ESAPI AccessReferenceMap provide this capability.
- *Architecture and Design/Operation:* Run your code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict all access to files within a particular directory. Examples include the Unix chroot jail and AppArmor. In general, managed code may provide some protection. This may not be a feasible …

### CWE-73 detection
- *Automated Static Analysis:* The external control or influence of filenames can often be detected using automated static analysis that models data flow within the product. Automated static analysis might not be able to recognize when proper input validation is being performed, …

### CWE-73 observed examples (real CVEs)
- CVE-2022-45918: Chain: a learning management tool debugger uses external input to locate previous session logs (CWE-73) and does not properly validate the given path (CWE-20), allowing for filesystem path traversal …
- CVE-2008-5748: Chain: external control of values for user's desired language and theme enables path traversal.
- CVE-2008-5764: Chain: external control of user's target language enables remote file inclusion.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component (Injection)

- **ID:** CWE-74
- **Abstraction:** Class
- **Also known as:** Injection
- **Look for in code:** `string concatenation into interpreter`
- **Related:** ChildOf CWE-707 (Improper Neutralization)

### CWE-74 description
The product constructs all or part of a command, data structure, or record using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify how it is parsed or interpreted when it is sent to a downstream component.

### CWE-74 consequences
- **Confidentiality:** Read Application Data. Many injection attacks involve the disclosure of important information -- in terms of both data sensitivity and usefulness in further exploitation.
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Other:** Alter Execution Logic. Injection attacks are characterized by the ability to significantly change the flow of a given process, and in some cases, to the execution of arbitrary code.
- **Integrity/Other:** Other. Data injection attacks lead to loss of data integrity in nearly all cases as the control-plane data injected is always incidental to data recall or writing.

### CWE-74 example 1 (PHP)
This example code intends to take the name of a user and list the contents of that user's home directory. It is subject to the first variant of OS command injection.

Vulnerable:
```php
$userName = $_POST["user"];
$command = 'ls -l /home/' . $userName;
system($command);
```

Since the semi-colon is a command separator in Unix, the OS would first execute the ls command, then the rm command, deleting the entire file system.

### CWE-74 example 2 (Java)
The following code segment reads the name of the author of a weblog entry, author, from an HTTP request and sets it in a cookie header of an HTTP response.

Vulnerable:
```java
String author = request.getParameter(AUTHOR_PARAM);
...
Cookie cookie = new Cookie("author", author);
cookie.setMaxAge(cookieExpiration);
response.addCookie(cookie);
```

However, because the value of the cookie is composed of unvalidated user input, the response will only maintain this form if the value submitted for AUTHOR_PARAM does not contain any CR and LF characters. If an attacker submits a malicious string, such as

### CWE-74 mitigations
- *Implementation:* Utilize an appropriate mix of allowlist and denylist parsing to filter control-plane syntax from all input.

### CWE-74 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-74 observed examples (real CVEs)
- CVE-2024-5184: ML-based email analysis product uses an API service that allows a malicious user to inject a direct prompt and take over the service logic, forcing it to leak the standard hard-coded system prompts …
- CVE-2022-36069: Python-based dependency management tool avoids OS command injection when generating Git commands but allows injection of optional arguments with input beginning with a dash (CWE-88), potentially …
- CVE-1999-0067: Canonical example of OS command injection. CGI program does not neutralize "|" metacharacter when invoking a phonebook program.
- CVE-2022-1509: injection of sed script syntax ("sed injection")
- CVE-2020-9054: Chain: improper input validation (CWE-20) in username parameter, leading to OS command injection (CWE-78), as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-77: Improper Neutralization of Special Elements used in a Command (Command Injection)

- **ID:** CWE-77
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** PHP, Python
- **Also known as:** Command injection
- **Look for in code:** `command string built from input`, `os.system`, `os.popen`, `exec`, `system`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)

### CWE-77 description
The product constructs all or part of a command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended command when it is sent to a downstream component.

Many protocols and products have their own custom command language. While OS or shell command strings are frequently discovered and targeted, developers may not realize that these other command languages might also be vulnerable to attacks.

### CWE-77 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. If a malicious user injects a character (such as a semi-colon) that delimits the end of one command and the beginning of another, it may be possible to then insert an entirely new and unrelated …

### CWE-77 example 1 (Python)
Consider a "CWE Differentiator" application that uses an LLM generative AI based "chatbot" to explain the difference between two weaknesses. As input, it accepts two CWE IDs, constructs a prompt string, sends the prompt to the chatbot, and prints the results. The prompt string effectively acts as a command to the chatbot component. Assume that invokeChatbot() calls the chatbot and returns the …

Vulnerable:
```python
   prompt = "Explain the difference between {} and {}".format(arg1, arg2)
   result = invokeChatbot(prompt)
   resultHTML = encodeForHTML(result)
   print resultHTML
```
Fixed:
```python
   cweRegex = re.compile("^CWE-\d+$")
   match1 = cweRegex.search(arg1)
   match2 = cweRegex.search(arg2)
   if match1 is None or match2 is None:
     # throw exception, generate error, etc.
   prompt = "Explain the difference between {} and {}".format(arg1, arg2)
   ...
```

### CWE-77 example 2 (Perl)
Consider the following program. It intends to perform an "ls -l" on an input filename. The validate_name() subroutine performs validation on the input to make sure that only alphanumeric and "-" characters are allowed, which avoids path traversal (CWE-22) and OS command injection (CWE-78) weaknesses. Only filenames like "abc" or "d-e-f" are intended to be allowed.

Vulnerable:
```perl
      my $arg = GetArgument("filename");
      do_listing($arg);
      sub do_listing {
    my($fname) = @_;
    if (! validate_name($fname)) {
          print "Error: name is not well-formed!\n";
          return;
}
    # build command
    my $cmd = "/bin/ls -l $fname";
    system($cmd);
      }
      sub validate_name {
    my($name) = @_;
    if ($name =~ /^[\w\-]+$/) {
          return(1);
}
    else {
          return(0);
}
      }
```
Fixed:
```perl
      if ($name =~ /^\w[\w\-]+$/) ...
```

However, validate_name() allows filenames that begin with a "-". An adversary could supply a filename like "-aR", producing the "ls -l -aR" command (CWE-88), thereby getting a full recursive listing of the entire directory and all of its sub-directories. There are a couple possible mitigations for this weakness. One would be to refactor the code …

### CWE-77 mitigations
- *Implementation:* If possible, ensure that all external commands called from the program are statically created.
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* If at all possible, use library calls rather than external processes to recreate the desired functionality.

### CWE-77 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-77 observed examples (real CVEs)
- CVE-2026-27806: Device management product allows injection of Tcl/expect commands
- CVE-2022-1509: injection of sed script syntax ("sed injection")
- CVE-2024-5184: ML-based email analysis product uses an API service that allows a malicious user to inject a direct prompt and take over the service logic, forcing it to leak the standard hard-coded system prompts …
- CVE-2020-11698: anti-spam product allows injection of SNMP commands into configuration file
- CVE-2019-12921: image program allows injection of commands in "Magick Vector Graphics (MVG)" language.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-78: Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)

- **ID:** CWE-78
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, Go, Java, JavaScript, PHP, Python
- **Also known as:** Shell injection, Shell metacharacters, OS Command Injection
- **Look for in code:** `system(`, `popen(`, `execl`, `execlp`, `execvp`, `os.system`, `os.popen`, `subprocess.call(..., shell=True)`, `subprocess.run(..., shell=True)`, `subprocess.Popen(..., shell=True)`, `check_output(..., shell=True)`, `commands.getoutput`, `Runtime.getRuntime().exec`, `ProcessBuilder("sh", "-c"`, `exec(`, `shell_exec(`, `passthru(`, `proc_open(`, `backticks ``, `child_process.exec`, `execSync`, `spawn(..., {shell: true})`, `exec.Command("sh", "-c"`
- **Related:** ChildOf CWE-77 (Improper Neutralization of Special Elements used in a Command)

### CWE-78 description
The product constructs all or part of an OS command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command before it is sent to a downstream component.

### CWE-78 consequences
- **Confidentiality/Integrity/Availability/Non-Repudiation:** Execute Unauthorized Code or Commands; DoS: Crash, Exit, or Restart; Read Files or Directories; Modify Files or Directories; Read Application Data; Modify Application Data; Hide Activities. Attackers could execute unauthorized operating system commands, which could then be used to disable the product, or read and modify data for which the attacker does not have permissions to access …

### CWE-78 example 1 (PHP)
This example code intends to take the name of a user and list the contents of that user's home directory. It is subject to the first variant of OS command injection.

Vulnerable:
```php
$userName = $_POST["user"];
$command = 'ls -l /home/' . $userName;
system($command);
```

Since the semi-colon is a command separator in Unix, the OS would first execute the ls command, then the rm command, deleting the entire file system.

### CWE-78 example 2 (C)
The following simple program accepts a filename as a command line argument and displays the contents of the file back to the user. The program is installed setuid root because it is intended for use as a learning tool to allow system administrators in-training to inspect privileged system files without giving them the ability to modify them or damage the system.

Vulnerable:
```c
int main(int argc, char** argv) {
    char cmd[CMD_MAX] = "/usr/bin/cat ";
    strcat(cmd, argv[1]);
    system(cmd);
}
```

Because the program runs with root privileges, the call to system() also executes with root privileges. If a user specifies a standard filename, the call works as expected. However, if an attacker passes a string of the form ";rm -rf /", then the call to system() fails to execute cat due to a lack of arguments and then plows on to recursively … Note that if argv[1] is a very long argument, then this issue might also be subject to a buffer overflow (CWE-120).

### CWE-78 mitigations
- *Implementation:* While it is risky to use dynamically-generated query strings, code, or commands that mix control and data together, sometimes it may be unavoidable. Properly quote arguments and escape any special characters within those arguments. The most conservative approach is to escape or filter all characters that do not pass an extremely strict allowlist …
- *Implementation:* If the program to be executed allows arguments to be specified within an input file or from standard input, then consider using that mode to pass arguments instead of the command line.
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. …

### CWE-78 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis might not be able to recognize …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the product using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The product's operation may …

### CWE-78 observed examples (real CVEs)
- CVE-2024-53899: Virtual environment builder does not correctly quote "magic" template strings, allowing OS command injection using a directory whose name contains shell metacharacters
- CVE-2025-44844: file upload functionality in wireless access point allows OS command injection via shell metacharacters through the file name in a Content-Disposition header
- CVE-2024-6091: Chain: AI agent platform does not restrict pathnames containing internal "/./" sequences (CWE-55), leading to an incomplete denylist (CWE-184) that does not prevent OS command injection (CWE-78)
- CVE-2024-41316: Lua application in network device allows OS command injection into os.execute()
- CVE-2024-44335: Chain: filter only checks for some shell-injection characters (CWE-184), enabling OS command injection (CWE-78)

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)

- **ID:** CWE-79
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go, Java, JavaScript, PHP, Python
- **Also known as:** Cross-site Scripting, XSS, HTML Injection, Reflected XSS / Non-Persistent XSS / Type 1 XSS, Stored XSS / Persistent XSS / Type 2 XSS, DOM-Based XSS / Type 0 XSS, CSS
- **Look for in code:** `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `res.send(req.query`, `v-html`, `$().html(`, `render_template_string`, `Markup(`, `|safe`, `mark_safe`, `autoescape false`, `make_response(f"`, `echo $_GET`, `echo $_POST`, `print $_REQUEST`, `<?= $`, `response.getWriter().write(request.getParameter`, `out.println(request.getParameter`, `th:utext`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component); CanPrecede CWE-494 (Download of Code Without Integrity Check); PeerOf CWE-352 (Cross-Site Request Forgery)

### CWE-79 description
The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.

### CWE-79 consequences
- **Access Control/Confidentiality:** Bypass Protection Mechanism; Read Application Data. The most common attack performed with cross-site scripting involves the disclosure of private information stored in user cookies, such as session information. Typically, a malicious user will craft a …
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. In some circumstances it may be possible to run arbitrary code on a victim's computer when cross-site scripting is combined with other flaws, for example, "drive-by hacking."
- **Confidentiality/Integrity/Availability/Access Control:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism; Read Application Data. The consequence of an XSS attack is the same regardless of whether it is stored or reflected. The difference is in how the payload arrives at the server. XSS can cause a variety of problems for the …

### CWE-79 example 1 (PHP)
The following code displays a welcome message on a web page based on the HTTP GET username parameter (covers a Reflected XSS (Type 1) scenario).

Vulnerable:
```php
$username = $_GET['username'];
echo '<div class="header"> Welcome, ' . $username . '</div>';
```

Because the parameter can be arbitrary, the url of the page could be modified so $username contains scripting syntax, such as This results in a harmless alert dialog popping up. Initially this might not appear to be much of a vulnerability. After all, why would someone enter a URL that causes malicious code to run on their own computer? The real danger is that an attacker will create the malicious URL, then use e-mail or social engineering tricks to lure victims into …

### CWE-79 example 2 (ASP.NET, JSP)
The following code displays a Reflected XSS (Type 1) scenario.

Vulnerable:
```jsp
<% String eid = request.getParameter("eid"); %>
...
Employee ID: <%= eid %>
```
Vulnerable:
```aspx
<%
protected System.Web.UI.WebControls.TextBox Login;
protected System.Web.UI.WebControls.Label EmployeeID;
...
EmployeeID.Text = Login.Text;
%>
<p><asp:label id="EmployeeID" runat="server" /></p>
```

The following JSP code segment reads an employee ID, eid, from an HTTP request and displays it to the user. The following ASP.NET code segment reads an employee ID number from an HTTP request and displays it to the user. The code in this example operates correctly if the Employee ID variable contains only standard alphanumeric text. If it has a value that includes meta-characters or source code, then the code will be executed by the web browser as it displays the HTTP response.

### CWE-79 mitigations
- *Implementation/Architecture and Design:* Understand the context in which your data will be used and the encoding that will be expected. This is especially important when transmitting data between different components, or when generating outputs that can contain multiple encodings at the same time, such as web pages or multi-part mail messages. Study all expected communication protocols …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* With Struts, write all data from form beans with the bean's filter attribute set to true.
- *Implementation:* To help mitigate XSS attacks against the user's session cookie, set the session cookie to be HttpOnly. In browsers that support the HttpOnly feature (such as more recent versions of Internet Explorer and Firefox), this attribute can prevent the user's session cookie from being accessible to malicious client-side scripts that use document.cookie. …

### CWE-79 detection
- *Automated Static Analysis:* Use automated static analysis tools that target this type of weakness. Many modern techniques use data flow analysis to minimize the number of false positives. This is not a perfect solution, since 100% accuracy and coverage are not feasible, …

### CWE-79 observed examples (real CVEs)
- CVE-2024-49038: XSS in AI assistant
- CVE-2024-54142: Plugin that enables AI features allows input with html entities, leading to XSS
- CVE-2021-25926: Python Library Manager did not sufficiently neutralize a user-supplied search term, allowing reflected XSS.
- CVE-2021-25963: Python-based e-commerce platform did not escape returned content on error pages, allowing for reflected Cross-Site Scripting attacks.
- CVE-2021-1879: Universal XSS in mobile operating system, as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-80: Improper Neutralization of Script-Related HTML Tags in a Web Page

- **ID:** CWE-80
- **Abstraction:** Variant
- **Also known as:** Basic XSS
- **Look for in code:** `<script> filtering`, `blacklist script tags`
- **Related:** ChildOf CWE-79 (Improper Neutralization of Input During Web Page Generation)

### CWE-80 description
The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special characters such as "<", ">", and "&" that could be interpreted as web-scripting elements when they are sent to a downstream component that processes web pages.

### CWE-80 consequences
- **Confidentiality/Integrity/Availability:** Read Application Data; Execute Unauthorized Code or Commands. An attacker could insert special characters that are processed client-side in the context of the user's session.

### CWE-80 example 1 (JSP)
In the following example, a guestbook comment isn't properly encoded, filtered, or otherwise neutralized for script-related tags before being displayed in a client browser.

Vulnerable:
```jsp
<% for (Iterator i = guestbook.iterator(); i.hasNext(); ) {
    Entry e = (Entry) i.next(); %>
    <p>Entry #<%= e.getId() %></p>
    <p><%= e.getText() %></p>
    <%
    } %>
```

### CWE-80 mitigations
- *Implementation:* Carefully check each input parameter against a rigorous positive specification (allowlist) defining the specific characters and format allowed. All input should be neutralized, not just parameters that the user is supposed to specify, but all data in the request, including hidden fields, cookies, headers, the URL itself, and so forth. A common …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* With Struts, write all data from form beans with the bean's filter attribute set to true.
- *Implementation:* To help mitigate XSS attacks against the user's session cookie, set the session cookie to be HttpOnly. In browsers that support the HttpOnly feature (such as more recent versions of Internet Explorer and Firefox), this attribute can prevent the user's session cookie from being accessible to malicious client-side scripts that use document.cookie. …

### CWE-80 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-80 observed examples (real CVEs)
- CVE-2002-0938: XSS in parameter in a link.
- CVE-2002-1495: XSS in web-based email product via attachment filenames.
- CVE-2003-1136: HTML injection in posted message.
- CVE-2004-2171: XSS not quoted in error page.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-88: Improper Neutralization of Argument Delimiters in a Command (Argument Injection)

- **ID:** CWE-88
- **Abstraction:** Base
- **Languages:** PHP, Python
- **Also known as:** Argument Injection
- **Look for in code:** `argument injection`, `--option from user input`, `subprocess.run(["git", user_arg`
- **Related:** ChildOf CWE-77 (Improper Neutralization of Special Elements used in a Command)

### CWE-88 description
The product constructs a string for a command to be executed by a separate component in another control sphere, but it does not properly delimit the intended arguments, options, or switches within that command string.

### CWE-88 consequences
- **Confidentiality/Integrity/Availability/Other:** Execute Unauthorized Code or Commands; Alter Execution Logic; Read Application Data; Modify Application Data. If an attacker can provide an untrusted input that contains argument-separating delimiters, then the resulting command will have more arguments than intended by the developer, potentially changing …

### CWE-88 example 1 (Perl)
Consider the following program. It intends to perform an "ls -l" on an input filename. The validate_name() subroutine performs validation on the input to make sure that only alphanumeric and "-" characters are allowed, which avoids path traversal (CWE-22) and OS command injection (CWE-78) weaknesses. Only filenames like "abc" or "d-e-f" are intended to be allowed.

Vulnerable:
```perl
 my $arg = GetArgument("filename");
 do_listing($arg);
 sub do_listing {
       my($fname) = @_;
       if (! validate_name($fname)) {
             print "Error: name is not well-formed!\n";
             return;
   }
    # build command
       my $cmd = "/bin/ls -l $fname";
       system($cmd);
 }
 sub validate_name {
       my($name) = @_;
       if ($name =~ /^[\w\-]+$/) {
             return(1);
   }
       else {
             return(0);
   }
 }
```
Fixed:
```perl
 if ($name =~ /^\w[\w\-]+$/) ...
```

However, validate_name() allows filenames that begin with a "-". An adversary could supply a filename like "-aR", producing the "ls -l -aR" command (CWE-88), thereby getting a full recursive listing of the entire directory and all of its sub-directories. There are a couple possible mitigations for this weakness. One would be to refactor the code …

### CWE-88 mitigations
- *Implementation:* Where possible, avoid building a single string that contains the command and its arguments. Some languages or frameworks have functions that support specifying independent arguments, e.g. as an array, which is used to automatically perform the appropriate quoting or escaping while building the command. For example, in PHP, escapeshellarg() can be …
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Directly convert your input type into the expected data type, such as using a conversion function that translates a string into a number. After converting to the expected data type, ensure that the input's values fall within the expected range of allowable values and that multi-field consistencies are maintained.
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180, CWE-181). Make sure that your application does not inadvertently decode the same input twice (CWE-174). Such errors could be used to bypass allowlist schemes by introducing dangerous inputs after they have been checked. …

### CWE-88 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-88 observed examples (real CVEs)
- CVE-2022-36069: Python-based dependency management tool avoids OS command injection when generating Git commands but allows injection of optional arguments with input beginning with a dash (CWE-88), potentially …
- CVE-1999-0113: Canonical Example - "-froot" argument is passed on to another program, where the "-f" causes execution as user "root"
- CVE-2001-0150: Web browser executes Telnet sessions using command line arguments that are specified by the web site, which could allow remote attackers to execute arbitrary commands.
- CVE-2001-0667: Web browser allows remote attackers to execute commands by spawning Telnet with a log file option on the command line and writing arbitrary code into an executable file which is later executed.
- CVE-2002-0985: Argument injection vulnerability in the mail function for PHP may allow attackers to bypass safe mode restrictions and modify command line arguments to the MTA (e.g. sendmail) possibly executing …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)

- **ID:** CWE-89
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, Go, Java, JavaScript, PHP, Python, SQL
- **Also known as:** SQL Injection, SQLi
- **Look for in code:** `cursor.execute(f"`, `cursor.execute("..." %`, `cursor.execute("..." +`, `.format( in SQL`, `executescript`, `raw(`, `extra(`, `Statement.executeQuery`, `createStatement`, `executeUpdate("..." +`, `" + request.getParameter`, `ORDER BY " +`, `createQuery("..." +`, `createNativeQuery`, `mysqli_query`, `mysql_query`, `->query("SELECT ... $_GET`, `PDO::query`, `db.query(`SELECT ${`, `sequelize.query(`, `knex.raw(`, `sqlite3_exec`, `sprintf(sql,`, `db.Query(fmt.Sprintf`, `db.Exec("..." +`
- **Related:** ChildOf CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)

### CWE-89 description
The product constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component. Without sufficient removal or quoting of SQL syntax in user-controllable inputs, the generated SQL query can cause those inputs to be interpreted as SQL instead of ordinary user data.

### CWE-89 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands. Adversaries could execute system commands, typically by changing the SQL statement to redirect output to a file that can then be executed.
- **Confidentiality:** Read Application Data. Since SQL databases generally hold sensitive data, loss of confidentiality is a frequent problem with SQL injection vulnerabilities.
- **Authentication:** Gain Privileges or Assume Identity; Bypass Protection Mechanism. If poor SQL commands are used to check user names and passwords or perform other kinds of authentication, it may be possible to connect to the product as another user with no previous knowledge of …
- **Access Control:** Bypass Protection Mechanism. If authorization information is held in a SQL database, it may be possible to change this information through the successful exploitation of a SQL injection vulnerability.

### CWE-89 example 1 (C#)
The following code dynamically constructs and executes a SQL query that searches for items matching a specified name. The query restricts the items displayed to those where owner matches the user name of the currently-authenticated user.

Vulnerable:
```csharp
...
string userName = ctx.getAuthenticatedUserName();
string query = "SELECT * FROM items WHERE owner = '" + userName + "' AND itemname = '" + ItemName.Text + "'";
sda = new SqlDataAdapter(query, conn);
DataTable dt = new DataTable();
sda.Fill(dt);
...
```

### CWE-89 example 2 (SQL)
This example examines the effects of a different malicious value passed to the query constructed and executed in the previous example.

Vulnerable:
```sql
procedure get_item ( itm_cv IN OUT ItmCurTyp, usr in varchar2, itm in varchar2)
is open itm_cv for
' SELECT * FROM items WHERE ' || 'owner = '|| usr || ' AND itemname = ' || itm || ';
end get_item;
```

Many database servers, including Microsoft(R) SQL Server 2000, allow multiple SQL statements separated by semicolons to be executed at once. While this attack string results in an error on Oracle and other database servers that do not allow the batch-execution of statements separated by semicolons, on databases that do allow batch execution, this …

### CWE-89 mitigations
- *Implementation:* While it is risky to use dynamically-generated query strings, code, or commands that mix control and data together, sometimes it may be unavoidable. Properly quote arguments and escape any special characters within those arguments. The most conservative approach is to escape or filter all characters that do not pass an extremely strict allowlist …
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482]. For example, consider using persistence layers such as Hibernate or Enterprise Java Beans, which can provide significant protection against SQL injection if used properly.

### CWE-89 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis might not be able to recognize …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

### CWE-89 observed examples (real CVEs)
- CVE-2024-6847: SQL injection in AI chatbot via a conversation message
- CVE-2025-26794: SQL injection in e-mail agent through SQLite integration
- CVE-2023-32530: SQL injection in security product dashboard using crafted certificate fields
- CVE-2021-42258: SQL injection in time and billing software, as exploited in the wild per CISA KEV.
- CVE-2021-27101: SQL injection in file-transfer system via a crafted Host header, as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-90: Improper Neutralization of Special Elements used in an LDAP Query (LDAP Injection)

- **ID:** CWE-90
- **Abstraction:** Base
- **Languages:** Java, Python
- **Also known as:** LDAP Injection
- **Look for in code:** `DirContext.search`, `LDAP filter concatenation`, `ldap.search_s(`
- **Related:** ChildOf CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)

### CWE-90 description
The product constructs all or part of an LDAP query using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended LDAP query when it is sent to a downstream component.

### CWE-90 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands; Read Application Data; Modify Application Data. An attacker could include input that changes the LDAP query which allows unintended commands or code to be executed, allows sensitive data to be read or modified or causes other unintended behavior.

### CWE-90 example 1 (Java)
The code below constructs an LDAP query using user input address data:

Vulnerable:
```java
context = new InitialDirContext(env);
String searchFilter = "StreetAddress=" + address;
NamingEnumeration answer = context.search(searchBase, searchFilter, searchCtls);
```

Because the code fails to neutralize the address string used to construct the query, an attacker can supply an address that includes additional LDAP queries.

### CWE-90 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

### CWE-90 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-90 observed examples (real CVEs)
- CVE-2021-41232: Chain: authentication routine in Go-based agile development product does not escape user name (CWE-116), allowing LDAP injection (CWE-90)
- CVE-2005-2301: Server does not properly escape LDAP queries, which allows remote attackers to cause a DoS and possibly conduct an LDAP injection attack.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-91: XML Injection (Blind XPath Injection)

- **ID:** CWE-91
- **Abstraction:** Base
- **Also known as:** Blind XPath Injection
- **Look for in code:** `XML built by string concatenation`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)

### CWE-91 description
The product does not properly neutralize special elements that are used in XML, allowing attackers to modify the syntax, content, or commands of the XML before it is processed by an end system.

Within XML, special elements could include reserved words or characters such as "<", ">", """, and "&", which could then be used to add new data or modify XML syntax.

### CWE-91 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands; Read Application Data; Modify Application Data

### CWE-91 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

### CWE-91 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-93: Improper Neutralization of CRLF Sequences (CRLF Injection)

- **ID:** CWE-93
- **Abstraction:** Base
- **Also known as:** CRLF Injection
- **Look for in code:** `\r\n in header`, `CRLF injection`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component); CanPrecede CWE-117 (Improper Output Neutralization for Logs)

### CWE-93 description
The product uses CRLF (carriage return line feeds) as a special element, e.g. to separate lines or records, but it does not neutralize or incorrectly neutralizes CRLF sequences from inputs.

### CWE-93 consequences
- **Integrity:** Modify Application Data

### CWE-93 example 1 (Java)
The following code segment reads the name of the author of a weblog entry, author, from an HTTP request and sets it in a cookie header of an HTTP response.

Vulnerable:
```java
String author = request.getParameter(AUTHOR_PARAM);
...
Cookie cookie = new Cookie("author", author);
cookie.setMaxAge(cookieExpiration);
response.addCookie(cookie);
```

However, because the value of the cookie is composed of unvalidated user input, the response will only maintain this form if the value submitted for AUTHOR_PARAM does not contain any CR and LF characters. If an attacker submits a malicious string, such as

### CWE-93 example 2 (Other)
The following code is a workflow job written using YAML. The code attempts to download pull request artifacts, unzip from the artifact called pr.zip and extract the value of the file NR into a variable "pr_number" that will be used later in another job. It attempts to create a github workflow environment variable, writing to $GITHUB_ENV. The environment variable value is retrieved from an …

Vulnerable:
```
name: Deploy Preview
jobs:
      deploy:
            runs-on: ubuntu-latest
            steps:
                  - name: 'Download artifact'
                  uses: actions/github-script
                  with:
                script: |
                      var artifacts = await github.actions.listWorkflowRunArtifacts({
                            owner: context.repo.owner,
                            repo: context.repo.repo,
                            run_id: ${{ github.event.workflow_run.id }},
  });
                      var matchPrArtifact = artifacts.data.artifacts.filter((artifact) => {
                            return artifact.name == "pr"
  })[0];
                      var downloadPr = await github.actions.downloadArtifact({
                            owner: context.repo.owner,
                            repo: context.repo.repo,
                            artifact_id: matchPrArtifact.id,
                            archive_format: 'zip',
... (truncated)
```
Fixed:
```
The code could be modified to validate that the NR
		file only contains a numeric value, or the code could
		retrieve the PR number from a more trusted source.
```

This would result in injecting and running javascript code (CWE-94) on the workflow runner with elevated privileges.

### CWE-93 mitigations
- *Implementation:* Avoid using CRLF as a special sequence.
- *Implementation:* Appropriately filter or quote CRLF sequences in user-controlled input.

### CWE-93 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-93 observed examples (real CVEs)
- CVE-2002-1771: CRLF injection enables spam proxy (add mail headers) using email address or name.
- CVE-2002-1783: CRLF injection in API function arguments modify headers for outgoing requests.
- CVE-2004-1513: Spoofed entries in web server log file via carriage returns
- CVE-2006-4624: Chain: inject fake log entries with fake timestamps using CRLF injection
- CVE-2005-1951: Chain: Application accepts CRLF in an object ID, allowing HTTP response splitting.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-94: Improper Control of Generation of Code (Code Injection)

- **ID:** CWE-94
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Interpreted, Java, JavaScript, PHP, Python
- **Also known as:** Code Injection
- **Look for in code:** `eval(`, `exec(`, `compile(`, `__import__`, `new Function(`, `vm.runInContext`, `setTimeout(string`, `assert(`, `create_function`, `preg_replace /e`, `ScriptEngine.eval`, `GroovyShell.evaluate`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component); ChildOf CWE-913 (Improper Control of Dynamically-Managed Code Resources)

### CWE-94 description
The product constructs all or part of a code segment using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the syntax or behavior of the intended code segment.

### CWE-94 consequences
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Access Control:** Gain Privileges or Assume Identity. Injected code can access resources that the attacker is directly prevented from accessing.
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. When a product allows a user's input to contain code syntax, it might be possible for an attacker to craft the code in such a way that it will alter the intended control flow of the product. As a …
- **Non-Repudiation:** Hide Activities. Often the actions performed by injected control code are unlogged.

### CWE-94 example 1 (PHP)
This example attempts to write user messages to a message file and allow users to view them.

Vulnerable:
```php
$MessageFile = "messages.out";
if ($_GET["action"] == "NewMessage") {
    $name = $_GET["name"];
    $message = $_GET["message"];
    $handle = fopen($MessageFile, "a+");
    fwrite($handle, "<b>$name</b> says '$message'<hr>\n");
    fclose($handle);
    echo "Message Saved!<p>\n";
}
else if ($_GET["action"] == "ViewMessages") {
    include($MessageFile);
}
```

The programmer thought they were just including the contents of a regular data file, but PHP parsed it and executed the code. Now, this code is executed any time people view messages.

### CWE-94 example 2 (Perl)
edit-config.pl: This CGI script is used to modify settings in a configuration file.

Vulnerable:
```perl
use CGI qw(:standard);
sub config_file_add_key {
    my ($fname, $key, $arg) = @_;
    # code to add a field/key to a file goes here
}
sub config_file_set_key {
    my ($fname, $key, $arg) = @_;
    # code to set key to a particular file goes here
}
sub config_file_delete_key {
    my ($fname, $key, $arg) = @_;
    # code to delete key from a particular file goes here
}
sub handleConfigAction {
    my ($fname, $action) = @_;
    my $key = param('key');
    my $val = param('val');
    # this is super-efficient code, especially if you have to invoke
    # any one of dozens of different functions!
    my $code = "config_file_$action_key(\$fname, \$key, \$val);";
    eval($code);
}
... (truncated)
```

The script intends to take the 'action' parameter and invoke one of a variety of functions based on the value of that parameter - config_file_add_key(), config_file_set_key(), or config_file_delete_key(). It could set up a conditional to invoke each function separately, but eval() is a powerful way of doing the same thing in fewer lines of code, … Any arbitrary Perl code could be added after the attacker has "closed off" the construction of the original function call, in order to prevent parsing errors from causing the malicious eval() to fail before the attacker's payload is activated. This particular manipulation would fail after the system() call, because the "_key(\$fname, \$key, …

### CWE-94 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* For Python programs, it is frequently encouraged to use the ast.literal_eval() function instead of eval, since it is intentionally designed to avoid executing code. However, an adversary could still cause excessive memory or stack consumption via deeply nested structures [REF-1372], so the python documentation discourages use of ast.literal_eval() …
- *Architecture and Design:* Refactor your program so that you do not have to dynamically generate code.
- *Architecture and Design:* Run your code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict which code can be executed by your product. Examples include the Unix chroot jail and AppArmor. In general, managed code may provide some protection. This may not be a feasible …

### CWE-94 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-94 observed examples (real CVEs)
- CVE-2023-29374: Math component in an LLM framework translates user input into a Python expression that is input into the Python exec() method, allowing code execution - one variant of a "prompt injection" attack.
- CVE-2024-5565: Python-based library uses an LLM prompt containing user input to dynamically generate code that is then fed as input into the Python exec() method, allowing code execution - one variant of a "prompt …
- CVE-2024-4181: Framework for LLM applications allows eval injection via a crafted response from a hosting provider.
- CVE-2022-2054: Python compiler uses eval() to execute malicious strings as Python code.
- CVE-2021-22204: Chain: regex in EXIF processor code does not correctly determine where a string ends (CWE-625), enabling eval injection (CWE-95), as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code (Eval Injection)

- **ID:** CWE-95
- **Abstraction:** Variant
- **Languages:** Interpreted, Java, JavaScript, PHP, Perl, Python, Ruby
- **Also known as:** Eval Injection
- **Look for in code:** `eval(request`, `exec(request`, `eval(req.`, `eval($_`
- **Related:** ChildOf CWE-94 (Improper Control of Generation of Code)

### CWE-95 description
The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before using the input in a dynamic evaluation call (e.g. "eval").

### CWE-95 consequences
- **Confidentiality:** Read Files or Directories; Read Application Data. The injected code could access restricted data / files.
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Access Control:** Gain Privileges or Assume Identity. Injected code can access resources that the attacker is directly prevented from accessing.
- **Integrity/Confidentiality/Availability/Other:** Execute Unauthorized Code or Commands. Code injection attacks can lead to loss of data integrity in nearly all cases as the control-plane data injected is always incidental to data recall or writing. Additionally, code injection can often …

### CWE-95 example 1 (Perl)
edit-config.pl: This CGI script is used to modify settings in a configuration file.

Vulnerable:
```perl
use CGI qw(:standard);
sub config_file_add_key {
    my ($fname, $key, $arg) = @_;
    # code to add a field/key to a file goes here
}
sub config_file_set_key {
    my ($fname, $key, $arg) = @_;
    # code to set key to a particular file goes here
}
sub config_file_delete_key {
    my ($fname, $key, $arg) = @_;
    # code to delete key from a particular file goes here
}
sub handleConfigAction {
    my ($fname, $action) = @_;
    my $key = param('key');
    my $val = param('val');
    # this is super-efficient code, especially if you have to invoke
    # any one of dozens of different functions!
    my $code = "config_file_$action_key(\$fname, \$key, \$val);";
    eval($code);
}
... (truncated)
```

The script intends to take the 'action' parameter and invoke one of a variety of functions based on the value of that parameter - config_file_add_key(), config_file_set_key(), or config_file_delete_key(). It could set up a conditional to invoke each function separately, but eval() is a powerful way of doing the same thing in fewer lines of code, … Any arbitrary Perl code could be added after the attacker has "closed off" the construction of the original function call, in order to prevent parsing errors from causing the malicious eval() to fail before the attacker's payload is activated. This particular manipulation would fail after the system() call, because the "_key(\$fname, \$key, …

### CWE-95 example 2 (Python)
This simple python3 script asks a user to supply a comma-separated list of numbers as input and adds them together.

Vulnerable:
```python
                  def main():
                        sum = 0
        try:
                              numbers = eval(input("Enter a comma-separated list of numbers: "))
    except SyntaxError:
              print("Error: invalid input")
              return
                    for num in numbers:
                              sum = sum + num
                    print(f"Sum of {numbers} = {sum}")
                  main()
```
Fixed:
```python
                  def main():
                        sum = 0
                        numbers = input("Enter a comma-separated list of numbers: ").split(",")
                        try:
                              for num in numbers:
                                    sum = sum + int(num)
                      print(f"Sum of {numbers} = {sum}")
                    except ValueError:
                              print("Error: invalid input")
                  main()
```

This would delete all the files in the current directory. For this reason, it is not recommended to use eval() with untrusted input. A way to accomplish this without the use of eval() is to apply an integer conversion on the input within a try/except block. If the user-supplied input is not numeric, this will raise a ValueError. By avoiding eval(), there is no opportunity for the input string to be executed as code.

### CWE-95 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180, CWE-181). Make sure that your application does not inadvertently decode the same input twice (CWE-174). Such errors could be used to bypass allowlist schemes by introducing dangerous inputs after they have been checked. …
- *Implementation:* For Python programs, it is frequently encouraged to use the ast.literal_eval() function instead of eval, since it is intentionally designed to avoid executing code. However, an adversary could still cause excessive memory or stack consumption via deeply nested structures [REF-1372], so the python documentation discourages use of ast.literal_eval() …
- *Architecture and Design/Implementation:* If possible, refactor your code so that it does not need to use eval() at all.

### CWE-95 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-95 observed examples (real CVEs)
- CVE-2024-4181: Framework for LLM applications allows eval injection via a crafted response from a hosting provider.
- CVE-2022-2054: Python compiler uses eval() to execute malicious strings as Python code.
- CVE-2021-22204: Chain: regex in EXIF processor code does not correctly determine where a string ends (CWE-625), enabling eval injection (CWE-95), as exploited in the wild per CISA KEV.
- CVE-2021-22205: Chain: backslash followed by a newline can bypass a validation step (CWE-20), leading to eval injection (CWE-95), as exploited in the wild per CISA KEV.
- CVE-2008-5071: Eval injection in PHP program.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-96: Improper Neutralization of Directives in Statically Saved Code (Static Code Injection)

- **ID:** CWE-96
- **Abstraction:** Base
- **Languages:** Interpreted, PHP, Perl
- **Also known as:** Static Code Injection
- **Look for in code:** `file_put_contents(... .php`, `fwrite config.php`
- **Related:** ChildOf CWE-94 (Improper Control of Generation of Code)

### CWE-96 description
The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before inserting the input into an executable resource, such as a library, configuration file, or template.

### CWE-96 consequences
- **Confidentiality:** Read Files or Directories; Read Application Data. The injected code could access restricted data / files.
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Access Control:** Gain Privileges or Assume Identity. Injected code can access resources that the attacker is directly prevented from accessing.
- **Integrity/Confidentiality/Availability/Other:** Execute Unauthorized Code or Commands. Code injection attacks can lead to loss of data integrity in nearly all cases as the control-plane data injected is always incidental to data recall or writing. Additionally, code injection can often …

### CWE-96 example 1 (PHP)
This example attempts to write user messages to a message file and allow users to view them.

Vulnerable:
```php
$MessageFile = "messages.out";
if ($_GET["action"] == "NewMessage") {
    $name = $_GET["name"];
    $message = $_GET["message"];
    $handle = fopen($MessageFile, "a+");
    fwrite($handle, "<b>$name</b> says '$message'<hr>\n");
    fclose($handle);
    echo "Message Saved!<p>\n";
}
else if ($_GET["action"] == "ViewMessages") {
    include($MessageFile);
}
```

The programmer thought they were just including the contents of a regular data file, but PHP parsed it and executed the code. Now, this code is executed any time people view messages.

### CWE-96 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Perform proper output validation and escaping to neutralize all code syntax from data written to code files.

### CWE-96 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-96 observed examples (real CVEs)
- CVE-2002-0495: Perl code directly injected into CGI library file from parameters to another CGI program.
- CVE-2005-1876: Direct PHP code injection into supporting template file.
- CVE-2005-1894: Direct code injection into PHP script that can be accessed by attacker.
- CVE-2003-0395: PHP code from User-Agent HTTP header directly inserted into log file implemented as PHP script.
- CVE-2007-6652: Chain: execution after redirect allows non-administrator to perform static code injection.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program (PHP Remote File Inclusion")

- **ID:** CWE-98
- **Abstraction:** Variant
- **Languages:** PHP
- **Also known as:** Remote file include, RFI, Local file inclusion, PHP Remote File Inclusion
- **Look for in code:** `include $`, `require $`, `include_once $`, `require_once $`, `include($_GET`
- **Related:** ChildOf CWE-706 (Use of Incorrectly-Resolved Name or Reference); ChildOf CWE-829 (Inclusion of Functionality from Untrusted Control Sphere); CanPrecede CWE-94 (Improper Control of Generation of Code)

### CWE-98 description
The PHP application receives input from an upstream component, but it does not restrict or incorrectly restricts the input before its usage in "require," "include," or similar functions.

### CWE-98 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. In certain versions and configurations of PHP with the allow_url_include setting enabled, an attacker could specify a URL to a remote location from which the product will obtain the code to execute. …

### CWE-98 example 1 (PHP)
The following code, victim.php, attempts to include a function contained in a separate PHP page on the server. It builds the path to the file by using the supplied 'module_name' parameter and appending the string '/function.php' to it.

Vulnerable:
```php
$dir = $_GET['module_name'];
include($dir . "/function.php");
```
Vulnerable:
```php
system($_GET['cmd']);
```

The problem with the above code is that the value of $dir is not restricted in any way, and a malicious user could manipulate the 'module_name' parameter to force inclusion of an unanticipated file. For example, an attacker could request the above PHP page (example.php) with a 'module_name' of "http://malicious.example.com" by using the following … Upon receiving this request, the code would set 'module_name' to the value "http://malicious.example.com" and would attempt to include http://malicious.example.com/function.php, along with any malicious code it contains.

### CWE-98 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482].
- *Architecture and Design:* When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs. For example, ID 1 could map to "inbox.txt" and ID 2 could map to "profile.txt". Features such as the ESAPI AccessReferenceMap …
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …

### CWE-98 detection
- *Manual Analysis:* Manual white-box analysis can be very effective for finding this issue, since there is typically a relatively small number of include or require statements in each program.
- *Automated Static Analysis:* The external control or influence of filenames can often be detected using automated static analysis that models data flow within the product. Automated static analysis might not be able to recognize when proper input validation is being performed, …

### CWE-98 observed examples (real CVEs)
- CVE-2004-0285: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2004-0030: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2004-0068: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2005-2157: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2005-2162: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-113: Improper Neutralization of CRLF Sequences in HTTP Headers (HTTP Request Splitting)

- **ID:** CWE-113
- **Abstraction:** Variant
- **Languages:** Java, Python
- **Also known as:** HTTP Request Splitting, HTTP Response Splitting
- **Look for in code:** `response.setHeader(name, request.getParameter`, `addHeader`, `headers[...] = user`
- **Related:** ChildOf CWE-93 (Improper Neutralization of CRLF Sequences); CanPrecede CWE-79 (Improper Neutralization of Input During Web Page Generation); ChildOf CWE-436 (Interpretation Conflict)

### CWE-113 description
The product receives data from an HTTP agent/component (e.g., web server, proxy, browser, etc.), but it does not neutralize or incorrectly neutralizes CR and LF characters before the data is included in outgoing HTTP headers.

HTTP agents or components may include a web server, load balancer, reverse proxy, web caching proxy, application firewall, web browser, etc. Regardless of the role, they are expected to maintain coherent, consistent HTTP communication state across all components. However, including unexpected data in an HTTP header allows an attacker to specify the entirety of the HTTP message that is rendered by the client HTTP agent (e.g., web browser) or back-end HTTP agent (e.g., web server), whether the message is part of a request or a response. When an HTTP request contains unexpected CR and LF characters, the server may respond with an output stream that is interpreted as "splitting" the stream into …

### CWE-113 consequences
- **Integrity/Access Control:** Modify Application Data; Gain Privileges or Assume Identity. CR and LF characters in an HTTP header may give attackers control of the remaining headers and body of the message that the application intends to send/receive, as well as allowing them to create …

### CWE-113 example 1 (Java)
The following code segment reads the name of the author of a weblog entry, author, from an HTTP request and sets it in a cookie header of an HTTP response.

Vulnerable:
```java
String author = request.getParameter(AUTHOR_PARAM);
...
Cookie cookie = new Cookie("author", author);
cookie.setMaxAge(cookieExpiration);
response.addCookie(cookie);
```

However, because the value of the cookie is composed of unvalidated user input, the response will only maintain this form if the value submitted for AUTHOR_PARAM does not contain any CR and LF characters. If an attacker submits a malicious string, such as

### CWE-113 mitigations
- *Implementation:* Construct HTTP headers very carefully, avoiding the use of non-validated input data.
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. If an input does not strictly conform to specifications, reject it or transform it into something that conforms. When performing input validation, consider all potentially relevant …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked.

### CWE-113 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-113 observed examples (real CVEs)
- CVE-2020-15811: Chain: Proxy uses a substring search instead of parsing the Transfer-Encoding header (CWE-697), allowing request splitting (CWE-113) and cache poisoning
- CVE-2021-41084: Scala-based HTTP interface allows request splitting and response splitting through header names, header values, status reasons, and URIs
- CVE-2018-12116: Javascript-based framework allows request splitting through a path option of an HTTP request
- CVE-2004-2146: Application accepts CRLF in an object ID, allowing HTTP response splitting.
- CVE-2004-1656: Shopping cart allows HTTP response splitting to perform HTML injection via CRLF in a parameter for a url

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
