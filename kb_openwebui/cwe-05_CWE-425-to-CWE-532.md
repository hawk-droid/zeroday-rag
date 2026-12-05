# CWE weakness cards CWE-425 to CWE-532


## CWE-425: Direct Request (Forced Browsing)

- **ID:** CWE-425
- **Abstraction:** Base
- **Also known as:** Forced Browsing
- **Look for in code:** `forced browsing`, `direct request`
- **Related:** ChildOf CWE-862 (Missing Authorization); ChildOf CWE-288 (Authentication Bypass Using an Alternate Path or Channel); ChildOf CWE-424 (Improper Protection of Alternate Path); CanPrecede CWE-471 (Modification of Assumed-Immutable Data (MAID)); CanPrecede CWE-98 (Improper Control of Filename for Include/Require Statement in PHP Program)

### CWE-425 description
The web application does not adequately enforce appropriate authorization on all restricted URLs, scripts, or files.

### CWE-425 consequences
- **Confidentiality/Integrity/Availability/Access Control:** Read Application Data; Modify Application Data; Execute Unauthorized Code or Commands; Gain Privileges or Assume Identity

### CWE-425 mitigations
- *Architecture and Design/Operation:* Apply appropriate access control authorizations for each access to all restricted URLs, scripts or files.
- *Architecture and Design:* Consider using MVC based frameworks such as Struts.

### CWE-425 observed examples (real CVEs)
- CVE-2022-29238: Access-control setting in web-based document collaboration tool is not properly implemented by the code, which prevents listing hidden directories but does not prevent direct requests to files in …
- CVE-2004-2144: Bypass authentication via direct request.
- CVE-2005-1892: Infinite loop or infoleak triggered by direct requests.
- CVE-2004-2257: Bypass auth/auth via direct request.
- CVE-2005-1688: Direct request leads to infoleak by error.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-426: Untrusted Search Path

- **ID:** CWE-426
- **Abstraction:** Base
- **Languages:** Python
- **Also known as:** Untrusted Path
- **Look for in code:** `untrusted search path`, `relative executable path`, `LD_LIBRARY_PATH`
- **Related:** ChildOf CWE-642 (External Control of Critical State Data); ChildOf CWE-673 (External Influence of Sphere Definition); PeerOf CWE-427 (Uncontrolled Search Path Element); PeerOf CWE-428 (Unquoted Search Path or Element)

### CWE-426 description
The product searches for critical resources using an externally-supplied search path that can point to resources that are not under the product's direct control.

Some of the most common variants of untrusted search path are:
- In various UNIX and Linux-based systems, the PATH environment variable may be consulted to locate executable programs, and LD_PRELOAD may be used to locate a separate library. Programming languages may have their own paths for locating code, e.g. PERL5LIB in Perl.
- In various Microsoft-based systems, the PATH environment variable is consulted to locate a DLL, if the DLL is not found in other paths that appear earlier in the search order.

### CWE-426 consequences
- **Integrity/Confidentiality/Availability/Access Control:** Gain Privileges or Assume Identity; Execute Unauthorized Code or Commands. There is the potential for arbitrary code execution with privileges of the vulnerable program. If the product uses a search path to locate critical resources such as programs or libraries, then an …
- **Availability:** DoS: Crash, Exit, or Restart. The program could be redirected to the wrong files, potentially triggering a crash or hang when the targeted file is too large or does not have the expected format.
- **Confidentiality:** Read Files or Directories. The program could access unauthorized data and send the output of unauthorized files to the attacker.
- **Other:** Varies by Context. The problem extends to any type of critical resource that the product trusts. For example, the attacker could modify configuration in unexpected ways.

### CWE-426 example 1 (C)
This program is intended to execute a command that lists the contents of a restricted directory, then performs other actions. Assume that it runs with setuid privileges in order to bypass the permissions check by the operating system.

Vulnerable:
```c
#define DIR "/restricted/directory"
char cmd[500];
sprintf(cmd, "ls -l %480s", DIR);
/* Raise privileges to those needed for accessing DIR. */
RaisePrivileges(...);
system(cmd);
DropPrivileges(...);
...
```

This code may look harmless at first, since both the directory and the command are set to fixed values that the attacker can't control. The attacker can only see the contents for DIR, which is the intended program behavior. Finally, the programmer is also careful to limit the code that executes with raised privileges.

### CWE-426 example 2 (Java)
The following code from a system utility uses the system property APPHOME to determine the directory in which it is installed and then executes an initialization script based on a relative path from the specified directory.

Vulnerable:
```java
...
String home = System.getProperty("APPHOME");
String cmd = home + INITCMD;
java.lang.Runtime.getRuntime().exec(cmd);
...
```

The code above allows an attacker to execute arbitrary commands with the elevated privilege of the application by modifying the system property APPHOME to point to a different path containing a malicious version of INITCMD. Because the program does not validate the value read from the environment, if an attacker can control the value of the system …

### CWE-426 mitigations
- *Implementation:* When invoking other programs, specify those programs using fully-qualified pathnames. While this is an effective approach, code that uses fully-qualified pathnames might not be portable to other systems that do not use the same pathnames. The portability can be improved by locating the full-qualified paths in a centralized, easily-modifiable …
- *Implementation:* Remove or restrict all environment settings before invoking other programs. This includes the PATH environment variable, LD_LIBRARY_PATH, and other settings that identify the location of code libraries, and any application-specific search paths.
- *Implementation:* Check your search path before use and remove any elements that are likely to be unsafe, such as the current working directory or a temporary files directory.
- *Implementation:* Use other functions that require explicit paths. Making use of any of the other readily available functions that require explicit paths is a safe way to avoid this problem. For example, system() in C does not require a full path since the shell can take care of it, while execl() and execv() require a full path.

### CWE-426 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Manual Analysis:* Use tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session. These may be more effective than strictly automated …

### CWE-426 observed examples (real CVEs)
- CVE-1999-1120: Application relies on its PATH environment variable to find and execute program.
- CVE-2008-1810: Database application relies on its PATH environment variable to find and execute program.
- CVE-2007-2027: Chain: untrusted search path enabling resultant format string by loading malicious internationalization messages.
- CVE-2008-3485: Untrusted search path using malicious .EXE in Windows environment.
- CVE-2008-2613: setuid program allows compromise using path that finds and loads a malicious library.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-427: Uncontrolled Search Path Element

- **ID:** CWE-427
- **Abstraction:** Base
- **Also known as:** DLL preloading, Binary planting, Insecure library loading, Dependency confusion
- **Look for in code:** `DLL search order`, `PATH hijack`
- **Related:** ChildOf CWE-668 (Exposure of Resource to Wrong Sphere)

### CWE-427 description
The product uses a fixed or controlled search path to find resources, but one or more locations in that path can be under the control of unintended actors.

Although this weakness can occur with any type of resource, it is frequently introduced when a product uses a directory search path to find executables or code libraries, but the path contains a directory that can be modified by an attacker, such as "/tmp" or the current working directory. In Windows-based systems, when the LoadLibrary or LoadLibraryEx function is called with a DLL name that does not contain a fully qualified path, the function follows a search order that includes two path elements that might be uncontrolled:
- the directory from which the program has been loaded
- the current working directory In some cases, the attack can be conducted remotely, such as when SMB or WebDAV …

### CWE-427 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands

### CWE-427 example 1 (Java)
The following code is from a web application that allows users access to an interface through which they can update their password on the system. In this environment, user passwords can be managed using the Network Information System (NIS), which is commonly used on UNIX systems. When performing NIS updates, part of the process for updating passwords is to run a make command in the /var/yp …

Vulnerable:
```java
...
System.Runtime.getRuntime().exec("make");
...
```

The problem here is that the program does not specify an absolute path for make and does not clean its environment prior to executing the call to Runtime.exec(). If an attacker can modify the $PATH variable to point to a malicious binary called make and cause the program to be executed in their environment, then the malicious binary will be loaded …

### CWE-427 example 2 (Go)
In versions of Go prior to v1.19, the LookPath function would follow the conventions of the runtime OS and look for a program in the directories listed in the current path [REF-1325].

Vulnerable:
```go
func ExecuteGitCommand(name string, arg []string) error {
                            c := exec.Command(name, arg...)
                            var err error
                            c.Path, err = exec.LookPath(name)
                            if err != nil {
                                      return err
                        }
                     }
```

Therefore, Go would prioritize searching the current directory when the provided command name does not contain a directory separator and continued to search for programs even when the specified program name is empty. Consider the following where an application executes a git command to run on the system. An attacker could create a malicious repository with a file named ..exe and another file named git.exe. If git.exe is not found in the system PATH, then ..exe would execute [REF-1326].

### CWE-427 mitigations
- *Implementation:* When invoking other programs, specify those programs using fully-qualified pathnames. While this is an effective approach, code that uses fully-qualified pathnames might not be portable to other systems that do not use the same pathnames. The portability can be improved by locating the full-qualified paths in a centralized, easily-modifiable …
- *Implementation:* Remove or restrict all environment settings before invoking other programs. This includes the PATH environment variable, LD_LIBRARY_PATH, and other settings that identify the location of code libraries, and any application-specific search paths.
- *Implementation:* Check your search path before use and remove any elements that are likely to be unsafe, such as the current working directory or a temporary files directory. Since this is a denylist approach, it might not be a complete solution.
- *Implementation:* Use other functions that require explicit paths. Making use of any of the other readily available functions that require explicit paths is a safe way to avoid this problem. For example, system() in C does not require a full path since the shell can take care of finding the program using the PATH environment variable, while execl() and execv() …

### CWE-427 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-427 observed examples (real CVEs)
- CVE-2023-25815: Chain: a change in an underlying package causes the gettext function to use implicit initialization with a hard-coded path (CWE-1419) under the user-writable C:\ drive, introducing an untrusted …
- CVE-2022-4826: Go-based git extension on Windows can search for and execute a malicious "..exe" in a repository because Go searches the current working directory if git.exe is not found in the PATH
- CVE-2020-26284: A Static Site Generator built in Go, when running on Windows, searches the current working directory for a command, possibly allowing code execution using a malicious .exe or .bat file with the name …
- CVE-2022-24765: Windows-based fork of git creates a ".git" folder in the C: drive, allowing local attackers to create a .git folder with a malicious config file
- CVE-2019-1552: SSL package searches under "C:/usr/local" for configuration files and other critical data, but C:/usr/local might be world-writable.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-434: Unrestricted Upload of File with Dangerous Type

- **ID:** CWE-434
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** ASP.NET, Java, JavaScript, PHP, Python
- **Also known as:** Unrestricted File Upload
- **Look for in code:** `move_uploaded_file`, `$_FILES`, `file.save(`, `request.files`, `MultipartFile.transferTo`, `multer`, `req.files`, `extension check`, `content-type check`
- **Related:** ChildOf CWE-669 (Incorrect Resource Transfer Between Spheres); PeerOf CWE-351 (Insufficient Type Distinction); PeerOf CWE-436 (Interpretation Conflict); PeerOf CWE-430 (Deployment of Wrong Handler)

### CWE-434 description
The product allows the upload or transfer of dangerous file types that are automatically processed within its environment.

### CWE-434 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. Arbitrary code execution is possible if an uploaded file is interpreted and executed as code by the recipient. This is especially true for web-server extensions such as .asp and .php because these …

### CWE-434 example 1 (HTML, PHP)
The following code intends to allow a user to upload a picture to the web server. The HTML code that drives the form on the user end has an input field of type "file".

Fixed:
```html
<form action="upload_picture.php" method="post" enctype="multipart/form-data">
Choose a file to upload:
<input type="file" name="filename"/>
<br/>
<input type="submit" name="submit" value="Submit"/>
</form>
```
Vulnerable:
```php
// Define the target location where the picture being
// uploaded is going to be saved.
$target = "pictures/" . basename($_FILES['uploadedfile']['name']);
// Move the uploaded file to the new location.
if(move_uploaded_file($_FILES['uploadedfile']['tmp_name'], $target))
{
    echo "The picture has been successfully uploaded.";
}
else
{
    echo "There was an error uploading the picture, please try again.";
}
```

Once submitted, the form above sends the file to upload_picture.php on the web server. PHP stores the file in a temporary location until it is retrieved (or discarded) by the server side code. In this example, the file is moved to a more permanent pictures/ directory.

### CWE-434 example 2 (HTML, Java)
The following code demonstrates the unrestricted upload of a file with a Java servlet and a path traversal vulnerability. The action attribute of an HTML form is sending the upload file request to the Java servlet.

Fixed:
```html
<form action="FileUploadServlet" method="post" enctype="multipart/form-data">
Choose a file to upload:
<input type="file" name="filename"/>
<br/>
<input type="submit" name="submit" value="Submit"/>
</form>
```
Vulnerable:
```java
public class FileUploadServlet extends HttpServlet {
    ...
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        response.setContentType("text/html");
        PrintWriter out = response.getWriter();
        String contentType = request.getContentType();
        // the starting position of the boundary header
        int ind = contentType.indexOf("boundary=");
        String boundary = contentType.substring(ind+9);
        String pLine = new String();
        String uploadLocation = new String(UPLOAD_DIRECTORY_STRING); //Constant value
        // verify that content type is multipart form data
        if (contentType != null && contentType.indexOf("multipart/form-data") != -1) {
            // extract the filename from the Http header
            BufferedReader br = new BufferedReader(new InputStreamReader(request.getInputStream()));
            ...
            pLine = br.readLine();
            String filename = pLine.substring(pLine.lastIndexOf("\\"), pLine.lastIndexOf("\""));
            ...
            // output the file to the local upload directory
            try {
                BufferedWriter bw = new BufferedWriter(new FileWriter(uploadLocation+filename, true));
... (truncated)
```

When submitted the Java servlet's doPost method will receive the request, extract the name of the file from the Http request header, read the file contents from the request and output the file to the local upload directory. This code does not perform a check on the type of the file being uploaded (CWE-434). This could allow an attacker to upload any executable file or other file with malicious code. Additionally, the creation of the BufferedWriter object is subject to relative path traversal (CWE-23). Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory. Depending on the executing environment, the attacker may be able to specify …

### CWE-434 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Ensure that only one extension is used in the filename. Some web servers, including some versions of Apache, may process files based on inner extensions so that "filename.php.gif" is fed to the PHP interpreter.[REF-422] [REF-423]
- *Implementation:* When running on a web server that supports case-insensitive filenames, perform case-insensitive evaluations of the extensions that are provided.
- *Implementation:* Do not rely exclusively on sanity checks of file contents to ensure that the file is of the expected type and size. It may be possible for an attacker to hide code in some file segments that will still be executed by the server. For example, GIF images may contain a free-form comments field.

### CWE-434 detection
- *Dynamic Analysis with Automated Results Interpretation:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Web Application Scanner
- Web Services Scanner
- Database Scanners
- *Dynamic Analysis with Manual Results Interpretation:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Fuzz Tester
- Framework-based Fuzzer

### CWE-434 observed examples (real CVEs)
- CVE-2023-5227: PHP-based FAQ management app does not check the MIME type for uploaded images
- CVE-2001-0901: Web-based mail product stores ".shtml" attachments that could contain SSI
- CVE-2002-1841: PHP upload does not restrict file types
- CVE-2005-1868: upload and execution of .php file
- CVE-2005-1881: upload file with dangerous extension

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-444: Inconsistent Interpretation of HTTP Requests (HTTP Request Smuggling)

- **ID:** CWE-444
- **Abstraction:** Base
- **Also known as:** HTTP Request Smuggling, HTTP Response Smuggling, HTTP Smuggling
- **Look for in code:** `Content-Length and Transfer-Encoding`, `request smuggling`
- **Related:** ChildOf CWE-436 (Interpretation Conflict)

### CWE-444 description
The product acts as an intermediary HTTP agent (such as a proxy or firewall) in the data flow between two entities such as a client and server, but it does not interpret malformed HTTP requests or responses in ways that are consistent with how the messages will be processed by those entities that are at the ultimate destination.

HTTP requests or responses ("messages") can be malformed or unexpected in ways that cause web servers or clients to interpret the messages in different ways than intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, application firewalls, etc. For example, an adversary may be able to add duplicate or different header fields that a client or server might interpret as one set of messages, whereas the intermediary might interpret the same sequence of bytes as a different set of messages. For example, discrepancies can arise in how to handle duplicate headers like two Transfer-encoding (TE) or two Content-length (CL), or the malicious HTTP message will have …

### CWE-444 consequences
- **Integrity/Non-Repudiation/Access Control:** Unexpected State; Hide Activities; Bypass Protection Mechanism. An attacker could create HTTP messages to exploit a number of weaknesses including 1) the message can trick the web server to associate a URL with another URL's webpage and caching the contents of …

### CWE-444 example 1 (Java)
In the following example, a malformed HTTP request is sent to a website that includes a proxy server and a web server with the intent of poisoning the cache to associate one webpage with another malicious webpage.

Fixed:
```java
protected void processRequest(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
    // Set up response writer object
    ...
    try {
        // check for multiple content length headers
        Enumeration contentLengthHeaders = request.getHeaders("Content-Length");
        int count = 0;
        while (contentLengthHeaders.hasMoreElements()) {
            count++;
}
        if (count > 1) {
            // output error response
}
        else {
            // process request
}
} catch (Exception ex) {...}
}
```

When this request is sent to the proxy server, the proxy server parses the first four lines of the POST request and encounters the two "Content-Length" headers. The proxy server ignores the first header, so it assumes the request has a body of length 54 bytes. Therefore, it treats the data in the next three lines that contain exactly 54 bytes as … The original request is forwarded by the proxy server to the web server. Unlike the proxy, the web server uses the first "Content-Length" header and considers that the first POST request has no body.

### CWE-444 mitigations
- *Implementation:* Use a web server that employs a strict HTTP parsing procedure, such as Apache [REF-433].
- *Implementation:* Use only SSL communication.
- *Implementation:* Terminate the client session after each request.

### CWE-444 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-444 observed examples (real CVEs)
- CVE-2022-24766: SSL/TLS-capable proxy allows HTTP smuggling when used in tandem with HTTP/1.0 services, due to inconsistent interpretation and input sanitization of HTTP messages within the body of another message
- CVE-2021-37147: Chain: caching proxy server has improper input validation (CWE-20) of headers, allowing HTTP response smuggling (CWE-444) using an "LF line ending"
- CVE-2020-8287: Node.js platform allows request smuggling via two Transfer-Encoding headers
- CVE-2006-6276: Web servers allow request smuggling via inconsistent HTTP headers.
- CVE-2005-2088: HTTP server allows request smuggling with both a "Transfer-Encoding: chunked" header and a Content-Length header

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-451: User Interface (UI) Misrepresentation of Critical Information

- **ID:** CWE-451
- **Abstraction:** Class
- **Look for in code:** `UI misrepresentation`, `clickjacking`
- **Related:** ChildOf CWE-684 (Incorrect Provision of Specified Functionality); ChildOf CWE-221 (Information Loss or Omission); PeerOf CWE-346 (Origin Validation Error)

### CWE-451 description
The user interface (UI) does not properly represent critical information to the user, allowing the information - or its source - to be obscured or spoofed. This is often a component in phishing attacks.

### CWE-451 consequences
- **Non-Repudiation/Access Control:** Hide Activities; Bypass Protection Mechanism; Varies by Context. If an attacker can cause the UI to display erroneous data, or to otherwise convince the user to display information that appears to come from a trusted source, then the attacker could trick the user …

### CWE-451 mitigations
- *Implementation:* Perform data validation (e.g. syntax, length, etc.) before interpreting the data.
- *Architecture and Design:* Create a strategy for presenting information, and plan for how to display unusual characters.

### CWE-451 observed examples (real CVEs)
- CVE-2024-27936: Chain: JavaScript-based application removes ANSI escape sequences in a dialog that asks permission for a particular file, causing the wrong filename to be visually presented for user approval …
- CVE-2004-2227: Web browser's filename selection dialog only shows the beginning portion of long filenames, which can trick users into launching executables with dangerous extensions.
- CVE-2001-0398: Attachment with many spaces in filename bypasses "dangerous content" warning and uses different icon. Likely resultant.
- CVE-2001-0643: Misrepresentation and equivalence issue.
- CVE-2005-0593: Lock spoofing from several different weaknesses.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-454: External Initialization of Trusted Variables or Data Stores

- **ID:** CWE-454
- **Abstraction:** Base
- **Languages:** PHP
- **Look for in code:** `external initialization of trusted variable`
- **Related:** ChildOf CWE-1419 (Incorrect Initialization of Resource)

### CWE-454 description
The product initializes critical internal variables or data stores using inputs that can be modified by untrusted actors.

### CWE-454 consequences
- **Integrity:** Modify Application Data. If an attacker can initialize the variable incorrectly, this can influence what the product will do. The attacker could gain access to and modify sensitive data or system information.

### CWE-454 example 1 (Java)
In the Java example below, a system property controls the debug level of the application.

Vulnerable:
```java
int debugLevel = Integer.getInteger("com.domain.application.debugLevel").intValue();
```

If an attacker is able to modify the system property, then it may be possible to coax the application into divulging sensitive information by virtue of the fact that additional debug information is printed/exposed as the debug level increases.

### CWE-454 example 2 (PHP)
This code checks the HTTP POST request for a debug switch, and enables a debug mode if the switch is set.

Vulnerable:
```php
$debugEnabled = false;
if ($_POST["debug"] == "true"){
    $debugEnabled = true;
}
/.../
function login($username, $password){
    if($debugEnabled){
        echo 'Debug Activated';
        phpinfo();
        $isAdmin = True;
        return True;
}
}
```

Any user can activate the debug mode, gaining administrator privileges. An attacker may also use the information printed by the phpinfo() function to further exploit the system. This example also exhibits Information Exposure Through Debug Information (CWE-215).

### CWE-454 mitigations
- *Implementation:* A product system should be reluctant to trust variables that have been initialized outside of its trust boundary, especially if they are initialized by users. Ensure adequate checking (e.g. input validation) is performed when relying on input from outside a trust boundary.
- *Architecture and Design:* Avoid any external control of variables. If necessary, restrict the variables that can be modified using an allowlist, and use a different namespace or naming convention if possible.

### CWE-454 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-454 observed examples (real CVEs)
- CVE-2022-43468: WordPress module sets internal variables based on external inputs, allowing false reporting of the number of views
- CVE-2000-0959: Does not clear dangerous environment variables, enabling symlink attack.
- CVE-2001-0033: Specify alternate configuration directory in environment variable, enabling untrusted path.
- CVE-2001-0872: Dangerous environment variable not cleansed.
- CVE-2001-0084: Specify arbitrary modules using environment variable.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-457: Use of Uninitialized Variable

- **ID:** CWE-457
- **Abstraction:** Variant
- **Languages:** C, C++, PHP, Perl
- **Look for in code:** `uninitialized variable`, `uninitialized struct`
- **Related:** ChildOf CWE-908 (Use of Uninitialized Resource)

### CWE-457 description
The code uses a variable that has not been initialized, leading to unpredictable or unintended results.

### CWE-457 consequences
- **Confidentiality/Integrity/Availability/Other:** Varies by Context; Read Application Data. Uninitialized variables usually contain junk, which can not be trusted for consistency. Depending on the context, uninitialized variables could lead to denial of service conditions, or modify control …
- **Availability:** Alter Execution Logic; Unexpected State. This can cause a race condition if a lock variable check passes when it should not.
- **Authorization/Other:** Varies by Context. Strings that are not initialized are especially dangerous, since many functions expect a null at the end -- and only at the end -- of a string.

### CWE-457 example 1 (PHP)
This code prints a greeting using information stored in a POST request:

Vulnerable:
```php
if (isset($_POST['names'])) {
    $nameArray = $_POST['names'];
}
echo "Hello " . $nameArray['first'];
```

This code checks if the POST array 'names' is set before assigning it to the $nameArray variable. However, if the array is not in the POST request, $nameArray will remain uninitialized. This will cause an error when the array is accessed to print the greeting message, which could lead to further exploit.

### CWE-457 example 2 (C)
The following switch statement is intended to set the values of the variables aN and bN before they are used:

Vulnerable:
```c
int aN, Bn;
switch (ctl) {
    case -1:
        aN = 0;
        bN = 0;
        break;
    case 0:
        aN = i;
        bN = -i;
        break;
    case 1:
        aN = i + NEXT_SZ;
        bN = i - NEXT_SZ;
        break;
    default:
        aN = -1;
        aN = -1;
        break;
}
repaint(aN, bN);
```

In the default case of the switch statement, the programmer has accidentally set the value of aN twice. As a result, bN will have an undefined value. Most uninitialized variable issues result in general software reliability problems, but if attackers can intentionally trigger the use of an uninitialized variable, they might be able to launch a …

### CWE-457 mitigations
- *Implementation:* Ensure that critical variables are initialized before first use [REF-1485].
- *Implementation/Operation:* When using a language that does not require explicit declaration of variables, run or compile the software in a mode that reports undeclared or unknown variables. This may indicate the presence of a typographic error in the variable's name.
- *Build and Compilation:* Most compilers will complain about the use of uninitialized variables if warnings are turned on.
- *Architecture and Design:* Mitigating technologies such as safe string libraries and container abstractions could be introduced.

### CWE-457 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-457 observed examples (real CVEs)
- CVE-2019-15900: Chain: sscanf() call is used to check if a username and group exists, but the return value of sscanf() call is not checked (CWE-252), causing an uninitialized variable to be checked (CWE-457), …
- CVE-2008-3688: Chain: A denial of service may be caused by an uninitialized variable (CWE-457) allowing an infinite loop (CWE-835) resulting from a connection to an unresponsive server.
- CVE-2008-0081: Uninitialized variable leads to code execution in popular desktop application.
- CVE-2007-4682: Crafted input triggers dereference of an uninitialized object pointer.
- CVE-2007-3468: Crafted audio file triggers crash when an uninitialized variable is used.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-466: Return of Pointer Value Outside of Expected Range

- **ID:** CWE-466
- **Abstraction:** Base
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `return pointer out of range`
- **Related:** ChildOf CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-466 description
A function can return a pointer to memory that is outside of the buffer that the pointer is expected to reference.

### CWE-466 consequences
- **Confidentiality/Integrity:** Read Memory; Modify Memory

### CWE-466 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-467: Use of sizeof() on a Pointer Type

- **ID:** CWE-467
- **Abstraction:** Variant
- **Languages:** C, C++
- **Look for in code:** `sizeof(ptr)`, `sizeof(char *)`
- **Related:** ChildOf CWE-131 (Incorrect Calculation of Buffer Size)

### CWE-467 description
The code calls sizeof() on a pointer type, when the programmer intended to determine the size of the data that is being pointed to.

### CWE-467 consequences
- **Integrity/Confidentiality:** Modify Memory; Read Memory. This error can often cause one to allocate a buffer that is much smaller than what is needed, leading to resultant weaknesses such as buffer overflows.

### CWE-467 example 1 (C)
Care should be taken to ensure sizeof returns the size of the data structure itself, and not the size of the pointer to the data structure.

Vulnerable:
```c
double *foo;
...
foo = (double *)malloc(sizeof(foo));
```
Fixed:
```c
double *foo;
...
foo = (double *)malloc(sizeof(*foo));
```

In this example, sizeof(foo) returns the size of the pointer. In this example, sizeof(*foo) returns the size of the data structure and not the size of the pointer.

### CWE-467 example 2 (C)
This example defines a fixed username and password. The AuthenticateUser() function is intended to accept a username and a password from an untrusted user, and check to ensure that it matches the username and password. If the username and password match, AuthenticateUser() is intended to indicate that authentication succeeded.

Vulnerable:
```c
/* Ignore CWE-259 (hard-coded password) and CWE-309 (use of password system for authentication) for this example. */
char *username = "admin";
char *pass = "password";
int AuthenticateUser(char *inUser, char *inPass) {
    printf("Sizeof username = %d\n", sizeof(username));
    printf("Sizeof pass = %d\n", sizeof(pass));
    if (strncmp(username, inUser, sizeof(username))) {
        printf("Auth failure of username using sizeof\n");
        return(AUTH_FAIL);
}
    /* Because of CWE-467, the sizeof returns 4 on many platforms and architectures. */
    if (! strncmp(pass, inPass, sizeof(pass))) {
        printf("Auth success of password using sizeof\n");
        return(AUTH_SUCCESS);
}
    else {
        printf("Auth fail of password using sizeof\n");
        return(AUTH_FAIL);
}
}
int main (int argc, char **argv)
{
... (truncated)
```

In AuthenticateUser(), because sizeof() is applied to a parameter with an array type, the sizeof() call might return 4 on many modern architectures. As a result, the strncmp() call only checks the first four characters of the input password, resulting in a partial comparison (CWE-187), leading to improper authentication (CWE-287). Because only 4 characters are checked, this significantly reduces the search space for an attacker, making brute force attacks more feasible.

### CWE-467 mitigations
- *Implementation:* Use expressions such as "sizeof(*pointer)" instead of "sizeof(pointer)", unless you intend to run sizeof() on a pointer type to gain some platform independence or if you are allocating a variable on the stack.

### CWE-467 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-467 observed examples (real CVEs)
- CVE-2025-33132: Database utility uses sizeof() on a pointer type, leading to incorrect size calculation and a crash.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-470: Use of Externally-Controlled Input to Select Classes or Code (Reflection Injection)

- **ID:** CWE-470
- **Abstraction:** Base
- **Languages:** Interpreted, Java, PHP, Python
- **Also known as:** Reflection Injection, Unsafe Reflection
- **Look for in code:** `Class.forName(request`, `reflection with user class name`, `getattr(module, user`, `new $class`, `call_user_func($_GET`
- **Related:** ChildOf CWE-913 (Improper Control of Dynamically-Managed Code Resources); ChildOf CWE-610 (Externally Controlled Reference to a Resource in Another Sphere)

### CWE-470 description
The product uses external input with reflection to select which classes or code to use, but it does not sufficiently prevent the input from selecting improper classes or code.

An attacker could supply values to select unexpected classes or methods. If this occurs, then the attacker could create control flow paths that were not intended by the developer. These paths could bypass authentication or access control checks, or otherwise cause the product to behave in an unexpected manner. This situation becomes a doomsday scenario if the attacker can upload files into a location that appears on the product's classpath (CWE-427) or add new entries to the product's classpath (CWE-426). Under either of these conditions, the attacker can use reflection to introduce new, malicious behavior into the product.

### CWE-470 consequences
- **Integrity/Confidentiality/Availability/Other:** Execute Unauthorized Code or Commands; Alter Execution Logic. The attacker might be able to execute code that is not directly accessible to the attacker. Alternately, the attacker could call unexpected code in the wrong place or the wrong time, possibly …
- **Availability/Other:** DoS: Crash, Exit, or Restart; Other. The attacker might be able to use reflection to call the wrong code, possibly with unexpected arguments that violate the API (CWE-227). This could cause the product to exit or hang.
- **Confidentiality:** Read Application Data. By causing the wrong code to be invoked, the attacker might be able to trigger a runtime error that leaks sensitive information in the error message, such as CWE-536.

### CWE-470 example 1 (Java)
A common reason that programmers use the reflection API is to implement their own command dispatcher. The following example shows a command dispatcher that does not use reflection:

Fixed:
```java
String ctl = request.getParameter("ctl");
  Worker ao = null;
  if (ctl.equals("Add")) {
      ao = new AddCommand();
  }
  else if (ctl.equals("Modify")) {
      ao = new ModifyCommand();
  }
  else {
      throw new UnknownActionError();
}
  ao.doAction(request);
```
Vulnerable:
```java
String ctl = request.getParameter("ctl");
Class cmdClass = Class.forName(ctl + "Command");
Worker ao = (Worker) cmdClass.newInstance();
ao.doAction(request);
```
Vulnerable:
```java
   String ctl = request.getParameter("ctl");
   Class cmdClass = Class.forName(ctl + "Command");
   Worker ao = (Worker) cmdClass.newInstance();
   ao.checkAccessControl(request);
   ao.doAction(request);
```

The refactoring initially appears to offer a number of advantages. There are fewer lines of code, the if/else blocks have been entirely eliminated, and it is now possible to add new command types without modifying the command dispatcher. However, the refactoring allows an attacker to instantiate any object that implements the Worker interface. If …

### CWE-470 mitigations
- *Implementation:* Apply strict input validation by using allowlists or indirect selection to ensure that the user is only selecting allowable classes or code.
- *Architecture and Design:* Refactor your code to avoid using reflection.
- *Architecture and Design:* Do not use user-controlled inputs to select and load classes or code.

### CWE-470 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-470 observed examples (real CVEs)
- CVE-2018-1000613: Cryptography API uses unsafe reflection when deserializing a private key
- CVE-2004-2331: Database system allows attackers to bypass sandbox restrictions by using the Reflection API.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-471: Modification of Assumed-Immutable Data (MAID)

- **ID:** CWE-471
- **Abstraction:** Base
- **Look for in code:** `modify immutable data`
- **Related:** ChildOf CWE-664 (Improper Control of a Resource Through its Lifetime)

### CWE-471 description
The product does not properly protect an assumed-immutable element from being modified by an attacker.

### CWE-471 consequences
- **Integrity:** Modify Application Data. Common data types that are attacked are environment variables, web application parameters, and HTTP headers.
- **Integrity:** Unexpected State

### CWE-471 example 1 (Java)
In the code excerpt below, an array returned by a Java method is modified despite the fact that arrays are mutable.

Vulnerable:
```java
String[] colors = car.getAllPossibleColors();
colors[0] = "Red";
```

### CWE-471 mitigations
- *Architecture and Design/Operation/Implementation:* When the data is stored or transmitted through untrusted sources that could modify the data, implement integrity checks to detect unauthorized modification, or store/transmit the data in a trusted location that is free from external influence.

### CWE-471 observed examples (real CVEs)
- CVE-2002-1757: Relies on $PHP_SELF variable for authentication.
- CVE-2005-1905: Gain privileges by modifying assumed-immutable code addresses that are accessed by a driver.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-476: NULL Pointer Dereference

- **ID:** CWE-476
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, C#, C++, Go, Java, Python
- **Also known as:** NPD, null deref, NPE, nil pointer dereference
- **Look for in code:** `NULL`, `malloc return not checked`, `->`, `null pointer dereference`, `NullPointerException`
- **Related:** ChildOf CWE-710 (Improper Adherence to Coding Standards); ChildOf CWE-754 (Improper Check for Unusual or Exceptional Conditions)

### CWE-476 description
The product dereferences a pointer that it expects to be valid but is NULL.

### CWE-476 consequences
- **Availability:** DoS: Crash, Exit, or Restart. NULL pointer dereferences usually result in the failure of the process unless exception handling (on some platforms) is available and implemented. Even when exception handling is being used, it can …
- **Integrity/Confidentiality:** Execute Unauthorized Code or Commands; Read Memory; Modify Memory. In rare circumstances, when NULL is equivalent to the 0x0 memory address and privileged code can access it, then writing or reading memory is possible, which may lead to code execution.

### CWE-476 example 1 (C)
This example takes an IP address from a user, verifies that it is well formed and then looks up the hostname and copies it into a buffer.

Vulnerable:
```c
void host_lookup(char *user_supplied_addr){
    struct hostent *hp;
    in_addr_t *addr;
    char hostname[64];
    in_addr_t inet_addr(const char *cp);
    /*routine that ensures user_supplied_addr is in the right format for conversion */
    validate_addr_form(user_supplied_addr);
    addr = inet_addr(user_supplied_addr);
    hp = gethostbyaddr( addr, sizeof(struct in_addr), AF_INET);
    strcpy(hostname, hp->h_name);
}
```

If an attacker provides an address that appears to be well-formed, but the address does not resolve to a hostname, then the call to gethostbyaddr() will return NULL. Since the code does not check the return value from gethostbyaddr (CWE-252), a NULL pointer dereference (CWE-476) would then occur in the call to strcpy(). Note that this code is also vulnerable to a buffer overflow (CWE-119).

### CWE-476 example 2 (Java)
In the following code, the programmer assumes that the system always has a property named "cmd" defined. If an attacker can control the program's environment so that "cmd" is not defined, the program throws a NULL pointer exception when it attempts to call the trim() method.

Vulnerable:
```java
String cmd = System.getProperty("cmd");
cmd = cmd.trim();
```

### CWE-476 mitigations
- *Implementation:* For any pointers that could have been modified or provided from a function that can return NULL, check the pointer for NULL before use. When working with a multithreaded or otherwise asynchronous environment, ensure that proper locking APIs are used to lock before the check, and unlock when it has finished [REF-1484].
- *Implementation:* Check the results of all functions that return a value and verify that the value is non-null before acting upon it.
- *Implementation:* Explicitly initialize all variables and other data stores, either during declaration or just before the first usage.
- *Architecture and Design:* Identify all variables and data stores that receive information from external sources, and apply input validation to make sure that they are only initialized to expected values.

### CWE-476 detection
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …
- *Manual Dynamic Analysis:* Identify error conditions that are not likely to occur during normal usage and trigger them. For example, run the program under low memory conditions, run with insufficient privileges or permissions, interrupt a transaction before it is completed, …

### CWE-476 observed examples (real CVEs)
- CVE-2024-41130: C++ library for LLM inference has NULL pointer dereference if a read operation fails
- CVE-2005-3274: race condition causes a table to be corrupted if a timer activates while it is being modified, leading to resultant NULL dereference; also involves locking.
- CVE-2002-1912: large number of packets leads to NULL dereference
- CVE-2005-0772: packet with invalid error status value triggers NULL dereference
- CVE-2009-4895: Chain: race condition for an argument value, possibly resulting in NULL dereference

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-480: Use of Incorrect Operator

- **ID:** CWE-480
- **Abstraction:** Base
- **Languages:** C, C++, Perl
- **Look for in code:** `if (a = b)`, `& instead of &&`
- **Related:** ChildOf CWE-670 (Always-Incorrect Control Flow Implementation)

### CWE-480 description
The product accidentally uses the wrong operator, which changes the logic in security-relevant ways.

### CWE-480 consequences
- **Other:** Alter Execution Logic. This weakness can cause unintended logic to be executed and other unexpected application behavior.

### CWE-480 example 1 (C, C#)
The following C/C++ and C# examples attempt to validate an int input parameter against the integer value 100.

Vulnerable:
```c
int isValid(int value) {
    if (value=100) {
        printf("Value is valid\n");
        return(1);
}
    printf("Value is not valid\n");
    return(0);
}
```
Vulnerable:
```csharp
bool isValid(int value) {
    if (value=100) {
        Console.WriteLine("Value is valid.");
        return true;
}
    Console.WriteLine("Value is not valid.");
    return false;
}
```

However, the expression to be evaluated in the if statement uses the assignment operator "=" rather than the comparison operator "==". The result of using the assignment operator instead of the comparison operator causes the int variable to be reassigned locally and the expression in the if statement will always evaluate to the value on the right …

### CWE-480 example 2 (C)
The following C/C++ example shows a simple implementation of a stack that includes methods for adding and removing integer values from the stack. The example uses pointers to add and remove integer values to the stack array variable.

Vulnerable:
```c
#define SIZE 50
int *tos, *p1, stack[SIZE];
void push(int i) {
    p1++;
    if(p1==(tos+SIZE)) {
        // Print stack overflow error message and exit
}
    *p1 == i;
}
int pop(void) {
    if(p1==tos) {
        // Print stack underflow error message and exit
}
    p1--;
    return *(p1+1);
}
int main(int argc, char *argv[]) {
    // initialize tos and p1 to point to the top of stack
    tos = stack;
    p1 = stack;
    // code to add and remove items from stack
    ...
... (truncated)
```

The push method includes an expression to assign the integer value to the location in the stack pointed to by the pointer variable. However, this expression uses the comparison operator "==" rather than the assignment operator "=". The result of using the comparison operator instead of the assignment operator causes erroneous values to be entered into the stack and can cause unexpected results.

### CWE-480 detection
- *Automated Static Analysis:* This weakness can be found easily using static analysis. However in some cases an operator might appear to be incorrect, but is actually correct and reflects unusual logic within the program.
- *Manual Static Analysis:* This weakness can be found easily using static analysis. However in some cases an operator might appear to be incorrect, but is actually correct and reflects unusual logic within the program.

### CWE-480 observed examples (real CVEs)
- CVE-2022-3979: Chain: data visualization program written in PHP uses the "!=" operator instead of the type-strict "!==" operator (CWE-480) when validating hash values, potentially leading to an incorrect type …
- CVE-2021-3116: Chain: Python-based HTTP Proxy server uses the wrong boolean operators (CWE-480) causing an incorrect comparison (CWE-697) that identifies an authN failure if all three conditions are met instead of …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-481: Assigning instead of Comparing

- **ID:** CWE-481
- **Abstraction:** Variant
- **Languages:** C, C#, C++, Java
- **Look for in code:** `= instead of ==`
- **Related:** ChildOf CWE-480 (Use of Incorrect Operator); CanPrecede CWE-697 (Incorrect Comparison)

### CWE-481 description
The code uses an operator for assignment when the intention was to perform a comparison.

### CWE-481 consequences
- **Other:** Alter Execution Logic

### CWE-481 example 1 (C, C#)
The following C/C++ and C# examples attempt to validate an int input parameter against the integer value 100.

Vulnerable:
```c
int isValid(int value) {
    if (value=100) {
        printf("Value is valid\n");
        return(1);
}
    printf("Value is not valid\n");
    return(0);
}
```
Vulnerable:
```csharp
bool isValid(int value) {
    if (value=100) {
        Console.WriteLine("Value is valid.");
        return true;
}
    Console.WriteLine("Value is not valid.");
    return false;
}
```

However, the expression to be evaluated in the if statement uses the assignment operator "=" rather than the comparison operator "==". The result of using the assignment operator instead of the comparison operator causes the int variable to be reassigned locally and the expression in the if statement will always evaluate to the value on the right …

### CWE-481 example 2 (C)
In this example, we show how assigning instead of comparing can impact code when values are being passed by reference instead of by value. Consider a scenario in which a string is being processed from user input. Assume the string has already been formatted such that different user inputs are concatenated with the colon character. When the processString function is called, the test for the colon …

Vulnerable:
```c
void processString (char *str) {
    int i;
    for(i=0; i<strlen(str); i++) {
        if (isalnum(str[i])){
            processChar(str[i]);
}
        else if (str[i] = ':') {
            movingToNewInput();}
}
}
}
```

### CWE-481 mitigations
- *Implementation:* Place constants on the left. If one attempts to assign a constant with a variable, the compiler will produce an error.

### CWE-481 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Static Analysis - Source Code:* An Integrated Development Environment (IDE) or linter can report or highlight this weakness.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-483: Incorrect Block Delimitation

- **ID:** CWE-483
- **Abstraction:** Base
- **Languages:** C, C++
- **Look for in code:** `missing braces`, `goto fail`
- **Related:** ChildOf CWE-670 (Always-Incorrect Control Flow Implementation)

### CWE-483 description
The code does not explicitly delimit a block that is intended to contain 2 or more statements.

### CWE-483 consequences
- **Confidentiality/Integrity/Availability:** Alter Execution Logic. This is a general logic error that will often lead to obviously-incorrect behaviors that are quickly noticed and fixed. In lightly tested or untested code, this error may be introduced it into a …

### CWE-483 example 1 (C)
In this example, the programmer has indented the statements to call Do_X() and Do_Y(), as if the intention is that these functions are only called when the condition is true. However, because there are no braces to signify the block, Do_Y() will always be executed, even if the condition is false.

Vulnerable:
```c
if (condition==true)
    Do_X();
    Do_Y();
```

This might not be what the programmer intended. When the condition is critical for security, such as in making a security decision or detecting a critical error, this may produce a vulnerability.

### CWE-483 example 2 (C)
In this example, the programmer has indented the Do_Y() statement as if the intention is that the function should be associated with the preceding conditional and should only be called when the condition is true. However, because Do_X() was called on the same line as the conditional and there are no braces to signify the block, Do_Y() will always be executed, even if the condition is false.

Vulnerable:
```c
if (condition==true) Do_X();
    Do_Y();
```

This might not be what the programmer intended. When the condition is critical for security, such as in making a security decision or detecting a critical error, this may produce a vulnerability.

### CWE-483 mitigations
- *Implementation:* Always use explicit block delimitation and use static-analysis technologies to enforce this practice.

### CWE-483 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-483 observed examples (real CVEs)
- CVE-2014-1266: Chain: incorrect "goto" in Apple SSL product bypasses certificate validation, allowing Adversary-in-the-Middle (AITM) attack (Apple "goto fail" bug). CWE-705 (Incorrect Control Flow Scoping) -> …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-484: Omitted Break Statement in Switch

- **ID:** CWE-484
- **Abstraction:** Base
- **Languages:** C, C#, C++, Java, PHP
- **Look for in code:** `missing break in switch`
- **Related:** ChildOf CWE-710 (Improper Adherence to Coding Standards); ChildOf CWE-670 (Always-Incorrect Control Flow Implementation)

### CWE-484 description
The product omits a break statement within a switch or similar construct, causing code associated with multiple conditions to execute. This can cause problems when the programmer only intended to execute code associated with one condition.

### CWE-484 consequences
- **Other:** Alter Execution Logic. This weakness can cause unintended logic to be executed and other unexpected application behavior. It can lead to critical code executing in situations where it should not.

### CWE-484 example 1 (C, Java)
In both of these examples, a message is printed based on the month passed into the function:

Vulnerable:
```java
public void printMessage(int month){
    switch (month) {
        case 1: print("January");
        case 2: print("February");
        case 3: print("March");
        case 4: print("April");
        case 5: print("May");
        case 6: print("June");
        case 7: print("July");
        case 8: print("August");
        case 9: print("September");
        case 10: print("October");
        case 11: print("November");
        case 12: print("December");
}
    println(" is a great month");
}
```
Vulnerable:
```c
void printMessage(int month){
    switch (month) {
        case 1: printf("January");
        case 2: printf("February");
        case 3: printf("March");
        case 4: printf("April");
        case 5: printf("May");
        case 6: printf("June");
        case 7: printf("July");
        case 8: printf("August");
        case 9: printf("September");
        case 10: printf("October");
        case 11: printf("November");
        case 12: printf("December");
}
    printf(" is a great month");
}
```

Both examples do not use a break statement after each case, which leads to unintended fall-through behavior. For example, calling "printMessage(10)" will result in the text "OctoberNovemberDecember is a great month" being printed.

### CWE-484 mitigations
- *Implementation:* Omitting a break statement so that one may fall through is often indistinguishable from an error, and therefore should be avoided. If you need to use fall-through capabilities, make sure that you have clearly documented this within the switch statement, and ensure that you have examined all the logical possibilities.
- *Implementation:* The functionality of omitting a break statement could be clarified with an if statement. This method is much safer.

### CWE-484 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-494: Download of Code Without Integrity Check

- **ID:** CWE-494
- **Abstraction:** Base
- **Look for in code:** `download and execute without integrity check`, `curl | sh`
- **Related:** ChildOf CWE-345 (Insufficient Verification of Data Authenticity); ChildOf CWE-669 (Incorrect Resource Transfer Between Spheres)

### CWE-494 description
The product downloads source code or an executable from a remote location and executes the code without sufficiently verifying the origin and integrity of the code.

### CWE-494 consequences
- **Integrity/Availability/Confidentiality/Other:** Execute Unauthorized Code or Commands; Alter Execution Logic; Other. An attacker can execute malicious code by compromising the host server, performing DNS spoofing, or modifying the code in transit. Executing untrusted code could compromise the control flow of the …

### CWE-494 example 1 (Java)
This example loads an external class from a local subdirectory.

Vulnerable:
```java
URL[] classURLs= new URL[]{
    new URL("file:subdir/")
};
URLClassLoader loader = new URLClassLoader(classURLs);
Class loadedClass = Class.forName("loadMe", true, loader);
```

This code does not ensure that the class loaded is the intended one, for example by verifying the class's checksum. An attacker may be able to modify the class file to execute malicious code.

### CWE-494 example 2 (PHP)
This code includes an external script to get database credentials, then authenticates a user against the database, allowing access to the application.

Vulnerable:
```php
//assume the password is already encrypted, avoiding CWE-312
function authenticate($username,$password){
    include("http://external.example.com/dbInfo.php");
    //dbInfo.php makes $dbhost, $dbuser, $dbpass, $dbname available
    mysql_connect($dbhost, $dbuser, $dbpass) or die ('Error connecting to mysql');
    mysql_select_db($dbname);
    $query = 'Select * from users where username='.$username.' And password='.$password;
    $result = mysql_query($query);
    if(mysql_numrows($result) == 1){
        mysql_close();
        return true;
}
    else{
        mysql_close();
        return false;
}
}
```

This code does not verify that the external domain accessed is the intended one. An attacker may somehow cause the external domain name to resolve to an attack server, which would provide the information for a false database. The attacker may then steal the usernames and encrypted passwords from real user login attempts, or simply allow themself … This example is also vulnerable to an Adversary-in-the-Middle AITM (CWE-300) attack.

### CWE-494 mitigations
- *Implementation:* Perform proper forward and reverse DNS lookups to detect DNS spoofing.
- *Architecture and Design/Operation:* Encrypt the code with a reliable encryption scheme before transmitting.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482]. Speficially, it may be helpful to use tools or frameworks to perform integrity checking on the transmitted code.
- When providing the code that is to be downloaded, such as for automatic updates of …
- *Architecture and Design/Operation:* Run your code using the lowest privileges that are required to accomplish the necessary tasks [REF-76]. If possible, create isolated accounts with limited privileges that are only used for a single task. That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment. For example, database …

### CWE-494 detection
- *Manual Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session. Specifically, manual …
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-494 observed examples (real CVEs)
- CVE-2019-9534: Satellite phone does not validate its firmware image.
- CVE-2021-22909: Chain: router's firmware update procedure uses curl with "-k" (insecure) option that disables certificate validation (CWE-295), allowing adversary-in-the-middle (AITM) compromise with a malicious …
- CVE-2008-3438: OS does not verify authenticity of its own updates.
- CVE-2008-3324: online poker client does not verify authenticity of its own updates.
- CVE-2001-1125: anti-virus product does not verify automatic updates for itself.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-502: Deserialization of Untrusted Data

- **ID:** CWE-502
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C#, Java, JavaScript, PHP, Python, Ruby
- **Also known as:** Marshaling/Marshalling, Unmarshaling/Unmarshalling, Pickling, Unpickling, PHP Object Injection
- **Look for in code:** `pickle.loads`, `pickle.load`, `cPickle`, `yaml.load(`, `yaml.unsafe_load`, `marshal.loads`, `shelve`, `jsonpickle.decode`, `dill.loads`, `ObjectInputStream`, `readObject(`, `XMLDecoder`, `XStream.fromXML`, `enableDefaultTyping`, `SnakeYAML new Yaml().load`, `unserialize(`, `phar://`, `node-serialize`, `funcster`, `BinaryFormatter`, `TypeNameHandling.All`
- **Related:** ChildOf CWE-913 (Improper Control of Dynamically-Managed Code Resources); PeerOf CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)

### CWE-502 description
The product deserializes untrusted data without sufficiently ensuring that the resulting data will be valid.

### CWE-502 consequences
- **Integrity:** Modify Application Data; Unexpected State. Attackers can modify unexpected objects or data that was assumed to be safe from modification. Deserialized data or code could be modified without using the provided accessor functions, or unexpected …
- **Availability:** DoS: Resource Consumption (CPU). If a function is making an assumption on when to terminate, based on a sentry in a string, it could easily never terminate.
- **Other:** Varies by Context. The consequences can vary widely, because it depends on which objects or methods are being deserialized, and how they are used. Making an assumption that the code in the deserialized object is valid …

### CWE-502 example 1 (Java)
This code snippet deserializes an object from a file and uses it as a UI button:

Vulnerable:
```java
try {
    File file = new File("object.obj");
    ObjectInputStream in = new ObjectInputStream(new FileInputStream(file));
    javax.swing.JButton button = (javax.swing.JButton) in.readObject();
    in.close();
}
```
Fixed:
```java
private final void readObject(ObjectInputStream in) throws java.io.IOException {
throw new java.io.IOException("Cannot be deserialized"); }
```

This code does not attempt to verify the source or contents of the file before deserializing it. An attacker may be able to replace the intended file with a file that contains arbitrary malicious code which will be executed when the button is pressed.

### CWE-502 example 2 (Python)
In Python, the Pickle library handles the serialization and deserialization processes. In this example derived from [REF-467], the code receives and parses data, and afterwards tries to authenticate a user based on validating a token.

Vulnerable:
```python
try {
    class ExampleProtocol(protocol.Protocol):
    def dataReceived(self, data):
    # Code that would be here would parse the incoming data
    # After receiving headers, call confirmAuth() to authenticate
    def confirmAuth(self, headers):
    try:
    token = cPickle.loads(base64.b64decode(headers['AuthToken']))
    if not check_hmac(token['signature'], token['data'], getSecretKey()):
    raise AuthFail
    self.secure_data = token['data']
    except:
    raise AuthFail
}
```

Unfortunately, the code does not verify that the incoming data is legitimate. An attacker can construct a illegitimate, serialized object "AuthToken" that instantiates one of Python's subprocesses to execute arbitrary commands. For instance,the attacker could construct a pickle that leverages Python's subprocess module, which spawns new processes …

### CWE-502 mitigations
- *Implementation:* When deserializing data, populate a new object rather than just deserializing. The result is that the data flows through safe input validation and that the functions are safe.
- *Implementation:* Explicitly define a final object() to prevent deserialization.
- *Implementation:* Avoid having unnecessary types or gadgets (a sequence of instances and method invocations that can self-execute during the deserialization process, often found in libraries) available that can be leveraged for malicious ends. This limits the potential for unintended or unauthorized types and gadgets to be leveraged by the attacker. Add only …
- *Architecture and Design/Implementation:* If available, use the signing/sealing features of the programming language to assure that deserialized data has not been tainted. For example, a hash-based message authentication code (HMAC) could be used to ensure that data has not been modified.

### CWE-502 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-502 observed examples (real CVEs)
- CVE-2024-37052: insecure deserialization in platform for managing AI/ML applications and models allows code execution via a crafted pickled object in a model file
- CVE-2024-37288: deserialization of untrusted YAML data in dashboard for data query and visualization of Elasticsearch data
- CVE-2024-9314: PHP object injection in WordPress plugin for AI-based SEO
- CVE-2019-12799: Chain: bypass of untrusted deserialization issue (CWE-502) by using an assumed-trusted class (CWE-183)
- CVE-2015-8103: Deserialization issue in commonly-used Java library allows remote execution.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-521: Weak Password Requirements

- **ID:** CWE-521
- **Abstraction:** Base
- **Look for in code:** `weak password policy`
- **Related:** ChildOf CWE-1391 (Use of Weak Credentials)

### CWE-521 description
The product does not require that users should have strong passwords.

### CWE-521 consequences
- **Access Control:** Gain Privileges or Assume Identity. An attacker could easily guess user passwords and gain access user accounts.

### CWE-521 mitigations
- *Implementation:* Consider implementing a password complexity meter to inform users when a chosen password meets the required attributes.
- *Implementation:* Previously, "password expiration" was widely advocated as a defense-in-depth approach to minimize the risk of weak passwords, and it has become a common practice. Password expiration requires a password to be changed within a fixed time window (such as every 90 days). However, this approach has significant limitations in the current threat …
- *Architecture and Design:* A product's design should require adherence to an appropriate password policy. Specific password requirements depend strongly on contextual factors, but it is recommended to contain the following attributes:
- Enforcement of a minimum and maximum length
- Restrictions against password reuse
- Restrictions against using common passwords
- …
- *Architecture and Design:* Consider a second authentication factor beyond the password, which prevents the password from being a single point of failure. See CWE-308 for further information.

### CWE-521 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-521 observed examples (real CVEs)
- CVE-2020-4574: key server application does not require strong passwords

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-522: Insufficiently Protected Credentials

- **ID:** CWE-522
- **Abstraction:** Class
- **Look for in code:** `plaintext password storage`, `credentials in cookie`
- **Related:** ChildOf CWE-1390 (Weak Authentication); ChildOf CWE-668 (Exposure of Resource to Wrong Sphere)

### CWE-522 description
The product transmits or stores authentication credentials, but it uses an insecure method that is susceptible to unauthorized interception and/or retrieval.

### CWE-522 consequences
- **Access Control:** Gain Privileges or Assume Identity. An attacker could gain access to user accounts and access sensitive data used by the user accounts.

### CWE-522 example 1 (PHP)
This code changes a user's password.

Vulnerable:
```php
$user = $_GET['user'];
$pass = $_GET['pass'];
$checkpass = $_GET['checkpass'];
if ($pass == $checkpass) {
    SetUserPassword($user, $pass);
}
```

While the code confirms that the requesting user typed the same new password twice, it does not confirm that the user requesting the password change is the same user whose password will be changed. An attacker can request a change of another user's password and gain control of the victim's account.

### CWE-522 example 2 (Java)
The following code reads a password from a properties file and uses the password to connect to a database.

Vulnerable:
```java
...
Properties prop = new Properties();
prop.load(new FileInputStream("config.properties"));
String password = prop.getProperty("password");
DriverManager.getConnection(url, usr, password);
...
```

This code will run successfully, but anyone who has access to config.properties can read the value of password. If a devious employee has access to this information, they can use it to break into the system.

### CWE-522 mitigations
- *Implementation:* Use industry standards to protect the credentials (e.g. LDAP, keystore, etc.).
- *Architecture and Design:* Use an appropriate security mechanism to protect the credentials.
- *Architecture and Design:* Make appropriate use of cryptography to protect the credentials.

### CWE-522 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-522 observed examples (real CVEs)
- CVE-2022-30018: A messaging platform serializes all elements of User/Group objects, making private information available to adversaries
- CVE-2022-29959: Initialization file contains credentials that can be decoded using a "simple string transformation"
- CVE-2022-35411: Python-based RPC framework enables pickle functionality by default, allowing clients to unpickle untrusted data.
- CVE-2022-29519: Programmable Logic Controller (PLC) sends sensitive information in plaintext, including passwords and session tokens.
- CVE-2022-30312: Building Controller uses a protocol that transmits authentication credentials in plaintext.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-532: Insertion of Sensitive Information into Log File

- **ID:** CWE-532
- **Abstraction:** Base
- **Languages:** Go, Python
- **Look for in code:** `log password`, `logger.debug(token`
- **Related:** ChildOf CWE-538 (Insertion of Sensitive Information into Externally-Accessible File or Directory)

### CWE-532 description
The product writes sensitive information to a log file.

### CWE-532 consequences
- **Confidentiality:** Read Application Data. Logging sensitive user data, full path names, or system information often provides attackers with an additional, less-protected path to acquiring the information.

### CWE-532 example 1 (Java)
In the following code snippet, a user's full name and credit card number are written to a log file.

Vulnerable:
```java
logger.info("Username: " + usernme + ", CCN: " + ccn);
```

### CWE-532 example 2 (Java)
This code stores location information about the current user:

Vulnerable:
```java
locationClient = new LocationClient(this, this, this);
locationClient.connect();
currentUser.setLocation(locationClient.getLastLocation());
...
catch (Exception e) {
    AlertDialog.Builder builder = new AlertDialog.Builder(this);
    builder.setMessage("Sorry, this application has experienced an error.");
    AlertDialog alert = builder.create();
    alert.show();
    Log.e("ExampleActivity", "Caught exception: " + e + " While on User:" + User.toString());
}
```

When the application encounters an exception it will write the user object to the log. Because the user object contains location information, the user's location is also written to the log.

### CWE-532 mitigations
- *Implementation:* Adjust configurations appropriately when software is transitioned from a debug state to production.
- *Architecture and Design/Implementation:* Consider seriously the sensitivity of the information written into log files. Do not write secrets into the log files.

### CWE-532 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-532 observed examples (real CVEs)
- CVE-2017-9615: verbose logging stores admin credentials in a world-readable log file
- CVE-2018-1999036: SSH password for private key stored in build log

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
