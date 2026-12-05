# CWE weakness cards CWE-215 to CWE-327


## CWE-215: Insertion of Sensitive Information Into Debugging Code

- **ID:** CWE-215
- **Abstraction:** Base
- **Look for in code:** `DEBUG = True`, `app.run(debug=True)`
- **Related:** ChildOf CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)

### CWE-215 description
The product inserts sensitive information into debugging code.

### CWE-215 consequences
- **Confidentiality:** Read Application Data. Sensitive information could be exposed if the debugging code is not disabled in production.

### CWE-215 example 1 (JSP)
The following program changes its behavior based on a debug flag.

Vulnerable:
```jsp
<% if (Boolean.getBoolean("debugEnabled")) {
    %>
    User account number: <%= acctNo %>
    <%
    } %>
```

The code writes sensitive debug information to the client browser if the "debugEnabled" flag is set to true .

### CWE-215 mitigations
- *Implementation:* Do not leave debug statements that could be executed in the source code. Ensure that all debug information is eradicated before releasing the software.
- *Architecture and Design:* Compartmentalize the system to have "safe" areas where trust boundaries can be unambiguously drawn. Do not allow sensitive data to go outside of the trust boundary and always be careful when interfacing with a compartment outside of the safe area. Ensure that appropriate compartmentalization is built into the system design, and the …

### CWE-215 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-215 observed examples (real CVEs)
- CVE-2004-2268: Password exposed in debug information.
- CVE-2002-0918: CGI script includes sensitive information in debug messages when an error is triggered.
- CVE-2003-1078: FTP client with debug option enabled shows password to the screen.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-242: Use of Inherently Dangerous Function

- **ID:** CWE-242
- **Abstraction:** Base
- **Languages:** C, C++
- **Look for in code:** `gets(`, `getwd`, `mktemp`
- **Related:** ChildOf CWE-1177 (Use of Prohibited Code)

### CWE-242 description
The product calls a function that can never be guaranteed to work safely, regardless of how it is used.

### CWE-242 consequences
- **Other:** Varies by Context. The consequences vary depending on the behavior of the affected function.
- **Other:** Modify Memory. Some functions can be subject to buffer overflows. For example, an attacker can easily send arbitrarily-sized input to gets() and overflow the destination buffer. In C++, an attacker can easily send …

### CWE-242 example 1 (C)
The code below calls gets() to read information into a buffer.

Vulnerable:
```c
char buf[BUFSIZE];
gets(buf);
```

The gets() function in C is inherently unsafe.

### CWE-242 example 2 (C)
The code below calls the gets() function to read in data from the command line.

Vulnerable:
```c
    char buf[24];
    printf("Please enter your name and press <Enter>\n");
    gets(buf);
    ...
}
```

However, gets() is inherently unsafe, because it copies all input from STDIN to the buffer without checking size. This allows the user to provide a string that is larger than the buffer size, resulting in an overflow condition.

### CWE-242 mitigations
- *Build and Compilation/Implementation:* Identify a list of prohibited API functions and prohibit developers from using these functions, providing safer alternatives. In some cases, automatic code analysis tools or the compiler can be instructed to spot use of prohibited functions, such as the "banned.h" include file from Microsoft's SDL. [REF-554] [REF-1009] [REF-7]

### CWE-242 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-242 observed examples (real CVEs)
- CVE-2007-4004: FTP client uses inherently insecure gets() function and is setuid root on some systems, allowing buffer overflow

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-250: Execution with Unnecessary Privileges

- **ID:** CWE-250
- **Abstraction:** Base
- **Languages:** Python
- **Also known as:** Excessive Agency
- **Look for in code:** `run as root`, `excessive privilege`
- **Related:** ChildOf CWE-269 (Improper Privilege Management); ChildOf CWE-657 (Violation of Secure Design Principles)

### CWE-250 description
The product performs an operation at a privilege level that is higher than the minimum level required, which creates new weaknesses or amplifies the consequences of other weaknesses.

### CWE-250 consequences
- **Confidentiality/Integrity/Availability/Access Control:** Gain Privileges or Assume Identity; Execute Unauthorized Code or Commands; Read Application Data; DoS: Crash, Exit, or Restart. An attacker will be able to gain access to any resources that are allowed by the extra privileges. Common results include executing code, disabling services, and reading restricted data. New …

### CWE-250 example 1 (Python)
This code temporarily raises the program's privileges to allow creation of a new user folder.

Vulnerable:
```python
def makeNewUserDir(username):
    if invalidUsername(username):
        #avoid CWE-22 and CWE-78
        print('Usernames cannot contain invalid characters')
        return False
    try:
        raisePrivileges()
        os.mkdir('/home/' + username)
        lowerPrivileges()
    except OSError:
        print('Unable to create new user directory for user:' + username)
        return False
    return True
```

While the program only raises its privilege level to create the folder and immediately lowers it again, if the call to os.mkdir() throws an exception, the call to lowerPrivileges() will not occur. As a result, the program is indefinitely operating in a raised privilege state, possibly allowing further exploitation to occur.

### CWE-250 example 2 (C)
The following code calls chroot() to restrict the application to a subset of the filesystem below APP_HOME in order to prevent an attacker from using the program to gain unauthorized access to files located elsewhere. The code then opens a file specified by the user and processes the contents of the file.

Vulnerable:
```c
chroot(APP_HOME);
chdir("/");
FILE* data = fopen(argv[1], "r+");
...
```

Constraining the process inside the application's home directory before opening any files is a valuable security measure. However, the absence of a call to setuid() with some non-zero value means the application is continuing to operate with unnecessary root privileges. Any successful exploit carried out by an attacker against the application can …

### CWE-250 mitigations
- *Implementation:* Perform extensive input validation for any privileged code that must be exposed to the user and reject anything that does not fit your strict requirements.
- *Implementation:* When dropping privileges, ensure that they have been dropped successfully to avoid CWE-273. As protection mechanisms in the environment get stronger, privilege-dropping calls may fail even if it seems like they would always succeed.
- *Implementation:* If circumstances force you to run with extra privileges, then determine the minimum access level necessary. First identify the different permissions that the software and its users will need to perform their actions, such as file read and write permissions, network socket permissions, and so forth. Then explicitly allow those actions while denying …
- *Architecture and Design/Operation:* Run your code using the lowest privileges that are required to accomplish the necessary tasks [REF-76]. If possible, create isolated accounts with limited privileges that are only used for a single task. That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment. For example, database …

### CWE-250 detection
- *Manual Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session.
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Compare binary / bytecode to application permission manifest Cost effective for partial coverage:
- Bytecode Weakness Analysis - including …

### CWE-250 observed examples (real CVEs)
- CVE-2007-4217: FTP client program on a certain OS runs with setuid privileges and has a buffer overflow. Most clients do not need extra privileges, so an overflow is not a vulnerability for those clients.
- CVE-2008-1877: Program runs with privileges and calls another program with the same privileges, which allows read of arbitrary files.
- CVE-2007-5159: OS incorrectly installs a program with setuid privileges, allowing users to gain privileges.
- CVE-2008-4638: Composite: application running with high privileges (CWE-250) allows user to specify a restricted file to process, which generates a parsing error that leaks the contents of the file (CWE-209).
- CVE-2008-0162: Program does not drop privileges before calling another program, allowing code execution.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-252: Unchecked Return Value

- **ID:** CWE-252
- **Abstraction:** Base
- **Languages:** C, Python
- **Look for in code:** `return value ignored`, `setuid( unchecked`, `read( unchecked`
- **Related:** ChildOf CWE-754 (Improper Check for Unusual or Exceptional Conditions); CanPrecede CWE-476 (NULL Pointer Dereference)

### CWE-252 description
The product does not check the return value from a method or function.

### CWE-252 consequences
- **Availability/Integrity:** Unexpected State; Varies by Context; DoS: Crash, Exit, or Restart. The product could be prevented from detecting unexpected states and conditions, placing the product into a state that could lead to a crash or other unintended behaviors.
- **Access Control:** Bypass Protection Mechanism. If the method/function is used for a protection mechanism, then an unchecked return value could prevent the code from being able to see if the protection mechanism fails. For example, if the program …

### CWE-252 example 1 (C)
Consider the following code segment:

Vulnerable:
```c
char buf[10], cp_buf[10];
fgets(buf, 10, stdin);
strcpy(cp_buf, buf);
```

The programmer expects that when fgets() returns, buf will contain a null-terminated string of length 9 or less. But if an I/O error occurs, fgets() will not null-terminate buf. Furthermore, if the end of the file is reached before any characters are read, fgets() returns without writing anything to buf. In both of these situations, fgets() …

### CWE-252 example 2 (C)
In the following example, it is possible to request that memcpy move a much larger segment of memory than assumed:

Vulnerable:
```c
int returnChunkSize(void *) {
    /* if chunk info is valid, return the size of usable memory,
    * else, return -1 to indicate an error
    */
    ...
}
int main() {
    ...
    memcpy(destBuf, srcBuf, (returnChunkSize(destBuf)-1));
    ...
}
```

If returnChunkSize() happens to encounter an error it will return -1. Notice that the return value is not checked before the memcpy operation (CWE-252), so -1 can be passed as the size argument to memcpy() (CWE-805). Because memcpy() assumes that the value is unsigned, it will be interpreted as MAXINT-1 (CWE-195), and therefore will copy far more …

### CWE-252 mitigations
- *Implementation:* Check the results of all functions that return a value and verify that the value is expected.
- *Implementation:* For any pointers that could have been modified or provided from a function that can return NULL, check the pointer for NULL before use. When working with a multithreaded or otherwise asynchronous environment, ensure that proper locking APIs are used to lock before the check, and unlock when it has finished [REF-1484].
- *Implementation:* Ensure that you account for all possible return values from the function.
- *Implementation:* When designing a function, make sure you return a value or throw an exception in case of an error.

### CWE-252 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-252 observed examples (real CVEs)
- CVE-2020-17533: Chain: unchecked return value (CWE-252) of some functions for policy enforcement leads to authorization bypass (CWE-862)
- CVE-2020-6078: Chain: The return value of a function returning a pointer is not checked for success (CWE-252) resulting in the later use of an uninitialized variable (CWE-456) and a null pointer dereference …
- CVE-2019-15900: Chain: sscanf() call is used to check if a username and group exists, but the return value of sscanf() call is not checked (CWE-252), causing an uninitialized variable to be checked (CWE-457), …
- CVE-2007-3798: Unchecked return value leads to resultant integer overflow and code execution.
- CVE-2006-4447: Program does not check return value when invoking functions to drop privileges, which could leave users with higher privileges than expected by forcing those functions to fail.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-256: Plaintext Storage of a Password

- **ID:** CWE-256
- **Abstraction:** Base
- **Look for in code:** `plaintext password`
- **Related:** ChildOf CWE-522 (Insufficiently Protected Credentials)

### CWE-256 description
The product stores a password in plaintext within resources such as memory or files.

### CWE-256 consequences
- **Access Control:** Gain Privileges or Assume Identity. Storing a plaintext password in a configuration file allows anyone who can read the file to access the password-protected resource. In some contexts, even storage of a plaintext password in memory is …

### CWE-256 example 1 (Java)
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

### CWE-256 example 2 (Java)
The following code reads a password from the registry and uses the password to create a new network credential.

Vulnerable:
```java
...
String password = regKey.GetValue(passKey).toString();
NetworkCredential netCred = new NetworkCredential(username,password,domain);
...
```

This code will run successfully, but anyone who has access to the registry key used to store the password can read the value of password. If a devious employee has access to this information, they can use it to break into the system

### CWE-256 mitigations
- *Architecture and Design:* Avoid storing passwords in easily accessible locations.
- *Architecture and Design:* Consider storing cryptographic hashes of passwords as an alternative to storing in plaintext.

### CWE-256 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-256 observed examples (real CVEs)
- CVE-2022-30275: Remote Terminal Unit (RTU) uses a driver that relies on a password stored in plaintext.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-269: Improper Privilege Management

- **ID:** CWE-269
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024
- **Look for in code:** `privilege not dropped`, `setuid(0)`
- **Related:** ChildOf CWE-284 (Improper Access Control)

### CWE-269 description
The product does not properly assign, modify, track, or check privileges for an actor, creating an unintended sphere of control for that actor.

### CWE-269 consequences
- **Access Control:** Gain Privileges or Assume Identity

### CWE-269 example 1 (Python)
This code temporarily raises the program's privileges to allow creation of a new user folder.

Vulnerable:
```python
def makeNewUserDir(username):
    if invalidUsername(username):
        #avoid CWE-22 and CWE-78
        print('Usernames cannot contain invalid characters')
        return False
    try:
        raisePrivileges()
        os.mkdir('/home/' + username)
        lowerPrivileges()
    except OSError:
        print('Unable to create new user directory for user:' + username)
        return False
    return True
```

While the program only raises its privilege level to create the folder and immediately lowers it again, if the call to os.mkdir() throws an exception, the call to lowerPrivileges() will not occur. As a result, the program is indefinitely operating in a raised privilege state, possibly allowing further exploitation to occur.

### CWE-269 example 2 (C)
The following example demonstrates the weakness.

Vulnerable:
```c
seteuid(0);
/* do some stuff */
seteuid(getuid());
```

### CWE-269 mitigations
- *Architecture and Design/Operation:* Very carefully manage the setting, management, and handling of privileges. Explicitly manage trust zones in the software.
- *Architecture and Design:* Follow the principle of least privilege when assigning access rights to entities in a software system.
- *Architecture and Design:* Consider following the principle of separation of privilege. Require multiple conditions to be met before permitting access to a system resource.

### CWE-269 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-269 observed examples (real CVEs)
- CVE-2001-1555: Terminal privileges are not reset when a user logs out.
- CVE-2001-1514: Does not properly pass security context to child processes in certain cases, allows privilege escalation.
- CVE-2001-0128: Does not properly compute roles.
- CVE-1999-1193: untrusted user placed in unix "wheel" group
- CVE-2005-2741: Product allows users to grant themselves certain rights that can be used to escalate privileges.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-273: Improper Check for Dropped Privileges

- **ID:** CWE-273
- **Abstraction:** Base
- **Languages:** C
- **Look for in code:** `setuid return unchecked`, `setgid`
- **Related:** ChildOf CWE-754 (Improper Check for Unusual or Exceptional Conditions); ChildOf CWE-271 (Privilege Dropping / Lowering Errors); PeerOf CWE-252 (Unchecked Return Value)

### CWE-273 description
The product attempts to drop privileges but does not check or incorrectly checks to see if the drop succeeded.

### CWE-273 consequences
- **Access Control:** Gain Privileges or Assume Identity. If the drop fails, the product will continue to run with the raised privileges, which might provide additional access to unprivileged users. If privileges are not dropped, neither are access rights …
- **Access Control/Non-Repudiation:** Gain Privileges or Assume Identity; Hide Activities. If privileges are not dropped, in some cases the system may record actions as the user which is being impersonated rather than the impersonator.

### CWE-273 example 1 (C++)
This code attempts to take on the privileges of a user before creating a file, thus avoiding performing the action with unnecessarily high privileges:

Vulnerable:
```cpp
bool DoSecureStuff(HANDLE hPipe) {
    bool fDataWritten = false;
    ImpersonateNamedPipeClient(hPipe);
    HANDLE hFile = CreateFile(...);
    /../
    RevertToSelf()
    /../
}
```

The call to ImpersonateNamedPipeClient may fail, but the return value is not checked. If the call fails, the code may execute with higher privileges than intended. In this case, an attacker could exploit this behavior to write a file to a location that the attacker does not have access to.

### CWE-273 mitigations
- *Implementation:* Check the results of all functions that return a value and verify that the value is expected.
- *Implementation:* In Windows, make sure that the process token has the SeImpersonatePrivilege(Microsoft Server 2003). Code that relies on impersonation for security must ensure that the impersonation succeeded, i.e., that a proper privilege demotion happened.
- *Architecture and Design:* Compartmentalize the system to have "safe" areas where trust boundaries can be unambiguously drawn. Do not allow sensitive data to go outside of the trust boundary and always be careful when interfacing with a compartment outside of the safe area. Ensure that appropriate compartmentalization is built into the system design, and the …

### CWE-273 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-273 observed examples (real CVEs)
- CVE-2006-4447: Program does not check return value when invoking functions to drop privileges, which could leave users with higher privileges than expected by forcing those functions to fail.
- CVE-2006-2916: Program does not check return value when invoking functions to drop privileges, which could leave users with higher privileges than expected by forcing those functions to fail.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-276: Incorrect Default Permissions

- **ID:** CWE-276
- **Abstraction:** Base
- **CWE Top 25:** 2023
- **Look for in code:** `chmod 777`, `umask(0)`, `world-writable`, `0666`
- **Related:** ChildOf CWE-732 (Incorrect Permission Assignment for Critical Resource)

### CWE-276 description
During installation, installed file permissions are set to allow anyone to modify those files.

### CWE-276 consequences
- **Confidentiality/Integrity:** Read Application Data; Modify Application Data

### CWE-276 mitigations
- *Architecture and Design/Operation:* The architecture needs to access and modification attributes for files to only those users who actually require those actions.
- *Architecture and Design:* Compartmentalize the system to have "safe" areas where trust boundaries can be unambiguously drawn. Do not allow sensitive data to go outside of the trust boundary and always be careful when interfacing with a compartment outside of the safe area. Ensure that appropriate compartmentalization is built into the system design, and the …

### CWE-276 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Inter-application Flow Analysis
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-276 observed examples (real CVEs)
- CVE-2005-1941: Executables installed world-writable.
- CVE-2002-1713: Home directories installed world-readable.
- CVE-2001-1550: World-writable log files allow information loss; world-readable file has cleartext passwords.
- CVE-2002-1711: World-readable directory.
- CVE-2002-1844: Windows product uses insecure permissions when installing on Solaris (genesis: port error).

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-284: Improper Access Control

- **ID:** CWE-284
- **Abstraction:** Pillar
- **CWE Top 25:** 2025
- **Also known as:** Authorization
- **Look for in code:** `access control`

### CWE-284 description
The product does not restrict or incorrectly restricts access to a resource from an unauthorized actor.

### CWE-284 consequences
- **Other:** Varies by Context; Gain Privileges or Assume Identity. When any mechanism is not applied or otherwise fails, attackers can compromise the security of the product by gaining privileges, reading sensitive information, executing commands, evading detection, …

### CWE-284 example 1 (Python)
This code temporarily raises the program's privileges to allow creation of a new user folder.

Vulnerable:
```python
def makeNewUserDir(username):
    if invalidUsername(username):
        #avoid CWE-22 and CWE-78
        print('Usernames cannot contain invalid characters')
        return False
    try:
        raisePrivileges()
        os.mkdir('/home/' + username)
        lowerPrivileges()
    except OSError:
        print('Unable to create new user directory for user:' + username)
        return False
    return True
```

While the program only raises its privilege level to create the folder and immediately lowers it again, if the call to os.mkdir() throws an exception, the call to lowerPrivileges() will not occur. As a result, the program is indefinitely operating in a raised privilege state, possibly allowing further exploitation to occur.

### CWE-284 example 2 (PHP)
This function runs an arbitrary SQL query on a given database, returning the result of the query.

Vulnerable:
```php
function runEmployeeQuery($dbName, $name){
    mysql_select_db($dbName,$globalDbHandle) or die("Could not open Database".$dbName);
    //Use a prepared statement to avoid CWE-89
    $preparedStatement = $globalDbHandle->prepare('SELECT * FROM employees WHERE name = :name');
    $preparedStatement->execute(array(':name' => $name));
    return $preparedStatement->fetchAll();
}
/.../
$employeeRecord = runEmployeeQuery('EmployeeDB',$_GET['EmployeeName']);
```

While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so. An attacker may be able to obtain sensitive employee information from the database.

### CWE-284 mitigations
- *Architecture and Design/Operation:* Very carefully manage the setting, management, and handling of privileges. Explicitly manage trust zones in the software.
- *Architecture and Design:* Compartmentalize the system to have "safe" areas where trust boundaries can be unambiguously drawn. Do not allow sensitive data to go outside of the trust boundary and always be careful when interfacing with a compartment outside of the safe area. Ensure that appropriate compartmentalization is built into the system design, and the …

### CWE-284 observed examples (real CVEs)
- CVE-2023-26463: Chain: IPSec VPN product uses the same variable for multiple purposes in the same function (CWE-1109), leading to incorrect access control (CWE-284) and expired pointer dereference (CWE-825)
- CVE-2022-24985: A form hosting website only checks the session authentication status for a single form, making it possible to bypass authentication when there are multiple forms
- CVE-2022-29238: Access-control setting in web-based document collaboration tool is not properly implemented by the code, which prevents listing hidden directories but does not prevent direct requests to files in …
- CVE-2022-23607: Python-based HTTP library did not scope cookies to a particular domain such that "supercookies" could be sent to any domain on redirect
- CVE-2021-21972: Chain: Cloud computing virtualization platform does not require authentication for upload of a tar format file (CWE-306), then uses .. path traversal sequences (CWE-23) in the file to access …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-285: Improper Authorization

- **ID:** CWE-285
- **Abstraction:** Class
- **Also known as:** AuthZ
- **Look for in code:** `missing role check`
- **Related:** ChildOf CWE-284 (Improper Access Control)

### CWE-285 description
The product does not perform or incorrectly performs an authorization check when an actor attempts to access a resource or perform an action.

### CWE-285 consequences
- **Confidentiality:** Read Application Data; Read Files or Directories. An attacker could read sensitive data, either by reading the data directly from a data store that is not properly restricted, or by accessing insufficiently-protected, privileged functionality to …
- **Integrity:** Modify Application Data; Modify Files or Directories. An attacker could modify sensitive data, either by writing the data directly to a data store that is not properly restricted, or by accessing insufficiently-protected, privileged functionality to …
- **Access Control:** Gain Privileges or Assume Identity; Execute Unauthorized Code or Commands. When access control checks are not applied consistently - or not at all - an attacker could gain privileges and execute unauthorized code or commands by modifying or reading critical data directly, …

### CWE-285 example 1 (PHP)
This function runs an arbitrary SQL query on a given database, returning the result of the query.

Vulnerable:
```php
function runEmployeeQuery($dbName, $name){
    mysql_select_db($dbName,$globalDbHandle) or die("Could not open Database".$dbName);
    //Use a prepared statement to avoid CWE-89
    $preparedStatement = $globalDbHandle->prepare('SELECT * FROM employees WHERE name = :name');
    $preparedStatement->execute(array(':name' => $name));
    return $preparedStatement->fetchAll();
}
/.../
$employeeRecord = runEmployeeQuery('EmployeeDB',$_GET['EmployeeName']);
```

While this code is careful to avoid SQL Injection, the function does not confirm the user sending the query is authorized to do so. An attacker may be able to obtain sensitive employee information from the database.

### CWE-285 example 2 (Perl)
The following program could be part of a bulletin board system that allows users to send private messages to each other. This program intends to authenticate the user before deciding whether a private message should be displayed. Assume that LookupMessageObject() ensures that the $id argument is numeric, constructs a filename based on that id, and reads the message details from that file. Also …

Vulnerable:
```perl
sub DisplayPrivateMessage {
    my($id) = @_;
    my $Message = LookupMessageObject($id);
    print "From: " . encodeHTML($Message->{from}) . "<br>\n";
    print "Subject: " . encodeHTML($Message->{subject}) . "\n";
    print "<hr>\n";
    print "Body: " . encodeHTML($Message->{body}) . "\n";
}
my $q = new CGI;
# For purposes of this example, assume that CWE-309 and
# CWE-523 do not apply.
if (! AuthenticateUser($q->param('username'), $q->param('password'))) {
    ExitError("invalid username or password");
}
my $id = $q->param('id');
DisplayPrivateMessage($id);
```

While the program properly exits if authentication fails, it does not ensure that the message is addressed to the user. As a result, an authenticated attacker could provide any arbitrary identifier and read private messages that were intended for other users. One way to avoid this problem would be to ensure that the "to" field in the message object matches the username of the authenticated user.

### CWE-285 mitigations
- *Architecture and Design:* Divide the product into anonymous, normal, privileged, and administrative areas. Reduce the attack surface by carefully mapping roles with data and functionality. Use role-based access control (RBAC) to enforce the roles at the appropriate boundaries. Note that this approach may not protect against horizontal authorization, i.e., it will not …
- *Architecture and Design:* Ensure that you perform access control checks related to your business logic. These checks may be different than the access control checks that you apply to more generic resources such as files, connections, processes, memory, and database records. For example, a database may restrict access for medical records to a specific database user, but …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. For example, consider using authorization frameworks such as the JAAS Authorization Framework [REF-233] and the OWASP ESAPI Access Control feature [REF-45].
- *Architecture and Design:* For web applications, make sure that the access control mechanism is enforced correctly at the server side on every page. Users should not be able to access any unauthorized functionality or information by simply requesting direct access to that page. One way to do this is to ensure that all pages containing sensitive information are not cached, …

### CWE-285 detection
- *Automated Static Analysis:* Automated static analysis is useful for detecting commonly-used idioms for authorization. A tool may be able to analyze related configuration files, such as .htaccess in Apache web servers, or detect the usage of commonly-used authorization …
- *Automated Dynamic Analysis:* Automated dynamic analysis may find many or all possible interfaces that do not require authorization, but manual analysis is required to determine if the lack of authorization violates business logic

### CWE-285 observed examples (real CVEs)
- CVE-2024-6845: chatbot Wordpress plugin does not perform authorization on a REST endpoint, allowing retrieval of an API key
- CVE-2022-24730: Go-based continuous deployment product does not check that a user has certain privileges to update or create an app, allowing adversaries to read sensitive repository information
- CVE-2009-3168: Web application does not restrict access to admin scripts, allowing authenticated users to reset administrative passwords.
- CVE-2009-2960: Web application does not restrict access to admin scripts, allowing authenticated users to modify passwords of other users.
- CVE-2009-3597: Web application stores database file under the web root with insufficient access control (CWE-219), allowing direct request.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-287: Improper Authentication

- **ID:** CWE-287
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024
- **Languages:** PHP
- **Also known as:** authentification, AuthN, AuthC
- **Look for in code:** `authentication bypass`, `== password`, `strcmp(password`, `== in password comparison`, `strcmp($_GET`
- **Related:** ChildOf CWE-284 (Improper Access Control)

### CWE-287 description
When an actor claims to have a given identity, the product does not prove or insufficiently proves that the claim is correct.

### CWE-287 consequences
- **Integrity/Confidentiality/Availability/Access Control:** Read Application Data; Gain Privileges or Assume Identity; Execute Unauthorized Code or Commands. This weakness can lead to the exposure of resources or functionality to unintended actors, possibly providing attackers with sensitive information or even execute arbitrary code.

### CWE-287 example 1 (Perl)
The following code intends to ensure that the user is already logged in. If not, the code performs authentication with the user-provided username and password. If successful, it sets the loggedin and user cookies to "remember" that the user has already logged in. Finally, the code performs administrator tasks if the logged-in user has the "Administrator" username, as recorded in the user cookie.

Vulnerable:
```perl
my $q = new CGI;
if ($q->cookie('loggedin') ne "true") {
    if (! AuthenticateUser($q->param('username'), $q->param('password'))) {
        ExitError("Error: you need to log in first");
}
    else {
        # Set loggedin and user cookies.
        $q->cookie(
            -name => 'loggedin',
            -value => 'true'
            );
        $q->cookie(
            -name => 'user',
            -value => $q->param('username')
            );
}
}
if ($q->cookie('user') eq "Administrator") {
    DoAdministratorTasks();
}
```

By setting the loggedin cookie to "true", the attacker bypasses the entire authentication check. By using the "Administrator" value in the user cookie, the attacker also gains privileges to administer the software.

### CWE-287 mitigations
- *Architecture and Design:* Use an authentication framework or library such as the OWASP ESAPI Authentication feature.

### CWE-287 detection
- *Automated Static Analysis:* Automated static analysis is useful for detecting certain types of authentication. A tool may be able to analyze related configuration files, such as .htaccess in Apache web servers, or detect the usage of commonly-used authentication libraries. …
- *Manual Static Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session. Manual static analysis …

### CWE-287 observed examples (real CVEs)
- CVE-2024-11680: File-sharing PHP product does not check if user is logged in during requests for PHP library files under an includes/ directory, allowing configuration changes, code execution, and other impacts.
- CVE-2022-35248: Chat application skips validation when Central Authentication Service (CAS) is enabled, effectively removing the second factor from two-factor authentication
- CVE-2022-36436: Python-based authentication proxy does not enforce password authentication during the initial handshake, allowing the client to bypass authentication by specifying a 'None' authentication type.
- CVE-2022-30034: Chain: Web UI for a Python RPC framework does not use regex anchors to validate user login emails (CWE-777), potentially allowing bypass of OAuth (CWE-1390).
- CVE-2022-29951: TCP-based protocol in Programmable Logic Controller (PLC) has no authentication.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-288: Authentication Bypass Using an Alternate Path or Channel

- **ID:** CWE-288
- **Abstraction:** Base
- **Look for in code:** `alternate path`, `debug endpoint`
- **Related:** ChildOf CWE-306 (Missing Authentication for Critical Functionality); PeerOf CWE-420 (Unprotected Alternate Channel)

### CWE-288 description
The product requires authentication, but the product has an alternate path or channel that does not require authentication.

### CWE-288 consequences
- **Access Control:** Bypass Protection Mechanism

### CWE-288 example 1 (Verilog)
Register SECURE_ME is located at address 0xF00. A mirror of this register called COPY_OF_SECURE_ME is at location 0x800F00. The register SECURE_ME is protected from malicious agents and only allows access to select, while COPY_OF_SECURE_ME is not. Access control is implemented using an allowlist (as indicated by acl_oh_allowlist). The identity of the initiator of the transaction is indicated by …

Vulnerable:
```
assign addr_auth = (address == 32'hF00) ? 1: 0;
```
Fixed:
```
assign addr_auth = (address == 32'hF00 || address == 32'h800F00) ? 1: 0;
```

The bugged line of code is repeated in the Bad example above. Weakness arises from the fact that the SECURE_ME register can be modified by writing to the shadow register COPY_OF_SECURE_ME, the address of COPY_OF_SECURE_ME should also be included in the check. That buggy line of code should instead be replaced as shown in the Good Code Snippet …

### CWE-288 mitigations
- *Architecture and Design:* Funnel all access through a single choke point to simplify how users can access a resource. For every access, perform a check to determine if the user has permissions to access the resource.

### CWE-288 observed examples (real CVEs)
- CVE-2000-1179: Router allows remote attackers to read system logs without authentication by directly connecting to the login screen and typing certain control characters.
- CVE-1999-1454: Attackers with physical access to the machine may bypass the password prompt by pressing the ESC (Escape) key.
- CVE-1999-1077: OS allows local attackers to bypass the password protection of idled sessions via the programmer's switch or CMD-PWR keyboard sequence, which brings up a debugger that the attacker can use to disable …
- CVE-2003-0304: Direct request of installation file allows attacker to create administrator accounts.
- CVE-2002-0870: Attackers may gain additional privileges by directly requesting the web management URL.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-290: Authentication Bypass by Spoofing

- **ID:** CWE-290
- **Abstraction:** Base
- **Look for in code:** `X-Forwarded-For trust`, `IP based auth`, `Referer check`
- **Related:** ChildOf CWE-1390 (Weak Authentication)

### CWE-290 description
This attack-focused weakness is caused by incorrectly implemented authentication schemes that are subject to spoofing attacks.

### CWE-290 consequences
- **Access Control:** Bypass Protection Mechanism; Gain Privileges or Assume Identity. This weakness can allow an attacker to access resources which are not otherwise accessible without proper authentication.

### CWE-290 example 1 (Java)
The following code authenticates users.

Vulnerable:
```java
String sourceIP = request.getRemoteAddr();
if (sourceIP != null && sourceIP.equals(APPROVED_IP)) {
    authenticated = true;
}
```

The authentication mechanism implemented relies on an IP address for source validation. If an attacker is able to spoof the IP, they may be able to bypass the authentication mechanism.

### CWE-290 example 2 (C, Java)
Both of these examples check if a request is from a trusted address before responding to the request.

Vulnerable:
```c
sd = socket(AF_INET, SOCK_DGRAM, 0);
serv.sin_family = AF_INET;
serv.sin_addr.s_addr = htonl(INADDR_ANY);
servr.sin_port = htons(1008);
bind(sd, (struct sockaddr *) & serv, sizeof(serv));
while (1) {
    memset(msg, 0x0, MAX_MSG);
    clilen = sizeof(cli);
    if (inet_ntoa(cli.sin_addr)==getTrustedAddress()) {
        n = recvfrom(sd, msg, MAX_MSG, 0, (struct sockaddr *) & cli, &clilen);
}
}
```
Vulnerable:
```java
while(true) {
    DatagramPacket rp=new DatagramPacket(rData,rData.length);
    outSock.receive(rp);
    String in = new String(p.getData(),0, rp.getLength());
    InetAddress clientIPAddress = rp.getAddress();
    int port = rp.getPort();
    if (isTrustedAddress(clientIPAddress) & secretKey.equals(in)) {
        out = secret.getBytes();
        DatagramPacket sp =new DatagramPacket(out,out.length, IPAddress, port); outSock.send(sp);
}
}
```

The code only verifies the address as stored in the request packet. An attacker can spoof this address, thus impersonating a trusted client.

### CWE-290 observed examples (real CVEs)
- CVE-2022-30319: S-bus functionality in a home automation product performs access control using an IP allowlist, which can be bypassed by a forged IP address.
- CVE-2009-1048: VOIP product allows authentication bypass using 127.0.0.1 in the Host header.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-294: Authentication Bypass by Capture-replay

- **ID:** CWE-294
- **Abstraction:** Base
- **Look for in code:** `replay`, `no nonce`
- **Related:** ChildOf CWE-1390 (Weak Authentication)

### CWE-294 description
A capture-replay flaw exists when the design of the product makes it possible for a malicious user to sniff network traffic and bypass authentication by replaying it to the server in question to the same effect as the original message (or with minor changes).

Capture-replay attacks are common and can be difficult to defeat without cryptography. They are a subset of network injection attacks that rely on observing previously-sent valid commands, then changing them slightly if necessary and resending the same commands to the server.

### CWE-294 consequences
- **Access Control:** Gain Privileges or Assume Identity. Messages sent with a capture-relay attack allow access to resources which are not otherwise accessible without proper authentication.

### CWE-294 mitigations
- *Architecture and Design:* Utilize some sequence or time stamping functionality along with a checksum which takes this into account in order to ensure that messages can be parsed only once.
- *Architecture and Design:* Since any attacker who can listen to traffic can see sequence numbers, it is necessary to sign messages with some kind of cryptography to ensure that sequence numbers are not simply doctored along with content.

### CWE-294 observed examples (real CVEs)
- CVE-2005-3435: product authentication succeeds if user-provided MD5 hash matches the hash in its database; this can be subjected to replay attacks.
- CVE-2007-4961: Chain: cleartext transmission of the MD5 hash of password (CWE-319) enables attacks against a server that is susceptible to replay (CWE-294).

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-295: Improper Certificate Validation

- **ID:** CWE-295
- **Abstraction:** Base
- **Languages:** C, Go, Java, JavaScript, Python
- **Look for in code:** `verify=False`, `ssl._create_unverified_context`, `CERT_NONE`, `TrustManager accepting all`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED`, `InsecureSkipVerify: true`, `SSL_VERIFY_NONE`
- **Related:** ChildOf CWE-287 (Improper Authentication); PeerOf CWE-322 (Key Exchange without Entity Authentication)

### CWE-295 description
The product does not validate, or incorrectly validates, a certificate.

### CWE-295 consequences
- **Integrity/Authentication:** Bypass Protection Mechanism; Gain Privileges or Assume Identity. When a certificate is invalid or malicious, it might allow an attacker to spoof a trusted entity by interfering in the communication path between the host and client. The product might connect to a …

### CWE-295 example 1 (C)
This code checks the certificate of a connected peer.

Vulnerable:
```c
if ((cert = SSL_get_peer_certificate(ssl)) && host)
    foo=SSL_get_verify_result(ssl);
if ((X509_V_OK==foo) || X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN==foo))
    // certificate looks good, host can be trusted
```

In this case, because the certificate is self-signed, there was no external authority that could prove the identity of the host. The program could be communicating with a different system that is spoofing the host, e.g. by poisoning the DNS cache or using an Adversary-in-the-Middle (AITM) attack to modify the traffic from server to client.

### CWE-295 example 2 (C)
The following OpenSSL code obtains a certificate and verifies it.

Vulnerable:
```c
cert = SSL_get_peer_certificate(ssl);
if (cert && (SSL_get_verify_result(ssl)==X509_V_OK)) {
    // do secret things
}
```

Even though the "verify" step returns X509_V_OK, this step does not include checking the Common Name against the name of the host. That is, there is no guarantee that the certificate is for the desired host. The SSL connection could have been established with a malicious host that provided a valid certificate.

### CWE-295 mitigations
- *Implementation:* If certificate pinning is being used, ensure that all relevant properties of the certificate are fully validated before the certificate is pinned, including the hostname.
- *Architecture and Design/Implementation:* Certificates should be carefully managed and checked to assure that data are encrypted with the intended owner's public key.

### CWE-295 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- Binary Weakness Analysis - including …
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-295 observed examples (real CVEs)
- CVE-2019-12496: A Go framework for robotics, drones, and IoT devices skips verification of root CA certificates by default.
- CVE-2014-1266: Chain: incorrect "goto" in Apple SSL product bypasses certificate validation, allowing Adversary-in-the-Middle (AITM) attack (Apple "goto fail" bug). CWE-705 (Incorrect Control Flow Scoping) -> …
- CVE-2021-22909: Chain: router's firmware update procedure uses curl with "-k" (insecure) option that disables certificate validation (CWE-295), allowing adversary-in-the-middle (AITM) compromise with a malicious …
- CVE-2008-4989: Verification function trusts certificate chains in which the last certificate is self-signed.
- CVE-2012-5821: Chain: Web browser uses a TLS-related function incorrectly, preventing it from verifying that a server's certificate is signed by a trusted certification authority (CA).

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-306: Missing Authentication for Critical Functionality

- **ID:** CWE-306
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go
- **Look for in code:** `admin route without auth`, `missing @login_required`, `missing authentication middleware`
- **Related:** ChildOf CWE-287 (Improper Authentication)

### CWE-306 description
The product does not perform any authentication for functionality that requires a provable user identity or consumes a significant amount of resources.

### CWE-306 consequences
- **Access Control/Other:** Gain Privileges or Assume Identity; Varies by Context. Exposing critical functionality essentially provides an attacker with the privilege level of that functionality. The consequences will depend on the associated functionality, but they can range from …

### CWE-306 example 1 (Java)
In the following Java example the method createBankAccount is used to create a BankAccount object for a bank management application.

Vulnerable:
```java
public BankAccount createBankAccount(String accountNumber, String accountType,
String accountName, String accountSSN, double balance) {
    BankAccount account = new BankAccount();
    account.setAccountNumber(accountNumber);
    account.setAccountType(accountType);
    account.setAccountOwnerName(accountName);
    account.setAccountOwnerSSN(accountSSN);
    account.setBalance(balance);
    return account;
}
```
Fixed:
```java
private boolean isUserAuthentic = false;
// authenticate user,
// if user is authenticated then set variable to true
// otherwise set variable to false
public boolean authenticateUser(String username, String password) {
    ...
}
public BankAccount createNewBankAccount(String accountNumber, String accountType,
String accountName, String accountSSN, double balance) {
    BankAccount account = null;
    if (isUserAuthentic) {
        account = new BankAccount();
        account.setAccountNumber(accountNumber);
        account.setAccountType(accountType);
        account.setAccountOwnerName(accountName);
        account.setAccountOwnerSSN(accountSSN);
        account.setBalance(balance);
}
    return account;
}
```

However, there is no authentication mechanism to ensure that the user creating this bank account object has the authority to create new bank accounts. Some authentication mechanisms should be used to verify that the user has the authority to create bank account objects. The following Java code includes a boolean variable and method for authenticating a user. If the user has not been authenticated then the createBankAccount will not create the bank account object.

### CWE-306 example 2 (Other)
In 2021, a web site operated by PeopleGIS stored data of US municipalities in Amazon Web Service (AWS) Simple Storage Service (S3) buckets.

Vulnerable:
```
A security researcher found 86 S3 buckets that could be accessed without authentication (CWE-306) and stored data unencrypted (CWE-312). These buckets exposed over 1000 GB of data and 1.6 million files including physical addresses, phone numbers, tax documents, pictures of driver's license IDs, etc. [REF-1296] [REF-1295]
```
Fixed:
```
The sensitive information could have been protected by ensuring that the buckets did not have public read access, e.g., by enabling the s3-account-level-public-access-blocks-periodic rule to Block Public Access. In addition, the data could have been encrypted at rest using the appropriate S3 settings, e.g., by enabling server-side encryption using the s3-bucket-server-side-encryption-enabled setting. Other settings are available to further prevent bucket data from being leaked. [REF-1297]
```

While it was not publicly disclosed how the data was protected after discovery, multiple options could have been considered.

### CWE-306 mitigations
- *Implementation/System Configuration/Operation:* When storing data in the cloud (e.g., S3 buckets, Azure blobs, Google Cloud Storage, etc.), use the provider's controls to require strong authentication for users who should be allowed to access the data [REF-1297] [REF-1298] [REF-1302].
- *Architecture and Design:* Divide the software into anonymous, normal, privileged, and administrative areas. Identify which of these areas require a proven user identity, and use a centralized authentication capability. Identify all potential communication channels, or other means of interaction with the software, to ensure that all channels are appropriately protected, …
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …
- *Architecture and Design:* Where possible, avoid implementing custom, "grow-your-own" authentication routines and consider using authentication capabilities as provided by the surrounding framework, operating system, or environment. These capabilities may avoid common weaknesses that are unique to authentication; support automatic auditing and tracking; and make it easier …

### CWE-306 detection
- *Manual Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session. Specifically, manual …
- *Automated Static Analysis:* Automated static analysis is useful for detecting commonly-used idioms for authentication. A tool may be able to analyze related configuration files, such as .htaccess in Apache web servers, or detect the usage of commonly-used authentication …

### CWE-306 observed examples (real CVEs)
- CVE-2024-11680: File-sharing PHP product does not check if user is logged in during requests for PHP library files under an includes/ directory, allowing configuration changes, code execution, and other impacts.
- CVE-2022-31260: Chain: a digital asset management program has an undisclosed backdoor in the legacy version of a PHP script (CWE-912) that could allow an unauthenticated user to export metadata (CWE-306)
- CVE-2022-29951: TCP-based protocol in Programmable Logic Controller (PLC) has no authentication.
- CVE-2022-29952: Condition Monitor firmware uses a protocol that does not require authentication.
- CVE-2022-30276: SCADA-based protocol for bridging WAN and LAN traffic has no authentication.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-307: Improper Restriction of Excessive Authentication Attempts

- **ID:** CWE-307
- **Abstraction:** Base
- **Languages:** Go
- **Look for in code:** `no login attempt limit`, `brute force`
- **Related:** ChildOf CWE-1390 (Weak Authentication); ChildOf CWE-799 (Improper Control of Interaction Frequency)

### CWE-307 description
The product does not implement sufficient measures to prevent multiple failed authentication attempts within a short time frame.

### CWE-307 consequences
- **Access Control:** Bypass Protection Mechanism. An attacker could perform an arbitrary number of authentication attempts using different passwords, and eventually gain access to the targeted account using a brute force attack.

### CWE-307 example 1 (Java)
The following code, extracted from a servlet's doPost() method, performs an authentication lookup every time the servlet is invoked.

Vulnerable:
```java
String username = request.getParameter("username");
String password = request.getParameter("password");
int authResult = authenticateUser(username, password);
```

However, the software makes no attempt to restrict excessive authentication attempts.

### CWE-307 example 2 (PHP)
This code attempts to limit the number of login attempts by causing the process to sleep before completing the authentication.

Vulnerable:
```php
$username = $_POST['username'];
$password = $_POST['password'];
sleep(2000);
$isAuthenticated = authenticateUser($username, $password);
```

However, there is no limit on parallel connections, so this does not increase the amount of time an attacker needs to complete an attack.

### CWE-307 mitigations
- *Architecture and Design:* Common protection mechanisms include:
- Disconnecting the user after a small number of failed attempts
- Implementing a timeout
- Locking out a targeted account
- Requiring a computational task on the user's part.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482]. Consider using libraries with authentication capabilities such as OpenSSL or the ESAPI Authenticator. [REF-45]

### CWE-307 detection
- *Dynamic Analysis with Automated Results Interpretation:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Web Application Scanner
- Web Services Scanner
- Database Scanners Cost effective for partial coverage:
- Host-based Vulnerability Scanners - …
- *Dynamic Analysis with Manual Results Interpretation:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Fuzz Tester
- Framework-based Fuzzer Cost effective for partial coverage:
- Forced Path Execution

### CWE-307 observed examples (real CVEs)
- CVE-2019-0039: the REST API for a network OS has a high limit for number of connections, allowing brute force password guessing
- CVE-1999-1152: Product does not disconnect or timeout after multiple failed logins.
- CVE-2001-1291: Product does not disconnect or timeout after multiple failed logins.
- CVE-2001-0395: Product does not disconnect or timeout after multiple failed logins.
- CVE-2001-1339: Product does not disconnect or timeout after multiple failed logins.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-312: Cleartext Storage of Sensitive Information

- **ID:** CWE-312
- **Abstraction:** Base
- **Languages:** Go
- **Look for in code:** `store password in cleartext`, `localStorage token`
- **Related:** ChildOf CWE-311 (Missing Encryption of Sensitive Data); ChildOf CWE-922 (Insecure Storage of Sensitive Information)

### CWE-312 description
The product stores sensitive information in cleartext within a resource that might be accessible to another control sphere.

### CWE-312 consequences
- **Confidentiality:** Read Application Data. An attacker with access to the system could read sensitive information stored in cleartext (i.e., unencrypted). Even if the information is encoded in a way that is not human-readable, certain …

### CWE-312 example 1 (Java)
The following code excerpt stores a plaintext user account ID in a browser cookie.

Vulnerable:
```java
response.addCookie( new Cookie("userAccountID", acctID);
```

Because the account ID is in plaintext, the user's account information is exposed if their computer is compromised by an attacker.

### CWE-312 example 2 (PHP)
This code writes a user's login information to a cookie so the user does not have to login again later.

Vulnerable:
```php
function persistLogin($username, $password){
    $data = array("username" => $username, "password"=> $password);
    setcookie ("userdata", $data);
}
```

The code stores the user's username and password in plaintext in a cookie on the user's machine. This exposes the user's login information if their computer is compromised by an attacker. Even if the user's machine is not compromised, this weakness combined with cross-site scripting (CWE-79) could allow an attacker to remotely copy the cookie. Also note this example code also exhibits Plaintext Storage in a Cookie (CWE-315).

### CWE-312 mitigations
- *Implementation/System Configuration/Operation:* When storing data in the cloud (e.g., S3 buckets, Azure blobs, Google Cloud Storage, etc.), use the provider's controls to encrypt the data at rest. [REF-1297] [REF-1299] [REF-1301]
- *Implementation/System Configuration/Operation:* In some systems/environments such as cloud, the use of "double encryption" (at both the software and hardware layer) might be required, and the developer might be solely responsible for both layers, instead of shared responsibility with the administrator of the broader system/environment.

### CWE-312 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-312 observed examples (real CVEs)
- CVE-2022-26390: wireless battery product stores credentials and Personal Health Information (PHI) without encryption
- CVE-2022-30275: Remote Terminal Unit (RTU) uses a driver that relies on a password stored in plaintext.
- CVE-2009-2272: password and username stored in cleartext in a cookie
- CVE-2009-1466: password stored in cleartext in a file with insecure permissions
- CVE-2009-0152: chat program disables SSL in some circumstances even when the user says to use SSL.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-319: Cleartext Transmission of Sensitive Information

- **ID:** CWE-319
- **Abstraction:** Base
- **Languages:** Go
- **Look for in code:** `http://`, `plaintext transmission`, `ftp://`, `telnet`
- **Related:** ChildOf CWE-311 (Missing Encryption of Sensitive Data)

### CWE-319 description
The product transmits sensitive or security-critical data in cleartext in a communication channel that can be sniffed by unauthorized actors.

### CWE-319 consequences
- **Integrity/Confidentiality:** Read Application Data; Modify Files or Directories. Anyone can read the information by gaining access to the channel being used for communication. Many communication channels can be "sniffed" (monitored) by adversaries during data transmission. For …
- **Integrity/Confidentiality:** Read Application Data; Modify Files or Directories; Other. When full communications are recorded or logged, such as with a packet dump, an adversary could attempt to obtain the dump long after the transmission has occurred and try to "sniff" the cleartext …

### CWE-319 example 1 (Java)
The following code attempts to establish a connection to a site to communicate sensitive information.

Vulnerable:
```java
try {
    URL u = new URL("http://www.secret.example.org/");
    HttpURLConnection hu = (HttpURLConnection) u.openConnection();
    hu.setRequestMethod("PUT");
    hu.connect();
    OutputStream os = hu.getOutputStream();
    hu.disconnect();
}
catch (IOException e) {
    //...
}
```

Though a connection is successfully made, the connection is unencrypted and it is possible that all sensitive data sent to or received from the server will be read by unintended actors.

### CWE-319 example 2 (JSON, Shell)
The following Azure CLI command lists the properties of a particular storage account:

Vulnerable:
```
   {
         "name": "{StorageAccountName}",
         "enableHttpsTrafficOnly": false,
         "type": "Microsoft.Storage/storageAccounts"
   }
```
Fixed:
```sh
az storage account update -g {ResourceGroupName} -n {StorageAccountName} --https-only true
```
Fixed:
```
   {
         "name": "{StorageAccountName}",
         "enableHttpsTrafficOnly": true,
         "type": "Microsoft.Storage/storageAccounts"
   }
```

The enableHttpsTrafficOnly value is set to false, because the default setting for Secure transfer is set to Disabled. This allows cloud storage resources to successfully connect and transfer data without the use of encryption (e.g., HTTP, SMB 2.1, SMB 3.0, etc.).

### CWE-319 mitigations
- *Implementation:* When using web applications with SSL, use SSL for the entire session from login to logout, not just for the initial login page.
- *Implementation:* When designing hardware platforms, ensure that approved encryption algorithms (such as those recommended by NIST) protect paths from security critical data to trusted user applications.
- *Architecture and Design:* Before transmitting, encrypt the data using reliable, confidentiality-protecting cryptographic protocols.

### CWE-319 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-319 observed examples (real CVEs)
- CVE-2022-29519: Programmable Logic Controller (PLC) sends sensitive information in plaintext, including passwords and session tokens.
- CVE-2022-30312: Building Controller uses a protocol that transmits authentication credentials in plaintext.
- CVE-2022-31204: Programmable Logic Controller (PLC) sends password in plaintext.
- CVE-2002-1949: Passwords transmitted in cleartext.
- CVE-2008-4122: Chain: Use of HTTPS cookie without "secure" flag causes it to be transmitted across unencrypted HTTP.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-321: Use of Hard-coded Cryptographic Key

- **ID:** CWE-321
- **Abstraction:** Variant
- **Languages:** Go
- **Look for in code:** `hardcoded key`, `AES key literal`
- **Related:** ChildOf CWE-798 (Use of Hard-coded Credentials)

### CWE-321 description
The product uses a hard-coded, unchangeable cryptographic key.

### CWE-321 consequences
- **Access Control:** Bypass Protection Mechanism; Gain Privileges or Assume Identity; Read Application Data. If hard-coded cryptographic keys are used, it is almost certain that malicious users will gain access through the account in question. The use of a hard-coded cryptographic key significantly …

### CWE-321 example 1 (C, C#, Java)
The following code examples attempt to verify a password using a hard-coded cryptographic key.

Vulnerable:
```c
int VerifyAdmin(char *password) {
    if (strcmp(password,"68af404b513073584c4b6f22b6c63e6b")) {
        printf("Incorrect Password!\n");
        return(0);
}
    printf("Entering Diagnostic Mode...\n");
    return(1);
}
```
Vulnerable:
```java
public boolean VerifyAdmin(String password) {
    if (password.equals("68af404b513073584c4b6f22b6c63e6b")) {
        System.out.println("Entering Diagnostic Mode...");
        return true;
}
    System.out.println("Incorrect Password!");
    return false;
```
Vulnerable:
```csharp
int VerifyAdmin(String password) {
    if (password.Equals("68af404b513073584c4b6f22b6c63e6b")) {
        Console.WriteLine("Entering Diagnostic Mode...");
        return(1);
}
    Console.WriteLine("Incorrect Password!");
    return(0);
}
```

The cryptographic key is within a hard-coded string value that is compared to the password. It is likely that an attacker will be able to read the key and compromise the system.

### CWE-321 mitigations
- *Architecture and Design:* Prevention schemes mirror that of hard-coded password storage.

### CWE-321 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-321 observed examples (real CVEs)
- CVE-2022-29960: Engineering Workstation uses hard-coded cryptographic keys that could allow for unauthorized filesystem access and privilege escalation
- CVE-2022-30271: Remote Terminal Unit (RTU) uses a hard-coded SSH private key that is likely to be used in typical deployments.
- CVE-2020-10884: WiFi router service has a hard-coded encryption key, allowing root access
- CVE-2014-2198: Communications / collaboration product has a hardcoded SSH private key, allowing access to root account

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-326: Inadequate Encryption Strength

- **ID:** CWE-326
- **Abstraction:** Class
- **Look for in code:** `RSA 512`, `RSA 1024`, `short key`
- **Related:** ChildOf CWE-693 (Protection Mechanism Failure)

### CWE-326 description
The product stores or transmits sensitive data using an encryption scheme that is theoretically sound, but is not strong enough for the level of protection required.

### CWE-326 consequences
- **Access Control/Confidentiality:** Bypass Protection Mechanism; Read Application Data. An attacker may be able to decrypt the data using brute force attacks. The attacker may have a reasonable chance of succeeding using current attack methods and resources.

### CWE-326 mitigations
- *Architecture and Design:* Use an encryption scheme that is currently considered to be strong by experts in the field.

### CWE-326 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-326 observed examples (real CVEs)
- CVE-2001-1546: Weak encryption
- CVE-2004-2172: Weak encryption (chosen plaintext attack)
- CVE-2002-1682: Weak encryption
- CVE-2002-1697: Weak encryption produces same ciphertext from the same plaintext blocks.
- CVE-2002-1739: Weak encryption

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-327: Use of a Broken or Risky Cryptographic Algorithm

- **ID:** CWE-327
- **Abstraction:** Class
- **Languages:** VHDL, Verilog
- **Look for in code:** `MD5`, `SHA1`, `DES`, `RC4`, `ECB`, `AES/ECB`, `Cipher.getInstance("AES")`
- **Related:** ChildOf CWE-693 (Protection Mechanism Failure); PeerOf CWE-311 (Missing Encryption of Sensitive Data)

### CWE-327 description
The product uses a broken or risky cryptographic algorithm or protocol.

Cryptographic algorithms are the methods by which data is scrambled to prevent observation or influence by unauthorized actors. Insecure cryptography can be exploited to expose sensitive information, modify data in unexpected ways, spoof identities of other users or devices, or other impacts. It is very difficult to produce a secure algorithm, and even high-profile algorithms by accomplished cryptographic experts have been broken. Well-known techniques exist to break or weaken various kinds of cryptography. Accordingly, there are a small number of well-understood and heavily studied algorithms that should be used by most products. Using a non-standard or known-insecure algorithm is …

### CWE-327 consequences
- **Confidentiality:** Read Application Data. The confidentiality of sensitive data may be compromised by the use of a broken or risky cryptographic algorithm.
- **Integrity:** Modify Application Data. The integrity of sensitive data may be compromised by the use of a broken or risky cryptographic algorithm.
- **Accountability/Non-Repudiation:** Hide Activities. If the cryptographic algorithm is used to ensure the identity of the source of the data (such as digital signatures), then a broken algorithm will compromise this scheme and the source of the data …

### CWE-327 example 1 (C, Java, PHP)
These code examples use the Data Encryption Standard (DES).

Vulnerable:
```c
EVP_des_ecb();
```
Vulnerable:
```java
Cipher des=Cipher.getInstance("DES...");
des.initEncrypt(key2);
```
Vulnerable:
```php
function encryptPassword($password){
    $iv_size = mcrypt_get_iv_size(MCRYPT_DES, MCRYPT_MODE_ECB);
    $iv = mcrypt_create_iv($iv_size, MCRYPT_RAND);
    $key = "This is a password encryption key";
    $encryptedPassword = mcrypt_encrypt(MCRYPT_DES, $key, $password, MCRYPT_MODE_ECB, $iv);
    return $encryptedPassword;
}
```

Once considered a strong algorithm, DES now regarded as insufficient for many applications. It has been replaced by Advanced Encryption Standard (AES).

### CWE-327 example 2 (Other)
Suppose a chip manufacturer decides to implement a hashing scheme for verifying integrity property of certain bitstream, and it chooses to implement a SHA1 hardware accelerator for to implement the scheme.

Vulnerable:
```
The manufacturer chooses a SHA1 hardware accelerator for to implement the scheme because it already has a working SHA1 Intellectual Property (IP) that the manufacturer had created and used earlier, so this reuse of IP saves design cost.
```
Fixed:
```
The manufacturer could have chosen a cryptographic solution that is recommended by the wide security community (including standard-setting bodies like NIST) and is not expected to be broken (or even better, weakened) within the reasonable life expectancy of the hardware product. In this case, the architects could have used SHA-2 or SHA-3, even if it meant that such choice would cost extra.
```

However, SHA1 was theoretically broken in 2005 and practically broken in 2017 at a cost of $110K. This means an attacker with access to cloud-rented computing power will now be able to provide a malicious bitstream with the same hash value, thereby defeating the purpose for which the hash was used. This issue could have been avoided with better design.

### CWE-327 mitigations
- *Implementation/Architecture and Design:* When using industry-approved techniques, use them correctly. Don't cut corners by skipping resource-intensive steps (CWE-325). These steps are often essential for preventing common attacks.
- *Architecture and Design:* When there is a need to store or transmit sensitive data, use strong, up-to-date cryptographic algorithms to encrypt that data. Select a well-vetted algorithm that is currently considered to be strong by experts in the field, and use well-tested implementations. As with all cryptographic mechanisms, the source code should be available for …
- *Architecture and Design:* Ensure that the design allows one cryptographic algorithm to be replaced with another in the next generation or version. Where possible, use wrappers to make the interfaces uniform. This will make it easier to upgrade to stronger algorithms. With hardware, design the product at the Intellectual Property (IP) level so that one cryptographic …
- *Architecture and Design:* Carefully manage and protect cryptographic keys (see CWE-320). If the keys can be guessed or stolen, then the strength of the cryptography itself is irrelevant.

### CWE-327 detection
- *Automated Analysis:* Automated methods may be useful for recognizing commonly-used libraries or features that have become obsolete.
- *Manual Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session.

### CWE-327 observed examples (real CVEs)
- CVE-2022-30273: SCADA-based protocol supports a legacy encryption mode that uses Tiny Encryption Algorithm (TEA) in ECB mode, which leaks patterns in messages and cannot protect integrity
- CVE-2022-30320: Programmable Logic Controller (PLC) uses a protocol with a cryptographically insecure hashing algorithm for passwords.
- CVE-2008-3775: Product uses "ROT-25" to obfuscate the password in the registry.
- CVE-2007-4150: product only uses "XOR" to obfuscate sensitive data
- CVE-2007-5460: product only uses "XOR" and a fixed key to obfuscate sensitive data

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
