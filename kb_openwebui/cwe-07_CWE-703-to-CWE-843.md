# CWE weakness cards CWE-703 to CWE-843


## CWE-703: Improper Check or Handling of Exceptional Conditions

- **ID:** CWE-703
- **Abstraction:** Pillar
- **Languages:** Python
- **Look for in code:** `exception swallowed`, `except: pass`

### CWE-703 description
The product does not properly anticipate or handle exceptional conditions that rarely occur during normal operation of the product.

### CWE-703 consequences
- **Confidentiality/Availability/Integrity:** Read Application Data; DoS: Crash, Exit, or Restart; Unexpected State

### CWE-703 example 1 (C)
Consider the following code segment:

Vulnerable:
```c
char buf[10], cp_buf[10];
fgets(buf, 10, stdin);
strcpy(cp_buf, buf);
```

The programmer expects that when fgets() returns, buf will contain a null-terminated string of length 9 or less. But if an I/O error occurs, fgets() will not null-terminate buf. Furthermore, if the end of the file is reached before any characters are read, fgets() returns without writing anything to buf. In both of these situations, fgets() …

### CWE-703 example 2 (Java)
The following method throws three types of exceptions.

Fixed:
```java
public void doExchange() throws IOException, InvocationTargetException, SQLException {
    ...
}
```
Vulnerable:
```java
public void doExchange() throws Exception {
    ...
}
```

While it might seem tidier to write doing so hampers the caller's ability to understand and handle the exceptions that occur. Further, if a later revision of doExchange() introduces a new type of exception that should be treated differently than previous exceptions, there is no easy way to enforce this requirement.

### CWE-703 detection
- *Dynamic Analysis with Manual Results Interpretation:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Fault Injection - source code
- Fault Injection - binary Cost effective for partial coverage:
- Forced Path Execution
- *Manual Static Analysis - Source Code:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Manual Source Code Review (not inspections) Cost effective for partial coverage:
- Focused Manual Spotcheck - Focused manual analysis of source

### CWE-703 observed examples (real CVEs)
- [REF-1374]: Chain: JavaScript-based cryptocurrency library can fall back to the insecure Math.random() function instead of reporting a failure (CWE-392), thus reducing the entropy (CWE-332) and leading to …
- CVE-2022-22224: Chain: an operating system does not properly process malformed Open Shortest Path First (OSPF) Type/Length/Value Identifiers (TLV) (CWE-703), which can cause the process to enter an infinite loop …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-704: Incorrect Type Conversion or Cast

- **ID:** CWE-704
- **Abstraction:** Class
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `type cast`, `reinterpret_cast`
- **Related:** ChildOf CWE-1474 (Non-Equivalent Data Transformation)

### CWE-704 description
The product does not correctly convert an object, resource, or structure from one type to a different type.

### CWE-704 consequences
- **Other:** Other

### CWE-704 example 1 (C)
In this example, depending on the return value of accessmainframe(), the variable amount can hold a negative value when it is returned. Because the function is declared to return an unsigned value, amount will be implicitly cast to an unsigned number.

Vulnerable:
```c
unsigned int readdata () {
    int amount = 0;
    ...
    amount = accessmainframe();
    ...
    return amount;
}
```

If the return value of accessmainframe() is -1, then the return value of readdata() will be 4,294,967,295 on a system that uses 32-bit integers.

### CWE-704 example 2 (C)
The following code uses a union to support the representation of different types of messages. It formats messages differently, depending on their type.

Vulnerable:
```c
#define NAME_TYPE 1
#define ID_TYPE 2
struct MessageBuffer
{
    int msgType;
    union {
        char *name;
        int nameID;
};
};
int main (int argc, char **argv) {
    struct MessageBuffer buf;
    char *defaultMessage = "Hello World";
    buf.msgType = NAME_TYPE;
    buf.name = defaultMessage;
    printf("Pointer of buf.name is %p\n", buf.name);
    /* This particular value for nameID is used to make the code architecture-independent. If coming from untrusted input, it could be any value. */
    buf.nameID = (int)(defaultMessage + 1);
    printf("Pointer of buf.name is now %p\n", buf.name);
    if (buf.msgType == NAME_TYPE) {
        printf("Message: %s\n", buf.name);
}
... (truncated)
```

The code intends to process the message as a NAME_TYPE, and sets the default message to "Hello World." However, since both buf.name and buf.nameID are part of the same union, they can act as aliases for the same memory location, depending on memory layout after compilation. As a result, modification of buf.nameID - an int - can effectively modify the pointer that is stored in buf.name - a string.

### CWE-704 observed examples (real CVEs)
- CVE-2021-43537: Chain: in a web browser, an unsigned 64-bit integer is forcibly cast to a 32-bit integer (CWE-681) and potentially leading to an integer overflow (CWE-190). If an integer overflow occurs, this can …
- CVE-2022-3979: Chain: data visualization program written in PHP uses the "!=" operator instead of the type-strict "!==" operator (CWE-480) when validating hash values, potentially leading to an incorrect type …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-732: Incorrect Permission Assignment for Critical Resource

- **ID:** CWE-732
- **Abstraction:** Class
- **Look for in code:** `chmod 0777`, `os.chmod(path, 0o777)`, `insecure permissions`
- **Related:** ChildOf CWE-285 (Improper Authorization); ChildOf CWE-668 (Exposure of Resource to Wrong Sphere)

### CWE-732 description
The product specifies permissions for a security-critical resource in a way that allows that resource to be read or modified by unintended actors.

### CWE-732 consequences
- **Confidentiality:** Read Application Data; Read Files or Directories. An attacker may be able to read sensitive information from the associated resource, such as credentials or configuration information stored in a file.
- **Access Control:** Gain Privileges or Assume Identity. An attacker may be able to modify critical properties of the associated resource to gain privileges, such as replacing a world-writable executable with a Trojan horse.
- **Integrity/Other:** Modify Application Data; Other. An attacker may be able to destroy or corrupt critical data in the associated resource, such as deletion of records from a database. For example, consider a misconfigured storage account for the …

### CWE-732 example 1 (C)
The following code sets the umask of the process to 0 before creating a file and writing "Hello world" into the file.

Vulnerable:
```c
#define OUTFILE "hello.out"
umask(0);
FILE *out;
/* Ignore link following (CWE-59) for brevity */
out = fopen(OUTFILE, "w");
if (out) {
    fprintf(out, "hello world!\n");
    fclose(out);
}
```

The "rw-rw-rw-" string indicates that the owner, group, and world (all users) can read the file and write to it.

### CWE-732 example 2 (PHP)
This code creates a home directory for a new user, and makes that user the owner of the directory. If the new directory cannot be owned by the user, the directory is deleted.

Vulnerable:
```php
function createUserDir($username){
    $path = '/home/'.$username;
    if(!mkdir($path)){
        return false;
}
    if(!chown($path,$username)){
        rmdir($path);
        return false;
}
    return true;
}
```

Because the optional "mode" argument is omitted from the call to mkdir(), the directory is created with the default permissions 0777. Simply setting the new user as the owner of the directory does not explicitly change the permissions of the directory, leaving it with the default. This default allows any user to read and write to the directory, … This code may also be vulnerable to Path Traversal (CWE-22) attacks if an attacker supplies a non alphanumeric username.

### CWE-732 mitigations
- *Implementation:* When using a critical resource such as a configuration file, check to see if the resource has insecure permissions (such as being modifiable by any regular user) [REF-62], and generate an error or even exit the software if there is a possibility that the resource could have been modified by an unauthorized party.
- *Implementation/Installation:* During program startup, explicitly set the default permissions or umask to the most restrictive setting possible. Also set the appropriate permissions during program installation. This will prevent you from inheriting insecure permissions from any user who installs or runs the program.
- *Implementation/System Configuration/Operation:* When storing data in the cloud (e.g., S3 buckets, Azure blobs, Google Cloud Storage, etc.), use the provider's controls to disable public access.
- *Architecture and Design:* Divide the software into anonymous, normal, privileged, and administrative areas. Reduce the attack surface by carefully defining distinct user groups, privileges, and/or roles. Map these against data, functionality, and the related resources. Then set the permissions accordingly. This will allow you to maintain more fine-grained control over your …

### CWE-732 detection
- *Automated Static Analysis:* Automated static analysis may be effective in detecting permission problems for system resources such as files, directories, shared memory, device interfaces, etc. Automated techniques may be able to detect the use of library functions that modify …
- *Automated Dynamic Analysis:* Automated dynamic analysis may be effective in detecting permission problems for system resources such as files, directories, shared memory, device interfaces, etc. However, since the software's intended security policy might allow loose permissions …

### CWE-732 observed examples (real CVEs)
- CVE-2026-53657: helper agent in a Linux VM launcher creates a root-owned Unix domain socket with world-writable permissions, allowing code execution from VM guests
- CVE-2022-29527: Go application for cloud management creates a world-writable sudoers file that allows local attackers to inject sudo rules and escalate privileges to root by winning a race condition.
- CVE-2009-3482: Anti-virus product sets insecure "Everyone: Full Control" permissions for files under the "Program Files" folder, allowing attackers to replace executables with Trojan horses.
- CVE-2009-3897: Product creates directories with 0777 permissions at installation, allowing users to gain privileges and access a socket used for authentication.
- CVE-2009-3489: Photo editor installs a service with an insecure security descriptor, allowing users to stop or start the service, or execute commands as SYSTEM.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-754: Improper Check for Unusual or Exceptional Conditions

- **ID:** CWE-754
- **Abstraction:** Class
- **Languages:** Python
- **Look for in code:** `unchecked return value`, `missing error check`
- **Related:** ChildOf CWE-703 (Improper Check or Handling of Exceptional Conditions); CanPrecede CWE-416 (Use After Free)

### CWE-754 description
The product does not check or incorrectly checks for unusual or exceptional conditions that are not expected to occur frequently during day to day operation of the product.

### CWE-754 consequences
- **Integrity/Availability:** DoS: Crash, Exit, or Restart; Unexpected State. This could lead to instability, incorrect behavior, or a vulnerability. Any data that was produced as a result of a function call could be in a bad state upon return. If the return value is not …

### CWE-754 example 1 (C)
Consider the following code segment:

Vulnerable:
```c
char buf[10], cp_buf[10];
fgets(buf, 10, stdin);
strcpy(cp_buf, buf);
```

The programmer expects that when fgets() returns, buf will contain a null-terminated string of length 9 or less. But if an I/O error occurs, fgets() will not null-terminate buf. Furthermore, if the end of the file is reached before any characters are read, fgets() returns without writing anything to buf. In both of these situations, fgets() …

### CWE-754 example 2 (C)
The following code does not check to see if memory allocation succeeded before attempting to use the pointer returned by malloc().

Vulnerable:
```c
buf = (char*) malloc(req_size);
strncpy(buf, xfer, req_size);
```

- Depending upon the type and size of the application, it may be possible to free memory that is being used elsewhere so that execution can continue. - It is impossible for the program to perform a graceful exit if required. If the program is performing an atomic operation, it can leave the system in an inconsistent state. - The programmer has …

### CWE-754 mitigations
- *Implementation:* Check the results of all functions that return a value and verify that the value is expected.
- *Implementation:* If using exception handling, catch and throw specific exceptions instead of overly-general exceptions (CWE-396, CWE-397). Catch and handle exceptions as locally as possible so that exceptions do not propagate too far up the call stack (CWE-705). Avoid unchecked or uncaught exceptions where feasible (CWE-248).
- *Implementation:* Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. …
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

### CWE-754 detection
- *Automated Static Analysis:* Automated static analysis may be useful for detecting unusual conditions involving system resources or common programming idioms, but not for violations of business rules.
- *Manual Dynamic Analysis:* Identify error conditions that are not likely to occur during normal usage and trigger them. For example, run the program under low memory conditions, run with insufficient privileges or permissions, interrupt a transaction before it is completed, …

### CWE-754 observed examples (real CVEs)
- CVE-2023-49286: Chain: function in web caching proxy does not correctly check a return value (CWE-253) leading to a reachable assertion (CWE-617)
- CVE-2007-3798: Unchecked return value leads to resultant integer overflow and code execution.
- CVE-2006-4447: Program does not check return value when invoking functions to drop privileges, which could leave users with higher privileges than expected by forcing those functions to fail.
- CVE-2006-2916: Program does not check return value when invoking functions to drop privileges, which could leave users with higher privileges than expected by forcing those functions to fail.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-755: Improper Handling of Exceptional Conditions

- **ID:** CWE-755
- **Abstraction:** Class
- **Languages:** Python
- **Look for in code:** `improper exception handling`
- **Related:** ChildOf CWE-703 (Improper Check or Handling of Exceptional Conditions)

### CWE-755 description
The product does not handle or incorrectly handles an exceptional condition.

### CWE-755 consequences
- **Other:** Other

### CWE-755 example 1 (Java)
The following example attempts to resolve a hostname.

Vulnerable:
```java
protected void doPost (HttpServletRequest req, HttpServletResponse res) throws IOException {
    String ip = req.getRemoteAddr();
    InetAddress addr = InetAddress.getByName(ip);
    ...
    out.println("hello " + addr.getHostName());
}
```

A DNS lookup failure will cause the Servlet to throw an exception.

### CWE-755 example 2 (C)
The following example attempts to allocate memory for a character. After the call to malloc, an if statement is used to check whether the malloc function failed.

Vulnerable:
```c
foo=malloc(sizeof(char)); //the next line checks to see if malloc failed
if (foo==NULL) {
    //We do nothing so we just ignore the error.
}
```
Fixed:
```c
foo=malloc(sizeof(char)); //the next line checks to see if malloc failed
if (foo==NULL) {
    printf("Malloc failed to allocate memory resources");
    return -1;
}
```

The conditional successfully detects a NULL return value from malloc indicating a failure, however it does not do anything to handle the problem. Unhandled errors may have unexpected results and may cause the program to crash or terminate. Instead, the if block should contain statements that either attempt to fix the problem or notify the user that an error has occurred and continue processing or perform some cleanup and gracefully terminate the program. The following example notifies the user that the malloc function did not allocate the required memory resources and returns an …

### CWE-755 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-755 observed examples (real CVEs)
- CVE-2023-41151: SDK for OPC Unified Architecture (OPC UA) server has uncaught exception when a socket is blocked for writing but the server tries to send an error
- [REF-1374]: Chain: JavaScript-based cryptocurrency library can fall back to the insecure Math.random() function instead of reporting a failure (CWE-392), thus reducing the entropy (CWE-332) and leading to …
- CVE-2021-3011: virtual interrupt controller in a virtualization product allows crash of host by writing a certain invalid value to a register, which triggers a fatal error instead of returning an error code
- CVE-2008-4302: Chain: OS kernel does not properly handle a failure of a function call (CWE-755), leading to an unlock of a resource that was not locked (CWE-832), with resultant crash.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-758: Reliance on Undefined, Unspecified, or Implementation-Defined Behavior

- **ID:** CWE-758
- **Abstraction:** Class
- **Languages:** C
- **Look for in code:** `undefined behavior`
- **Related:** ChildOf CWE-710 (Improper Adherence to Coding Standards)

### CWE-758 description
The product uses an API function, data structure, or other entity in a way that relies on properties that are not always guaranteed to hold for that entity.

### CWE-758 consequences
- **Other:** Reduce Maintainability; Unexpected State; Quality Degradation

### CWE-758 example 1 (C)
This code assumes a particular function will always be found at a particular address. It assigns a pointer to that address and calls the function.

Vulnerable:
```c
int (*pt2Function) (float, char, char)=0x08040000;
int result2 = (*pt2Function) (12, 'a', 'b');
// Here we can inject code to execute.
```

The same function may not always be found at the same memory address. This could lead to a crash, or an attacker may alter the memory at the expected address, leading to arbitrary code execution.

### CWE-758 example 2 (C)
The following function returns a stack address.

Vulnerable:
```c
char* getName() {
    char name[STR_MAX];
    fillInName(name);
    return name;
}
```

### CWE-758 observed examples (real CVEs)
- CVE-2006-1902: Change in C compiler behavior causes resultant buffer overflows in programs that depend on behaviors that were undefined in the C standard.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-759: Use of a One-Way Hash without a Salt

- **ID:** CWE-759
- **Abstraction:** Variant
- **Look for in code:** `unsalted hash`
- **Related:** ChildOf CWE-916 (Use of Password Hash With Insufficient Computational Effort)

### CWE-759 description
The product uses a one-way cryptographic hash against an input that should not be reversible, such as a password, but the product does not also use a salt as part of the input.

### CWE-759 consequences
- **Access Control:** Bypass Protection Mechanism; Gain Privileges or Assume Identity. If an attacker can gain access to the hashes, then the lack of a salt makes it easier to conduct brute force attacks. For example, the hash value might be able to be pre-computed using dictionary …

### CWE-759 example 1 (C, Java)
In both of these examples, a user is logged in if their given password matches a stored password:

Vulnerable:
```c
unsigned char *check_passwd(char *plaintext) {
    ctext = simple_digest("sha1",plaintext,strlen(plaintext), ... );
    //Login if hash matches stored hash
    if (equal(ctext, secret_password())) {
        login_user();
}
}
```
Vulnerable:
```java
String plainText = new String(plainTextIn);
MessageDigest encer = MessageDigest.getInstance("SHA");
encer.update(plainTextIn);
byte[] digest = password.digest();
//Login if hash matches stored hash
if (equal(digest,secret_password())) {
    login_user();
}
```

This code relies exclusively on a password mechanism (CWE-309) using only one factor of authentication (CWE-308). If an attacker can steal or guess a user's password, they are given full access to their account. Note this code also uses SHA-1, which is a weak hash (CWE-328). It also does not use a salt (CWE-759).

### CWE-759 example 2 (Python)
In this example, a new user provides a new username and password to create an account. The program hashes the new user's password then stores it in a database.

Vulnerable:
```python
def storePassword(userName,Password):
    hasher = hashlib.new('md5')
    hasher.update(Password)
    hashedPassword = hasher.digest()
    # UpdateUserLogin returns True on success, False otherwise
    return updateUserLogin(userName,hashedPassword)
```
Fixed:
```python
def storePassword(userName,Password):
    hasher = hashlib.new('md5',b'SaltGoesHere')
    hasher.update(Password)
    hashedPassword = hasher.digest()
    # UpdateUserLogin returns True on success, False otherwise
    return updateUserLogin(userName,hashedPassword)
```

While it is good to avoid storing a cleartext password, the program does not provide a salt to the hashing function, thus increasing the chances of an attacker being able to reverse the hash and discover the original password if the database is compromised. Note that regardless of the usage of a salt, the md5 hash is no longer considered secure, so this example still exhibits CWE-327.

### CWE-759 mitigations
- *Implementation/Architecture and Design:* When using industry-approved techniques, use them correctly. Don't cut corners by skipping resource-intensive steps (CWE-325). These steps are often essential for preventing common attacks.
- *Architecture and Design:* Use an adaptive hash function that can be configured to change the amount of computational effort needed to compute the hash, such as the number of iterations ("stretching") or the amount of memory required. Some hash functions perform salting automatically. These functions can significantly increase the overhead for a brute force attack compared …
- *Architecture and Design:* If a technique that requires extra computational effort can not be implemented, then for each password that is processed, generate a new random salt using a strong random number generator with unpredictable seeds. Add the salt to the plaintext password before hashing it. When storing the hash, also store the salt. Do not use the same salt for …

### CWE-759 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- Binary Weakness Analysis - including …
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-759 observed examples (real CVEs)
- CVE-2008-1526: Router does not use a salt with a hash, making it easier to crack passwords.
- CVE-2006-1058: Router does not use a salt with a hash, making it easier to crack passwords.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-760: Use of a One-Way Hash with a Predictable Salt

- **ID:** CWE-760
- **Abstraction:** Variant
- **Look for in code:** `predictable salt`
- **Related:** ChildOf CWE-916 (Use of Password Hash With Insufficient Computational Effort)

### CWE-760 description
The product uses a one-way cryptographic hash against an input that should not be reversible, such as a password, but the product uses a predictable salt as part of the input.

### CWE-760 consequences
- **Access Control:** Bypass Protection Mechanism. This makes it easier for attackers to pre-compute the hash value using dictionary attack techniques such as rainbow tables, effectively disabling the protection that an unpredictable salt would …

### CWE-760 mitigations
- *Implementation:* If a technique that requires extra computational effort can not be implemented, then for each password that is processed, generate a new random salt using a strong random number generator with unpredictable seeds. Add the salt to the plaintext password before hashing it. When storing the hash, also store the salt. Do not use the same salt for …
- *Architecture and Design:* Use an adaptive hash function that can be configured to change the amount of computational effort needed to compute the hash, such as the number of iterations ("stretching") or the amount of memory required. Some hash functions perform salting automatically. These functions can significantly increase the overhead for a brute force attack compared …

### CWE-760 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-760 observed examples (real CVEs)
- CVE-2008-4905: Blogging software uses a hard-coded salt when calculating a password hash.
- CVE-2002-1657: Database server uses the username for a salt when encrypting passwords, simplifying brute force attacks.
- CVE-2001-0967: Server uses a constant salt when encrypting passwords, simplifying brute force attacks.
- CVE-2005-0408: Chain: product generates predictable MD5 hashes using a constant value combined with username, allowing authentication bypass.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-763: Release of Invalid Pointer or Reference

- **ID:** CWE-763
- **Abstraction:** Base
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `free(ptr + offset)`, `release of invalid pointer`
- **Related:** ChildOf CWE-404 (Improper Resource Shutdown or Release)

### CWE-763 description
The product attempts to return a memory resource to the system, but it calls the wrong release function or calls the appropriate release function incorrectly.

### CWE-763 consequences
- **Integrity/Availability/Confidentiality:** Modify Memory; DoS: Crash, Exit, or Restart; Execute Unauthorized Code or Commands. This weakness may result in the corruption of memory, and perhaps instructions, possibly leading to a crash. If the corrupted memory can be effectively controlled, it may be possible to execute …

### CWE-763 example 1 (C)
This code attempts to tokenize a string and place it into an array using the strsep function, which inserts a \0 byte in place of whitespace or a tab character. After finishing the loop, each string in the AP array points to a location within the input string.

Vulnerable:
```c
char **ap, *argv[10], *inputstring;
for (ap = argv; (*ap = strsep(&inputstring, " \t")) != NULL;)
    if (**ap != '\0')
        if (++ap >= &argv[10])
            break;
/.../
free(ap[4]);
```

Since strsep is not allocating any new memory, freeing an element in the middle of the array is equivalent to free a pointer in the middle of inputstring.

### CWE-763 example 2 (C++)
This example allocates a BarObj object using the new operator in C++, however, the programmer then deallocates the object using free(), which may lead to unexpected behavior.

Vulnerable:
```cpp
void foo(){
    BarObj *ptr = new BarObj()
    /* do some work with ptr here */
    ...
    free(ptr);
}
```
Fixed:
```cpp
void foo(){
    BarObj *ptr = new BarObj()
    /* do some work with ptr here */
    ...
    delete ptr;
}
```

Instead, the programmer should have either created the object with one of the malloc family functions, or else deleted the object with the delete operator.

### CWE-763 mitigations
- *Implementation:* Only call matching memory management functions. Do not mix and match routines. For example, when you allocate a buffer with malloc(), dispose of the original pointer with free().
- *Implementation:* When programming in C++, consider using smart pointers provided by the boost library to help correctly and consistently manage memory.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. For example, glibc in Linux provides protection against free of invalid pointers.
- *Architecture and Design:* Use a language that provides abstractions for memory allocation and deallocation.

### CWE-763 detection
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518] or valgrind [REF-480].

### CWE-763 observed examples (real CVEs)
- CVE-2025-11015: 3D engine rendering backend performs a delete[] on a buffer that was allocated using malloc()
- CVE-2019-11930: function "internally calls 'calloc' and returns a pointer at an index... inside the allocated buffer. This led to freeing invalid memory."

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-770: Allocation of Resources Without Limits or Throttling

- **ID:** CWE-770
- **Abstraction:** Base
- **CWE Top 25:** 2025
- **Look for in code:** `allocation without limits`, `unbounded queue`, `no rate limit`
- **Related:** ChildOf CWE-400 (Uncontrolled Resource Consumption); ChildOf CWE-665 (Improper Initialization)

### CWE-770 description
The product allocates a reusable resource or group of resources on behalf of an actor without imposing any intended restrictions on the size or number of resources that can be allocated.

### CWE-770 consequences
- **Availability:** DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory); DoS: Resource Consumption (Other). When allocating resources without limits, an attacker could prevent other systems, applications, or processes from accessing the same type of resource. It can be easy for an attacker to consume many …

### CWE-770 example 1 (C)
This code allocates a socket and forks each time it receives a new connection.

Vulnerable:
```c
sock=socket(AF_INET, SOCK_STREAM, 0);
while (1) {
    newsock=accept(sock, ...);
    printf("A connection has been accepted\n");
    pid = fork();
}
```

The program does not track how many connections have been made, and it does not limit the number of connections. Because forking is a relatively expensive operation, an attacker would be able to cause the system to run out of CPU, processes, or memory by making a large number of connections. Alternatively, an attacker could consume all available …

### CWE-770 example 2 (C)
In the following example a server socket connection is used to accept a request to store data on the local file system using a specified filename. The method openSocketConnection establishes a server socket to accept requests from a client. When a client establishes a connection to this service the getNextMessage method is first used to retrieve from the socket the name of the file to store the …

Vulnerable:
```c
int writeDataFromSocketToFile(char *host, int port)
{
    char filename[FILENAME_SIZE];
    char buffer[BUFFER_SIZE];
    int socket = openSocketConnection(host, port);
    if (socket < 0) {
        printf("Unable to open socket connection");
        return(FAIL);
}
    if (getNextMessage(socket, filename, FILENAME_SIZE) > 0) {
        if (openFileToWrite(filename) > 0) {
            while (getNextMessage(socket, buffer, BUFFER_SIZE) > 0){
                if (!(writeToFile(buffer) > 0))
                    break;
}
}
        closeFile();
}
    closeSocket(socket);
}
```

This example creates a situation where data can be dumped to a file on the local file system without any limits on the size of the file. This could potentially exhaust file or disk resources and/or limit other clients' ability to access the service.

### CWE-770 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* Limit the amount of resources that are accessible to unprivileged users. Set per-user limits for resources. Allow the system administrator to define these limits. Be careful to avoid CWE-410.
- *Architecture and Design:* Design throttling mechanisms into the system architecture. The best protection is to limit the amount of resources that an unauthorized user can cause to be expended. A strong authentication and access control model will help prevent such attacks from occurring in the first place, and it will help the administrator to identify who is committing …
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …

### CWE-770 detection
- *Manual Static Analysis:* Manual static analysis can be useful for finding this weakness, but it might not achieve desired code coverage within limited time constraints. If denial-of-service is not considered a significant risk, or if there is strong emphasis on consequences …
- *Automated Dynamic Analysis:* Certain automated dynamic analysis techniques may be effective in producing side effects of uncontrolled resource allocation problems, especially with resources such as processes, memory, and connections. The technique may involve generating a large …

### CWE-770 observed examples (real CVEs)
- CVE-2019-19911: Chain: Python library does not limit the resources used to process images that specify a very large number of bands (CWE-1284), leading to excessive memory consumption (CWE-789) or an integer …
- CVE-2009-4017: Language interpreter does not restrict the number of temporary files being created when handling a MIME request with a large number of parts..
- CVE-2009-2726: Driver does not use a maximum width when invoking sscanf style functions, causing stack consumption.
- CVE-2009-2540: Large integer value for a length property in an object causes a large amount of memory allocation.
- CVE-2009-2054: Product allows exhaustion of file descriptors when processing a large number of TCP packets.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-776: Improper Restriction of Recursive Entity References in DTDs (Billion Laughs Attack)

- **ID:** CWE-776
- **Abstraction:** Base
- **Languages:** XML
- **Also known as:** XEE, Billion Laughs Attack, XML Bomb
- **Look for in code:** `entity expansion`, `billion laughs`
- **Related:** ChildOf CWE-674 (Uncontrolled Recursion); ChildOf CWE-405 (Asymmetric Resource Consumption (Amplification))

### CWE-776 description
The product uses XML documents and allows their structure to be defined with a Document Type Definition (DTD), but it does not properly control the number of recursive definitions of entities.

### CWE-776 consequences
- **Availability:** DoS: Resource Consumption (Other). If the DTD contains a large number of nested or recursive entities, this allows the attacker to expand data exponentially when the DTD is parsed, quickly consuming all system resources.

### CWE-776 mitigations
- *Implementation:* Before parsing XML files with associated DTDs, scan for recursive entity declarations and do not continue parsing potentially explosive content.

### CWE-776 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-776 observed examples (real CVEs)
- CVE-2008-3281: XEE in XML-parsing library.
- CVE-2011-3288: XML bomb / XEE in enterprise communication product.
- CVE-2011-1755: "Billion laughs" attack in XMPP server daemon.
- CVE-2009-1955: XML bomb in web server module
- CVE-2003-1564: Parsing library allows XML bomb

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-787: Out-of-bounds Write

- **ID:** CWE-787
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Assembly, C, C++, Memory-Unsafe
- **Also known as:** Memory Corruption
- **Look for in code:** `memcpy`, `strcpy`, `buf[i] =`, `write past end`, `loop bound`, `memset`
- **Related:** ChildOf CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-787 description
The product writes data past the end, or before the beginning, of the intended buffer.

### CWE-787 consequences
- **Integrity:** Modify Memory; Execute Unauthorized Code or Commands. Write operations could cause memory corruption. In some cases, an adversary can modify control data such as return addresses in order to execute unexpected code.
- **Availability:** DoS: Crash, Exit, or Restart. Attempting to access out-of-range, invalid, or unauthorized memory could cause the product to crash.
- **Other:** Unexpected State. Subsequent write operations can produce undefined or unexpected results.

### CWE-787 example 1 (C)
The following code attempts to save four different identification numbers into an array.

Vulnerable:
```c
int id_sequence[3];
/* Populate the id array. */
id_sequence[0] = 123;
id_sequence[1] = 234;
id_sequence[2] = 345;
id_sequence[3] = 456;
```

Since the array is only allocated to hold three elements, the valid indices are 0 to 2; so, the assignment to id_sequence[3] is out of bounds.

### CWE-787 example 2 (C)
In the following code, it is possible to request that memcpy move a much larger segment of memory than assumed:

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

### CWE-787 mitigations
- *Implementation:* Consider adhering to the following rules when allocating and managing an application's memory:
- Double check that the buffer is as large as specified.
- When using functions that accept a number of bytes to copy, such as strncpy(), be aware that if the destination buffer size is equal to the source buffer size, it may not NULL-terminate the …
- *Implementation:* Replace unbounded copy functions with analogous functions that support length arguments, such as strcpy with strncpy. Create these if they are not available.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. Examples include the Safe C String Library (SafeStr) by Messier and Viega [REF-57], and the Strsafe.h library from Microsoft [REF-56]. These libraries provide safer versions of overflow-prone string-handling …
- *Operation/Build and Compilation:* Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking. D3-SFCV (Stack Frame …

### CWE-787 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis generally does not account for …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

### CWE-787 observed examples (real CVEs)
- CVE-2026-7270: Chain: calculation expression does not use parentheses to address operator precedence (CWE-783), causing an incorrect calculation (CWE-682) leading to a buffer overflow (CWE-787).
- CVE-2025-27363: Font rendering library does not properly handle assigning a signed short value to an unsigned long (CWE-195), leading to an integer wraparound (CWE-190), causing too small of a buffer (CWE-131), …
- CVE-2023-1017: The reference implementation code for a Trusted Platform Module does not implement length checks on data, allowing for an attacker to write 2 bytes past the end of a buffer.
- CVE-2021-21220: Chain: insufficient input validation (CWE-20) in browser allows heap corruption (CWE-787), as exploited in the wild per CISA KEV.
- CVE-2021-28664: GPU kernel driver allows memory corruption because a user can obtain read/write access to read-only pages, as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-789: Memory Allocation with Excessive Size Value

- **ID:** CWE-789
- **Abstraction:** Variant
- **Languages:** C, C++
- **Also known as:** Stack Exhaustion
- **Look for in code:** `malloc(size from input)`, `alloca(`, `unbounded allocation`
- **Related:** ChildOf CWE-770 (Allocation of Resources Without Limits or Throttling); CanPrecede CWE-476 (NULL Pointer Dereference)

### CWE-789 description
The product allocates memory based on an untrusted, large size value, but it does not ensure that the size is within expected limits, allowing arbitrary amounts of memory to be allocated.

### CWE-789 consequences
- **Availability:** DoS: Resource Consumption (Memory). Not controlling memory allocation can result in a request for too much system memory, possibly leading to a crash of the application due to out-of-memory conditions, or the consumption of a large …

### CWE-789 example 1 (C)
Consider the following code, which accepts an untrusted size value and allocates a buffer to contain a string of the given size.

Vulnerable:
```c
unsigned int size = GetUntrustedInt();
/* ignore integer overflow (CWE-190) for this example */
unsigned int totBytes = size * sizeof(char);
char *string = (char *)malloc(totBytes);
InitializeString(string);
```

12345678 This will cause 305,419,896 bytes (over 291 megabytes) to be allocated for the string.

### CWE-789 example 2 (Java)
Consider the following code, which accepts an untrusted size value and uses the size as an initial capacity for a HashMap.

Vulnerable:
```java
unsigned int size = GetUntrustedInt();
HashMap list = new HashMap(size);
```

The HashMap constructor will verify that the initial capacity is not negative, however there is no check in place to verify that sufficient memory is present. If the attacker provides a large enough value, the application will run into an OutOfMemoryError.

### CWE-789 mitigations
- *Implementation/Architecture and Design:* Perform adequate input validation against any value that influences the amount of memory that is allocated. Define an appropriate strategy for handling requests that exceed the limit, and consider supporting a configuration option so that the administrator can extend the amount of memory to be used if necessary.

### CWE-789 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-789 observed examples (real CVEs)
- CVE-2023-2253: Query capability for API endpoint allows a large value for number of records to return, leading to allocation of a large array
- CVE-2019-19911: Chain: Python library does not limit the resources used to process images that specify a very large number of bands (CWE-1284), leading to excessive memory consumption (CWE-789) or an integer …
- CVE-2010-3701: program uses ::alloca() for encoding messages, but large messages trigger segfault
- CVE-2008-1708: memory consumption and daemon exit by specifying a large value in a length field
- CVE-2008-0977: large value in a length field leads to memory consumption and crash when no more memory is available

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-798: Use of Hard-coded Credentials

- **ID:** CWE-798
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024
- **Languages:** Python
- **Look for in code:** `password = "`, `api_key = "`, `SECRET_KEY = "`, `hardcoded token`, `BEGIN PRIVATE KEY`
- **Related:** ChildOf CWE-1391 (Use of Weak Credentials); ChildOf CWE-344 (Use of Invariant Value in Dynamically Changing Context); ChildOf CWE-671 (Lack of Administrator Control over Security); PeerOf CWE-257 (Storing Passwords in a Recoverable Format)

### CWE-798 description
The product contains hard-coded credentials, such as a password or cryptographic key.

### CWE-798 consequences
- **Access Control:** Bypass Protection Mechanism. If hard-coded passwords are used, it is almost certain that malicious users will gain access to the account in question. Any user of the product that hard-codes passwords may be able to extract the …
- **Integrity/Confidentiality/Availability/Access Control/Other:** Read Application Data; Gain Privileges or Assume Identity; Execute Unauthorized Code or Commands; Other. This weakness can lead to the exposure of resources or functionality to unintended actors, possibly providing attackers with sensitive information or even execute arbitrary code. If the password is …

### CWE-798 example 1 (Java)
The following code uses a hard-coded password to connect to a database:

Vulnerable:
```java
...
DriverManager.getConnection(url, "scott", "tiger");
...
```

This is an example of an external hard-coded password on the client-side of a connection. This code will run successfully, but anyone who has access to it will have access to the password. Once the program has shipped, there is no going back from the database user "scott" with a password of "tiger" unless the program is patched. A devious employee …

### CWE-798 example 2 (C, Java)
The following code is an example of an internal hard-coded password in the back-end:

Vulnerable:
```c
int VerifyAdmin(char *password) {
    if (strcmp(password, "Mew!")) {
                                         printf("Incorrect Password!\n");
        return(0)
}
    printf("Entering Diagnostic Mode...\n");
    return(1);
}
```
Vulnerable:
```java
int VerifyAdmin(String password) {
    if (!password.equals("Mew!")) {
        return(0)
}
    //Diagnostic Mode
    return(1);
}
```

Every instance of this program can be placed into diagnostic mode with the same password. Even worse is the fact that if this program is distributed as a binary-only distribution, it is very difficult to change that password or disable this "functionality."

### CWE-798 mitigations
- *Architecture and Design:* For outbound authentication: store passwords, keys, and other credentials outside of the code in a strongly-protected, encrypted configuration file or database that is protected from access by all outsiders, including other local users on the same system. Properly protect the key (CWE-320). If you cannot use encryption to protect the file, then …
- *Architecture and Design:* For inbound authentication: Rather than hard-code a default username and password, key, or other authentication credentials for first time logins, utilize a "first login" mode that requires the user to enter a unique strong password or key.
- *Architecture and Design:* If the product must contain hard-coded credentials or they cannot be removed, perform access control checks and limit which entities can access the feature that requires the hard-coded credentials. For example, a feature might only be enabled through the system console instead of through a network connection.
- *Architecture and Design:* For inbound authentication using passwords: apply strong one-way hashes to passwords and store those hashes in a configuration file or database with appropriate access control. That way, theft of the file/database still requires the attacker to try to crack the password. When handling an incoming password during authentication, take the hash of …

### CWE-798 detection
- *Automated Static Analysis:* Automated white box techniques have been published for detecting hard-coded credentials for incoming authentication, but there is some expert disagreement regarding their effectiveness and applicability to a broad range of methods.
- *Manual Static Analysis:* This weakness may be detectable using manual code analysis. Unless authentication is decentralized and applied throughout the product, there can be sufficient time for the analyst to find incoming authentication routines and examine the program …

### CWE-798 observed examples (real CVEs)
- CVE-2022-40263: Software for biological cell analysis has hard-coded credentials, leading to leak of Protected Health Information (PHI)
- CVE-2022-29953: Condition Monitor firmware has a maintenance interface with hard-coded credentials
- CVE-2022-29960: Engineering Workstation uses hard-coded cryptographic keys that could allow for unauthorized filesystem access and privilege escalation
- CVE-2022-29964: Distributed Control System (DCS) has hard-coded passwords for local shell access
- CVE-2022-30997: Programmable Logic Controller (PLC) has a maintenance service that uses undocumented, hard-coded credentials

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-805: Buffer Access with Incorrect Length Value

- **ID:** CWE-805
- **Abstraction:** Base
- **Languages:** Assembly, C, C++, Memory-Unsafe
- **Look for in code:** `memcpy(dst, src, sizeof(src))`, `strncpy(dst, src, strlen(src))`
- **Related:** ChildOf CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-805 description
The product uses a sequential operation to read or write a buffer, but it uses an incorrect length value that causes it to access memory that is outside of the bounds of the buffer.

### CWE-805 consequences
- **Integrity/Confidentiality/Availability:** Read Memory; Modify Memory; Execute Unauthorized Code or Commands. When the length value exceeds the size of the destination, an out-of-bounds read or write could occur. Buffer overflows often can be used to execute arbitrary code, which is usually outside the scope …
- **Availability:** Modify Memory; DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU). Buffer overflows generally lead to crashes. Other attacks leading to lack of availability are possible, including putting the program into an infinite loop.

### CWE-805 example 1 (C)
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

This function allocates a buffer of 64 bytes to store the hostname under the assumption that the maximum length value of hostname is 64 bytes, however there is no guarantee that the hostname will not be larger than 64 bytes. If an attacker specifies an address which resolves to a very large hostname, then the function may overwrite sensitive data … Note that this example also contains an unchecked return value (CWE-252) that can lead to a NULL pointer dereference (CWE-476).

### CWE-805 example 2 (C)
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

### CWE-805 mitigations
- *Implementation:* Consider adhering to the following rules when allocating and managing an application's memory:
- Double check that the buffer is as large as specified.
- When using functions that accept a number of bytes to copy, such as strncpy(), be aware that if the destination buffer size is equal to the source buffer size, it may not NULL-terminate the …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. Examples include the Safe C String Library (SafeStr) by Messier and Viega [REF-57], and the Strsafe.h library from Microsoft [REF-56]. These libraries provide safer versions of overflow-prone string-handling …
- *Operation/Build and Compilation:* Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking. D3-SFCV (Stack Frame …
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …

### CWE-805 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis generally does not account for …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the product using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The product's operation may …

### CWE-805 observed examples (real CVEs)
- CVE-2011-1959: Chain: large length value causes buffer over-read (CWE-126)
- CVE-2011-1848: Use of packet length field to make a calculation, then copy into a fixed-size buffer
- CVE-2011-0105: Chain: retrieval of length value from an uninitialized memory location
- CVE-2011-0606: Crafted length value in document reader leads to buffer overflow
- CVE-2011-0651: SSL server overflow when the sum of multiple length fields exceeds a given value

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-822: Untrusted Pointer Dereference

- **ID:** CWE-822
- **Abstraction:** Base
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `untrusted pointer dereference`
- **Related:** ChildOf CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer); CanPrecede CWE-125 (Out-of-bounds Read); CanPrecede CWE-787 (Out-of-bounds Write)

### CWE-822 description
The product obtains a value from an untrusted source, converts this value to a pointer, and dereferences the resulting pointer.

### CWE-822 consequences
- **Confidentiality:** Read Memory. If the dereferencing operation is for a read, then the attack might allow reading of sensitive data, cause a crash, or set a variable to an unexpected value (since the value will be read from an …
- **Availability:** DoS: Crash, Exit, or Restart. If the untrusted pointer references a memory location that is not accessible to the product, or points to a location that is "malformed" or larger than expected by a read or write operation, the …
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands; Modify Memory. If the pointer is dereferenced for a write operation, the attack might allow modification of critical state variables, cause a crash, or execute code. If the untrusted pointer is used in a function …

### CWE-822 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-822 observed examples (real CVEs)
- CVE-2007-5655: message-passing framework interprets values in packets as pointers, causing a crash.
- CVE-2010-2299: labeled as a "type confusion" issue, also referred to as a "stale pointer." However, the bug ID says "contents are simply interpreted as a pointer... renderer ordinarily doesn't supply this pointer …
- CVE-2009-1719: Untrusted dereference using undocumented constructor.
- CVE-2009-1250: An error code is incorrectly checked and interpreted as a pointer, leading to a crash.
- CVE-2009-0311: An untrusted value is obtained from a packet and directly called as a function pointer, leading to code execution.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-823: Use of Out-of-range Pointer Offset

- **ID:** CWE-823
- **Abstraction:** Base
- **Languages:** C, C++, Memory-Unsafe
- **Also known as:** Untrusted pointer offset
- **Look for in code:** `pointer arithmetic with untrusted offset`
- **Related:** ChildOf CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer); CanPrecede CWE-125 (Out-of-bounds Read); CanPrecede CWE-787 (Out-of-bounds Write)

### CWE-823 description
The product performs pointer arithmetic on a valid pointer, but it uses an offset that can point outside of the intended range of valid memory locations for the resulting pointer.

The offset might be out-of-range if it comes from an untrusted source, is the result of an incorrect calculation, or occurs because of another error. If an attacker can control or influence the offset so that it points outside of the intended boundaries of the structure, then the attacker may be able to read or write to memory locations that are used elsewhere in the product. As a result, the attack might change the state of the product as accessed through program variables, cause a crash or instable behavior, and possibly lead to code execution.

### CWE-823 consequences
- **Confidentiality:** Read Memory. If the untrusted pointer is used in a read operation, an attacker might be able to read sensitive portions of memory.
- **Availability:** DoS: Crash, Exit, or Restart. If the untrusted pointer references a memory location that is not accessible to the program, or points to a location that is "malformed" or larger than expected by a read or write operation, the …
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands; Modify Memory. If the untrusted pointer is used in a function call, or points to unexpected data in a write operation, then code execution may be possible.

### CWE-823 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-823 observed examples (real CVEs)
- CVE-2010-2160: Invalid offset in undocumented opcode leads to memory corruption.
- CVE-2010-1281: Multimedia player uses untrusted value from a file when using file-pointer calculations.
- CVE-2009-3129: Spreadsheet program processes a record with an invalid size field, which is later used as an offset.
- CVE-2009-2694: Instant messaging library does not validate an offset value specified in a packet.
- CVE-2009-2687: Language interpreter does not properly handle invalid offsets in JPEG image, leading to out-of-bounds memory access and crash.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-829: Inclusion of Functionality from Untrusted Control Sphere

- **ID:** CWE-829
- **Abstraction:** Base
- **Look for in code:** `include untrusted functionality`, `script src from user`
- **Related:** ChildOf CWE-669 (Incorrect Resource Transfer Between Spheres)

### CWE-829 description
The product imports, requires, or includes executable functionality (such as a library) from a source that is outside of the intended control sphere.

### CWE-829 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands. An attacker could insert malicious functionality into the program by causing the program to download code that the attacker has placed into the untrusted control sphere, such as a malicious web site. …

### CWE-829 example 1 (HTML)
This login webpage includes a weather widget from an external website:

Vulnerable:
```html
<div class="header"> Welcome!
    <div id="loginBox">Please Login:
        <form id ="loginForm" name="loginForm" action="login.php" method="post">
        Username: <input type="text" name="username" />
        <br/>
        Password: <input type="password" name="password" />
        <input type="submit" value="Login" />
        </form>
</div>
    <div id="WeatherWidget">
        <script type="text/javascript" src="externalDomain.example.com/weatherwidget.js"></script>
</div>
</div>
```

This webpage is now only as secure as the external domain it is including functionality from. If an attacker compromised the external domain and could add malicious scripts to the weatherwidget.js file, the attacker would have complete control, as seen in any XSS weakness (CWE-79). This line of javascript changes the login form's original action target from the original website to an attack site. As a result, if a user attempts to login their username and password will be sent directly to the attack site.

### CWE-829 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482].
- *Architecture and Design:* When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs. For example, ID 1 could map to "inbox.txt" and ID 2 could map to "profile.txt". Features such as the ESAPI AccessReferenceMap …
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …

### CWE-829 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-829 observed examples (real CVEs)
- CVE-2010-2076: Product does not properly reject DTDs in SOAP messages, which allows remote attackers to read arbitrary files, send HTTP requests to intranet servers, or cause a denial of service.
- CVE-2004-0285: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2004-0030: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2004-0068: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2005-2157: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-833: Deadlock

- **ID:** CWE-833
- **Abstraction:** Base
- **Languages:** Python
- **Look for in code:** `deadlock`, `lock order`
- **Related:** ChildOf CWE-667 (Improper Locking)

### CWE-833 description
The product contains multiple threads or executable segments that are waiting for each other to release a necessary lock, resulting in deadlock.

### CWE-833 consequences
- **Availability:** DoS: Resource Consumption (CPU); DoS: Resource Consumption (Other); DoS: Crash, Exit, or Restart. Each thread of execution will "hang" and prevent tasks from completing. In some cases, CPU consumption may occur if a lock check occurs in a tight loop.

### CWE-833 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-833 observed examples (real CVEs)
- CVE-1999-1476: A bug in some Intel Pentium processors allow DoS (hang) via an invalid "CMPXCHG8B" instruction, causing a deadlock
- CVE-2009-2857: OS deadlock
- CVE-2009-1961: OS deadlock involving 3 separate functions
- CVE-2009-2699: deadlock in library
- CVE-2009-4272: deadlock triggered by packets that force collisions in a routing table

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-835: Loop with Unreachable Exit Condition (Infinite Loop)

- **ID:** CWE-835
- **Abstraction:** Base
- **Also known as:** Infinite Loop
- **Look for in code:** `infinite loop`, `while (true) on input`
- **Related:** ChildOf CWE-834 (Excessive Iteration)

### CWE-835 description
The product contains an iteration or loop with an exit condition that cannot be reached, i.e., an infinite loop.

### CWE-835 consequences
- **Availability:** DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory); DoS: Amplification. An infinite loop will cause unexpected consumption of resources, such as CPU cycles or memory. The software's operation may slow down, or cause a long time to respond.

### CWE-835 example 1 (C)
In the following code the method processMessagesFromServer attempts to establish a connection to a server and read and process messages from the server. The method uses a do/while loop to continue trying to establish the connection to the server when an attempt fails.

Vulnerable:
```c
int processMessagesFromServer(char *hostaddr, int port) {
    ...
    int servsock;
    int connected;
    struct sockaddr_in servaddr;
    // create socket to connect to server
    servsock = socket( AF_INET, SOCK_STREAM, 0);
    memset( &servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = AF_INET;
    servaddr.sin_port = htons(port);
    servaddr.sin_addr.s_addr = inet_addr(hostaddr);
    do {
        // establish connection to server
        connected = connect(servsock, (struct sockaddr *)&servaddr, sizeof(servaddr));
        // if connected then read and process messages from server
        if (connected > -1) {
            // read and process messages
            ...
}
    // keep trying to establish connection to the server
    } while (connected < 0);
    // close socket and return success or failure
... (truncated)
```
Fixed:
```c
int processMessagesFromServer(char *hostaddr, int port) {
    ...
    // initialize number of attempts counter
    int count = 0;
    do {
        // establish connection to server
        connected = connect(servsock, (struct sockaddr *)&servaddr, sizeof(servaddr));
        // increment counter
        count++;
        // if connected then read and process messages from server
        if (connected > -1) {
            // read and process messages
            ...
}
    // keep trying to establish connection to the server
    // up to a maximum number of attempts
    } while (connected < 0 && count < MAX_ATTEMPTS);
    // close socket and return success or failure
    ...
}
```

However, this will create an infinite loop if the server does not respond. This infinite loop will consume system resources and can be used to create a denial of service attack. To resolve this a counter should be used to limit the number of attempts to establish a connection to the server, as in the following code.

### CWE-835 example 2 (Java)
For this example, the method isReorderNeeded is part of a bookstore application that determines if a particular book needs to be reordered based on the current inventory count and the rate at which the book is being sold.

Vulnerable:
```java
public boolean isReorderNeeded(String bookISBN, int rateSold) {
    boolean isReorder = false;
    int minimumCount = 10;
    int days = 0;
    // get inventory count for book
    int inventoryCount = inventory.getIventoryCount(bookISBN);
    // find number of days until inventory count reaches minimum
    while (inventoryCount > minimumCount) {
        inventoryCount = inventoryCount - rateSold;
        days++;
}
    // if number of days within reorder timeframe
    // set reorder return boolean to true
    if (days > 0 && days < 5) {
        isReorder = true;
}
    return isReorder;
}
```
Fixed:
```java
public boolean isReorderNeeded(String bookISBN, int rateSold) {
    ...
    // validate rateSold variable
    if (rateSold < 1) {
        return isReorder;
}
    ...
}
```

However, the while loop will become an infinite loop if the rateSold input parameter has a value of zero since the inventoryCount will never fall below the minimumCount. In this case the input parameter should be validated to ensure that a value of zero does not cause an infinite loop, as in the following code.

### CWE-835 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-835 observed examples (real CVEs)
- CVE-2025-32399: Chain: library for implementing Profinet devices does not check an input for a loop condition (CWE-606), allowing an infinite loop (CWE-835) via a crafted RPC packet
- CVE-2022-22224: Chain: an operating system does not properly process malformed Open Shortest Path First (OSPF) Type/Length/Value Identifiers (TLV) (CWE-703), which can cause the process to enter an infinite loop …
- CVE-2022-25304: A Python machine communication platform did not account for receiving a malformed packet with a null size, causing the receiving function to never update the message buffer and be caught in an …
- CVE-2011-1027: Chain: off-by-one error (CWE-193) leads to infinite loop (CWE-835) using invalid hex-encoded characters.
- CVE-2011-1142: Chain: self-referential values in recursive definitions lead to infinite loop.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-841: Improper Enforcement of Behavioral Workflow

- **ID:** CWE-841
- **Abstraction:** Class
- **Look for in code:** `workflow step skipped`
- **Related:** ChildOf CWE-691 (Insufficient Control Flow Management)

### CWE-841 description
The product supports a session in which more than one behavior must be performed by an actor, but it does not properly ensure that the actor performs the behaviors in the required sequence or timeframe.

### CWE-841 consequences
- **Other:** Alter Execution Logic; Unexpected State. By performing actions in an unexpected order, or by omitting steps, an attacker could manipulate the business logic of the product or cause it to enter an invalid state. In some cases, this can also …

### CWE-841 example 1 (Python)
This code is part of an FTP server and deals with various commands that could be sent by a user. It is intended that a user must successfully login before performing any other action such as retrieving or listing files.

Vulnerable:
```python
def dispatchCommand(command, user, args):
    if command == 'Login':
        loginUser(args)
        return
    # user has requested a file
    if command == 'Retrieve_file':
           if authenticated(user) and ownsFile(user,args):
            sendFile(args)
            return
    if command == 'List_files':
        listFiles(args)
        return
    ...
```
Fixed:
```python
def dispatchCommand(command, user, args):
    ...
    if command == 'List_files':
        if authenticated(user) and ownsDirectory(user,args):
            listFiles(args)
            return
    ...
```

The server correctly avoids sending files to a user that isn't logged in and doesn't own the file. However, the server will incorrectly list the files in any directory without confirming the command came from an authenticated user, and that the user is authorized to see the directory's contents.

### CWE-841 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-841 observed examples (real CVEs)
- CVE-2011-0348: Bypass of access/billing restrictions by sending traffic to an unrestricted destination before sending to a restricted destination.
- CVE-2007-3012: Attacker can access portions of a restricted page by canceling out of a dialog.
- CVE-2009-5056: Ticket-tracking system does not enforce a permission setting.
- CVE-2004-2164: Shopping cart does not close a database connection when user restores a previous order, leading to connection exhaustion.
- CVE-2003-0777: Chain: product does not properly handle dropped connections, leading to missing NULL terminator (CWE-170) and segmentation fault.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-843: Access of Resource Using Incompatible Type (Type Confusion)

- **ID:** CWE-843
- **Abstraction:** Base
- **Languages:** C, C++, Python
- **Also known as:** Type Confusion, Object Type Confusion
- **Look for in code:** `type confusion`, `union`, `void * cast`, `static_cast`, `reinterpret_cast`
- **Related:** ChildOf CWE-704 (Incorrect Type Conversion or Cast); CanPrecede CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-843 description
The product allocates or initializes a resource such as a pointer, object, or variable using one type, but it later accesses that resource using a type that is incompatible with the original type.

### CWE-843 consequences
- **Other:** Varies by Context. When the product accesses the resource using an incompatible type, this could trigger logical errors because the resource does not have expected properties.
- **Availability/Integrity/Confidentiality:** Read Memory; Modify Memory; Execute Unauthorized Code or Commands; DoS: Crash, Exit, or Restart. If a memory buffer is accessed using an incompatible type, and the allocated buffer is smaller than the type that the code is attempting to access, then an attacker could read or write memory outside …

### CWE-843 example 1 (C)
The following code uses a union to support the representation of different types of messages. It formats messages differently, depending on their type.

Vulnerable:
```c
#define NAME_TYPE 1
#define ID_TYPE 2
struct MessageBuffer
{
    int msgType;
    union {
        char *name;
        int nameID;
};
};
int main (int argc, char **argv) {
    struct MessageBuffer buf;
    char *defaultMessage = "Hello World";
    buf.msgType = NAME_TYPE;
    buf.name = defaultMessage;
    printf("Pointer of buf.name is %p\n", buf.name);
    /* This particular value for nameID is used to make the code architecture-independent. If coming from untrusted input, it could be any value. */
    buf.nameID = (int)(defaultMessage + 1);
    printf("Pointer of buf.name is now %p\n", buf.name);
    if (buf.msgType == NAME_TYPE) {
        printf("Message: %s\n", buf.name);
}
... (truncated)
```

The code intends to process the message as a NAME_TYPE, and sets the default message to "Hello World." However, since both buf.name and buf.nameID are part of the same union, they can act as aliases for the same memory location, depending on memory layout after compilation. As a result, modification of buf.nameID - an int - can effectively modify the pointer that is stored in buf.name - a string.

### CWE-843 example 2 (PHP)
The following PHP code accepts a value, adds 5, and prints the sum.

Vulnerable:
```php
$value = $_GET['value'];
$sum = $value + 5;
echo "value parameter is '$value'<p>";
echo "SUM is $sum";
```

value=123

### CWE-843 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-843 observed examples (real CVEs)
- CVE-2025-32352: Type confusion in PHP app allows authentication bypass when users have passwords whose MD5 hashes can be interpreted as numbers
- CVE-2010-4577: Type confusion in CSS sequence leads to out-of-bounds read.
- CVE-2011-0611: Size inconsistency allows code execution, first discovered when it was actively exploited in-the-wild.
- CVE-2010-0258: Improperly-parsed file containing records of different types leads to code execution when a memory location is interpreted as a different object than intended.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
