# CWE weakness cards CWE-116 to CWE-209


## CWE-116: Improper Encoding or Escaping of Output

- **ID:** CWE-116
- **Abstraction:** Class
- **Languages:** Go
- **Also known as:** Output Sanitization, Output Validation, Output Encoding
- **Look for in code:** `missing output encoding`, `log injection`
- **Related:** ChildOf CWE-707 (Improper Neutralization); CanPrecede CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)

### CWE-116 description
The product prepares a structured message for communication with another component, but encoding or escaping of the data is either missing or done incorrectly. As a result, the intended structure of the message is not preserved.

### CWE-116 consequences
- **Integrity/Confidentiality/Availability/Access Control:** Modify Application Data; Execute Unauthorized Code or Commands; Bypass Protection Mechanism. The communications between components can be modified in unexpected ways. If an application uses attacker-supplied inputs to construct a structured message without properly encoding or escaping, then …

### CWE-116 example 1 (JSP)
This code displays an email address that was submitted as part of a form.

Vulnerable:
```jsp
<% String email = request.getParameter("email"); %>
...
Email Address: <%= email %>
```

The value read from the form parameter is reflected back to the client browser without having been encoded prior to output, allowing various XSS attacks (CWE-79).

### CWE-116 example 2 (Perl)
Consider a chat application in which a front-end web application communicates with a back-end server. The back-end is legacy code that does not perform authentication or authorization, so the front-end must implement it. The chat protocol supports two commands, SAY and BAN, although only administrators can use the BAN command. Each argument must be separated by a single space. The raw inputs are …

Vulnerable:
```perl
$inputString = readLineFromFileHandle($serverFH);
# generate an array of strings separated by the "|" character.
@commands = split(/\|/, $inputString);
foreach $cmd (@commands) {
    # separate the operator from its arguments based on a single whitespace
    ($operator, $args) = split(/ /, $cmd, 2);
    $args = UrlDecode($args);
    if ($operator eq "BAN") {
        ExecuteBan($args);
}
    elsif ($operator eq "SAY") {
        ExecuteSay($args);
}
}
```
Vulnerable:
```perl
$inputString = GetUntrustedArgument("command");
($cmd, $argstr) = split(/\s+/, $inputString, 2);
# removes extra whitespace and also changes CRLF's to spaces
$argstr =~ s/\s+/ /gs;
$argstr = UrlEncode($argstr);
if (($cmd eq "BAN") && (! IsAdministrator($username))) {
    die "Error: you are not the admin.\n";
}
# communicate with file server using a file handle
$fh = GetServerFileHandle("myserver");
print $fh "$cmd $argstr\n";
```

First let's look at the back end command processor code The front end web application receives a command, encodes it for sending to the server, performs the authorization check, and sends the command to the server.

### CWE-116 mitigations
- *Implementation:* When exchanging data between components, ensure that both components are using the same character encoding. Ensure that the proper encoding is applied at each interface. Explicitly set the encoding you are using whenever the protocol allows you to do so.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. For example, consider using the ESAPI Encoding control [REF-45] or a similar tool, library, or framework. These will help the programmer encode outputs in a manner less prone to error. Alternately, use …
- *Architecture and Design:* If available, use structured mechanisms that automatically enforce the separation between data and code. These mechanisms may be able to provide the relevant quoting, encoding, and validation automatically, instead of relying on the developer to provide this capability at every point where output is generated. For example, stored procedures can …
- *Architecture and Design/Implementation:* Understand the context in which your data will be used and the encoding that will be expected. This is especially important when transmitting data between different components, or when generating outputs that can contain multiple encodings at the same time, such as web pages or multi-part mail messages. Study all expected communication protocols …

### CWE-116 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives.
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

### CWE-116 observed examples (real CVEs)
- CVE-2021-41232: Chain: authentication routine in Go-based agile development product does not escape user name (CWE-116), allowing LDAP injection (CWE-90)
- CVE-2008-4636: OS command injection in backup software using shell metacharacters in a filename; correct behavior would require that this filename could not be changed.
- CVE-2008-0769: Web application does not set the charset when sending a page to a browser, allowing for XSS exploitation when a browser chooses an unexpected encoding.
- CVE-2008-0005: Program does not set the charset when sending a page to a browser, allowing for XSS exploitation when a browser chooses an unexpected encoding.
- CVE-2008-5573: SQL injection via password parameter; a strong password might contain "&"

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-117: Improper Output Neutralization for Logs

- **ID:** CWE-117
- **Abstraction:** Base
- **Languages:** Python
- **Also known as:** Log forging
- **Look for in code:** `logger.info(user input)`, `log forging`, `newline in log`
- **Related:** ChildOf CWE-116 (Improper Encoding or Escaping of Output)

### CWE-117 description
The product constructs a log message from external input, but it does not neutralize or incorrectly neutralizes special elements when the message is written to a log file.

### CWE-117 consequences
- **Integrity/Confidentiality/Availability/Non-Repudiation:** Modify Application Data; Hide Activities; Execute Unauthorized Code or Commands. Interpretation of the log files may be hindered or misdirected if an attacker can supply data to the application that is subsequently logged verbatim. In the most benign case, an attacker may be able …

### CWE-117 example 1 (Java)
The following web application code attempts to read an integer value from a request object. If the parseInt call fails, then the input is logged with an error message indicating what happened.

Vulnerable:
```java
String val = request.getParameter("val");
try {
    int value = Integer.parseInt(val);
}
catch (NumberFormatException) {
    log.info("Failed to parse val = " + val);
}
...
```

- INFO: Failed to parse val=twenty-one

### CWE-117 example 2 (PHP)
The following code records an error if a username's attempt at registration fails.

Vulnerable:
```php
  $username = $_GET['username'];
  try {
        if (strlen($username) > 20) {
              throw new Exception("Username too long");
    }
  } catch (Exception $e) {
        error_log("User registration failed: " . $username);
}
```
Fixed:
```php
  function sanitize_for_log(string $input): string {
        // Remove all control characters including newlines, carriage returns, tabs, etc.
        $sanitized = preg_replace('/[[:cntrl:]]/', '', $input);
        // Trim leading/trailing whitespace
        return trim($sanitized);
}
  function validate_username(string $input): string {
        // Sanitize first to strip any injected control characters
        $clean = sanitize_for_log($input);
        // Enforce max length
        if (strlen($clean) > 20) {
              throw new Exception("Username too long");
    }
        // Allowlist: only alphanumeric characters and underscores
        if (!preg_match('/^[a-zA-Z0-9_]+$/', $clean)) {
              throw new InvalidArgumentException("Username contains invalid characters");
    }
        return $clean;
  }
  $raw_username = $_GET['username'] ?? '';
  try {
        $username = validate_username($raw_username);
... (truncated)
```

This could trick administrators into believing that false events occurred or even bypass security monitoring systems.

### CWE-117 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180). Make sure that the application does not decode the same input twice (CWE-174). Such errors could be used to bypass allowlist validation schemes by introducing dangerous inputs after they have been checked.

### CWE-117 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-117 observed examples (real CVEs)
- CVE-2020-36567: Go-based HTTP framework allows log injection via an encoded carriage return (%0a)
- CVE-2006-4624: Chain: inject fake log entries with fake timestamps using CRLF injection

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer

- **ID:** CWE-119
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024
- **Languages:** Assembly, C, C++, Memory-Unsafe
- **Also known as:** Buffer Overflow, buffer overrun, memory safety
- **Look for in code:** `memcpy`, `memmove`, `strcpy`, `strcat`, `sprintf`, `gets`, `array index without bounds check`
- **Related:** ChildOf CWE-118 (Incorrect Access of Indexable Resource)

### CWE-119 description
The product performs operations on a memory buffer, but it reads from or writes to a memory location outside the buffer's intended boundary.

### CWE-119 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands; Modify Memory. This may result in read or write operations on unexpected memory locations that could be linked to other variables, data structures, or internal program data. If the memory accessible by the attacker …
- **Availability/Confidentiality:** Read Memory; DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). Out of bounds memory access will very likely result in the corruption of relevant memory, and perhaps instructions, possibly leading to a crash. Other attacks leading to lack of availability are …
- **Confidentiality:** Read Memory. In the case of an out-of-bounds read, the attacker may have access to sensitive information. If the sensitive information contains system details, such as the current buffer's position in memory, …

### CWE-119 example 1 (C)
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

This function allocates a buffer of 64 bytes to store the hostname, however there is no guarantee that the hostname will not be larger than 64 bytes. If an attacker specifies an address which resolves to a very large hostname, then the function may overwrite sensitive data or even relinquish control flow to the attacker. Note that this example also contains an unchecked return value (CWE-252) that can lead to a NULL pointer dereference (CWE-476).

### CWE-119 example 2 (C)
This example applies an encoding procedure to an input string and stores it into a buffer.

Vulnerable:
```c
char * copy_input(char *user_supplied_string){
    int i, dst_index;
    char *dst_buf = (char*)malloc(4*sizeof(char) * MAX_SIZE);
    if ( MAX_SIZE <= strlen(user_supplied_string) ){
        die("user string too long, die evil hacker!");
}
    dst_index = 0;
    for ( i = 0; i < strlen(user_supplied_string); i++ ){
        if( '&' == user_supplied_string[i] ){
            dst_buf[dst_index++] = '&';
            dst_buf[dst_index++] = 'a';
            dst_buf[dst_index++] = 'm';
            dst_buf[dst_index++] = 'p';
            dst_buf[dst_index++] = ';';
}
        else if ('<' == user_supplied_string[i] ){
            /* encode to &lt; */
}
        else dst_buf[dst_index++] = user_supplied_string[i];
}
    return dst_buf;
}
```

The programmer attempts to encode the ampersand character in the user-controlled string, however the length of the string is validated before the encoding procedure is applied. Furthermore, the programmer assumes encoding expansion will only expand a given character by a factor of 4, while the encoding of the ampersand expands by 5. As a result, …

### CWE-119 mitigations
- *Implementation:* Consider adhering to the following rules when allocating and managing an application's memory:
- Double check that the buffer is as large as specified.
- When using functions that accept a number of bytes to copy, such as strncpy(), be aware that if the destination buffer size is equal to the source buffer size, it may not NULL-terminate the …
- *Implementation:* Replace unbounded copy functions with analogous functions that support length arguments, such as strcpy with strncpy. Create these if they are not available.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. Examples include the Safe C String Library (SafeStr) by Messier and Viega [REF-57], and the Strsafe.h library from Microsoft [REF-56]. These libraries provide safer versions of overflow-prone string-handling …
- *Operation/Build and Compilation:* Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking. D3-SFCV (Stack Frame …

### CWE-119 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis generally does not account for …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

### CWE-119 observed examples (real CVEs)
- CVE-2021-22991: Incorrect URI normalization in application traffic product leads to buffer overflow, as exploited in the wild per CISA KEV.
- CVE-2025-47153: Chain: build process for JavaScript runtime environment can have inconsistent sizes for off_t (CWE-1102), allowing out-of-bounds access / segmentation fault (CWE-119)
- CVE-2020-29557: Buffer overflow in Wi-Fi router web interface, as exploited in the wild per CISA KEV.
- CVE-2009-2550: Classic stack-based buffer overflow in media player using a long entry in a playlist
- CVE-2009-2403: Heap-based buffer overflow in media player using a long entry in a playlist

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-120: Buffer Copy without Checking Size of Input (Classic Buffer Overflow)

- **ID:** CWE-120
- **Abstraction:** Base
- **CWE Top 25:** 2025
- **Languages:** Assembly, C, C++, Memory-Unsafe
- **Also known as:** Classic Buffer Overflow, Unbounded Transfer
- **Look for in code:** `strcpy`, `strcat`, `gets`, `sprintf`, `vsprintf`, `scanf("%s"`, `sscanf`, `fscanf`
- **Related:** ChildOf CWE-787 (Out-of-bounds Write); CanPrecede CWE-123 (Write-what-where Condition)

### CWE-120 description
The product copies an input buffer to an output buffer without verifying that the size of the input buffer is less than the size of the output buffer.

### CWE-120 consequences
- **Integrity/Confidentiality/Availability:** Modify Memory; Execute Unauthorized Code or Commands. Buffer overflows often can be used to execute arbitrary code, which is usually outside the scope of the product's implicit security policy. This can often be used to subvert any other security …
- **Availability:** Modify Memory; DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU). Buffer overflows generally lead to crashes. Other attacks leading to lack of availability are possible, including putting the product into an infinite loop.

### CWE-120 example 1 (C)
The following code asks the user to enter their last name and then attempts to store the value entered in the last_name array.

Vulnerable:
```c
char last_name[20];
printf ("Enter your last name: ");
scanf ("%s", last_name);
```

The problem with the code above is that it does not restrict or limit the size of the name entered by the user. If the user enters "Very_very_long_last_name" which is 24 characters long, then a buffer overflow will occur since the array can only hold 20 characters total.

### CWE-120 example 2 (C)
The following code attempts to create a local copy of a buffer to perform some manipulations to the data.

Vulnerable:
```c
void manipulate_string(char * string){
    char buf[24];
    strcpy(buf, string);
    ...
}
```

However, the programmer does not ensure that the size of the data pointed to by string will fit in the local buffer and copies the data with the potentially dangerous strcpy() function. This may result in a buffer overflow condition if an attacker can influence the contents of the string parameter.

### CWE-120 mitigations
- *Implementation:* Consider adhering to the following rules when allocating and managing an application's memory:
- Double check that your buffer is as large as you specify.
- When using functions that accept a number of bytes to copy, such as strncpy(), be aware that if the destination buffer size is equal to the source buffer size, it may not NULL-terminate the …
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Replace unbounded copy functions with analogous functions that support length arguments, such as strcpy with strncpy. Create these if they are not available.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. Examples include the Safe C String Library (SafeStr) by Messier and Viega [REF-57], and the Strsafe.h library from Microsoft [REF-56]. These libraries provide safer versions of overflow-prone string-handling …

### CWE-120 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis generally does not account for …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

### CWE-120 observed examples (real CVEs)
- CVE-2000-1094: buffer overflow using command with long argument
- CVE-1999-0046: buffer overflow in local program using long environment variable
- CVE-2002-1337: buffer overflow in comment characters, when product increments a counter for a ">" but does not decrement for "<"
- CVE-2003-0595: By replacing a valid cookie value with an extremely long string of characters, an attacker may overflow the application's buffers.
- CVE-2001-0191: By replacing a valid cookie value with an extremely long string of characters, an attacker may overflow the application's buffers.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-121: Stack-based Buffer Overflow

- **ID:** CWE-121
- **Abstraction:** Variant
- **CWE Top 25:** 2025
- **Languages:** C, C++, Memory-Unsafe
- **Also known as:** Stack Overflow, Stack Buffer Overflow
- **Look for in code:** `char buf[`, `strcpy`, `strcat`, `sprintf`, `gets`, `memcpy`, `alloca`, `stack array`
- **Related:** ChildOf CWE-788 (Access of Memory Location After End of Buffer); ChildOf CWE-787 (Out-of-bounds Write)

### CWE-121 description
The product writes past the end of a buffer that was allocated on the stack.

### CWE-121 consequences
- **Availability:** Modify Memory; DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). Buffer overflows generally lead to crashes. Other attacks leading to lack of availability are possible, including putting the program into an infinite loop.
- **Integrity/Confidentiality/Availability/Access Control:** Modify Memory; Execute Unauthorized Code or Commands; Bypass Protection Mechanism. Buffer overflows often can be used to execute arbitrary code, which is usually outside the scope of a program's implicit security policy.
- **Integrity/Confidentiality/Availability/Access Control/Other:** Modify Memory; Execute Unauthorized Code or Commands; Bypass Protection Mechanism; Other. When the consequence is arbitrary code execution, this can often be used to subvert any other security service.

### CWE-121 example 1 (C)
While buffer overflow examples can be rather complex, it is possible to have very simple, yet still exploitable, stack-based buffer overflows:

Vulnerable:
```c
#define BUFSIZE 256
int main(int argc, char **argv) {
    char buf[BUFSIZE];
    strcpy(buf, argv[1]);
}
```

The buffer size is fixed, but there is no guarantee the string in argv[1] will not exceed this size and cause an overflow.

### CWE-121 example 2 (C)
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

This function allocates a buffer of 64 bytes to store the hostname, however there is no guarantee that the hostname will not be larger than 64 bytes. If an attacker specifies an address which resolves to a very large hostname, then the function may overwrite sensitive data or even relinquish control flow to the attacker. Note that this example also contains an unchecked return value (CWE-252) that can lead to a NULL pointer dereference (CWE-476).

### CWE-121 mitigations
- *Implementation:* Implement and perform bounds checking on input.
- *Implementation:* Do not use dangerous functions such as gets. Use safer, equivalent functions which check for boundary errors.
- *Operation/Build and Compilation:* Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking. D3-SFCV (Stack Frame …
- *Architecture and Design:* Use an abstraction library to abstract away risky APIs. Not a complete solution.

### CWE-121 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-121 observed examples (real CVEs)
- CVE-2021-35395: Stack-based buffer overflows in SFK for wifi chipset used for IoT/embedded devices, as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-122: Heap-based Buffer Overflow

- **ID:** CWE-122
- **Abstraction:** Variant
- **CWE Top 25:** 2025
- **Languages:** C, C++, Memory-Unsafe
- **Also known as:** Heap Overflow, Heap Buffer Overflow
- **Look for in code:** `malloc`, `realloc`, `memcpy`, `strcpy`, `heap buffer`, `new char[`
- **Related:** ChildOf CWE-788 (Access of Memory Location After End of Buffer); ChildOf CWE-787 (Out-of-bounds Write)

### CWE-122 description
The product writes past the end of a buffer that was allocated on the heap.

### CWE-122 consequences
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). Buffer overflows generally lead to crashes. Other attacks leading to lack of availability are possible, including putting the program into an infinite loop.
- **Integrity/Confidentiality/Availability/Access Control:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism; Modify Memory. Buffer overflows often can be used to execute arbitrary code, which is usually outside the scope of a program's implicit security policy. Besides important user data, heap-based overflows can be used …
- **Integrity/Confidentiality/Availability/Access Control/Other:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism; Other. When the consequence is arbitrary code execution, this can often be used to subvert any other security service.

### CWE-122 example 1 (C)
While buffer overflow examples can be rather complex, it is possible to have very simple, yet still exploitable, heap-based buffer overflows:

Vulnerable:
```c
#define BUFSIZE 256
int main(int argc, char **argv) {
    char *buf;
    buf = (char *)malloc(sizeof(char)*BUFSIZE);
    strcpy(buf, argv[1]);
}
```

The buffer is allocated heap memory with a fixed size, but there is no guarantee the string in argv[1] will not exceed this size and cause an overflow.

### CWE-122 example 2 (C)
This example applies an encoding procedure to an input string and stores it into a buffer.

Vulnerable:
```c
char * copy_input(char *user_supplied_string){
    int i, dst_index;
    char *dst_buf = (char*)malloc(4*sizeof(char) * MAX_SIZE);
    if ( MAX_SIZE <= strlen(user_supplied_string) ){
        die("user string too long, die evil hacker!");
}
    dst_index = 0;
    for ( i = 0; i < strlen(user_supplied_string); i++ ){
        if( '&' == user_supplied_string[i] ){
            dst_buf[dst_index++] = '&';
            dst_buf[dst_index++] = 'a';
            dst_buf[dst_index++] = 'm';
            dst_buf[dst_index++] = 'p';
            dst_buf[dst_index++] = ';';
}
        else if ('<' == user_supplied_string[i] ){
            /* encode to &lt; */
}
        else dst_buf[dst_index++] = user_supplied_string[i];
}
    return dst_buf;
}
```

The programmer attempts to encode the ampersand character in the user-controlled string, however the length of the string is validated before the encoding procedure is applied. Furthermore, the programmer assumes encoding expansion will only expand a given character by a factor of 4, while the encoding of the ampersand expands by 5. As a result, …

### CWE-122 mitigations
- *Implementation:* Implement and perform bounds checking on input.
- *Implementation:* Do not use dangerous functions such as gets. Look for their safe equivalent, which checks for the boundary.
- *Architecture and Design:* Use an abstraction library to abstract away risky APIs. Not a complete solution.
- *Operation/Build and Compilation:* Use automatic buffer overflow detection mechanisms that are offered by certain compilers or compiler extensions. Examples include: the Microsoft Visual Studio /GS flag, Fedora/Red Hat FORTIFY_SOURCE GCC flag, StackGuard, and ProPolice, which provide various mechanisms including canary-based detection and range/index checking. D3-SFCV (Stack Frame …

### CWE-122 detection
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-122 observed examples (real CVEs)
- CVE-2025-46687: Chain: Javascript engine code does not perform a length check (CWE-1284) leading to integer overflow (CWE-190) causing allocation of smaller buffer than expected (CWE-131) resulting in a heap-based …
- CVE-2021-43537: Chain: in a web browser, an unsigned 64-bit integer is forcibly cast to a 32-bit integer (CWE-681) and potentially leading to an integer overflow (CWE-190). If an integer overflow occurs, this can …
- CVE-2007-4268: Chain: integer signedness error (CWE-195) passes signed comparison, leading to heap overflow (CWE-122)
- CVE-2009-2523: Chain: product does not handle when an input string is not NULL terminated (CWE-170), leading to buffer over-read (CWE-125) or heap-based buffer overflow (CWE-122).
- CVE-2021-29529: Chain: machine-learning product can have a heap-based buffer overflow (CWE-122) when some integer-oriented bounds are calculated by using ceiling() and floor() on floating point values (CWE-1339)

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-124: Buffer Underwrite (Buffer Underrun)

- **ID:** CWE-124
- **Abstraction:** Base
- **Languages:** C, C++, Memory-Unsafe
- **Also known as:** Buffer Underrun, Buffer Underflow
- **Look for in code:** `buf[i - 1]`, `index - 1`, `negative index`, `pointer decrement`
- **Related:** ChildOf CWE-786 (Access of Memory Location Before Start of Buffer); ChildOf CWE-787 (Out-of-bounds Write)

### CWE-124 description
The product writes to a buffer using an index or pointer that references a memory location prior to the beginning of the buffer.

### CWE-124 consequences
- **Integrity/Availability:** Modify Memory; DoS: Crash, Exit, or Restart. Out of bounds memory access will very likely result in the corruption of relevant memory, and perhaps instructions, possibly leading to a crash.
- **Integrity/Confidentiality/Availability/Access Control/Other:** Execute Unauthorized Code or Commands; Modify Memory; Bypass Protection Mechanism; Other. If the corrupted memory can be effectively controlled, it may be possible to execute arbitrary code. If the corrupted memory is data rather than instructions, the system will continue to function …
- **Access Control/Other:** Bypass Protection Mechanism; Other. When the consequence is arbitrary code execution, this can often be used to subvert any other security service.

### CWE-124 example 1 (C)
In the following C/C++ example, a utility function is used to trim trailing whitespace from a character string. The function copies the input string to a local character string and uses a while statement to remove the trailing whitespace by moving backward through the string and overwriting whitespace with a NUL character.

Vulnerable:
```c
char* trimTrailingWhitespace(char *strMessage, int length) {
    char *retMessage;
    char *message = malloc(sizeof(char)*(length+1));
    // copy input string to a temporary string
    char message[length+1];
    int index;
    for (index = 0; index < length; index++) {
        message[index] = strMessage[index];
}
    message[index] = '\0';
    // trim trailing whitespace
    int len = index-1;
    while (isspace(message[len])) {
        message[len] = '\0';
        len--;
}
    // return string without trailing whitespace
    retMessage = message;
    return retMessage;
}
```

However, this function can cause a buffer underwrite if the input character string contains all whitespace. On some systems the while statement will move backwards past the beginning of a character string and will call the isspace() function on an address outside of the bounds of the local buffer.

### CWE-124 example 2 (C)
The following is an example of code that may result in a buffer underwrite. This code is attempting to replace the substring "Replace Me" in destBuf with the string stored in srcBuf. It does so by using the function strstr(), which returns a pointer to the found substring in destBuf. Using pointer arithmetic, the starting index of the substring is found.

Vulnerable:
```c
int main() {
    ...
                         char *result = strstr(destBuf, "Replace Me");
                         int idx = result - destBuf;
                         strcpy(&destBuf[idx], srcBuf);
                         ...
}
```

In the case where the substring is not found in destBuf, strstr() will return NULL, causing the pointer arithmetic to be undefined, potentially setting the value of idx to a negative number. If idx is negative, this will result in a buffer underwrite of destBuf.

### CWE-124 mitigations
- *Implementation:* All calculated values that are used as index or for pointer arithmetic should be validated to ensure that they are within an expected range.

### CWE-124 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-124 observed examples (real CVEs)
- CVE-2021-24018: buffer underwrite in firmware verification routine allows code execution via a crafted firmware image
- CVE-2002-2227: Unchecked length of SSLv2 challenge value leads to buffer underflow.
- CVE-2007-4580: Buffer underflow from a small size value with a large buffer (length parameter inconsistency, CWE-130)
- CVE-2007-1584: Buffer underflow from an all-whitespace string, which causes a counter to be decremented before the buffer while looking for a non-whitespace character.
- CVE-2007-0886: Buffer underflow resultant from encoded data that triggers an integer overflow.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-125: Out-of-bounds Read

- **ID:** CWE-125
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, C++, Go, Memory-Unsafe
- **Also known as:** OOB read
- **Look for in code:** `memcpy`, `out-of-bounds read`, `buf[len]`, `missing length check`, `ntohs`, `length field from packet`
- **Related:** ChildOf CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-125 description
The product reads data past the end, or before the beginning, of the intended buffer.

### CWE-125 consequences
- **Confidentiality:** Read Memory. An attacker could get secret values such as cryptographic keys, PII, memory addresses, or other information that could be used in additional attacks.
- **Confidentiality:** Bypass Protection Mechanism. Out-of-bounds memory could contain memory addresses or other information that can be used to bypass ASLR and other protection mechanisms in order to improve the reliability of exploiting a separate …
- **Availability:** DoS: Crash, Exit, or Restart. An attacker could cause a segmentation fault or crash by causing memory to be read outside of the bounds of the buffer. This is especially likely when the code reads a variable amount of data and …
- **Other:** Varies by Context. The read operation could produce other undefined or unexpected results.

### CWE-125 example 1 (C)
In the following code, the method retrieves a value from an array at a specific array index location that is given as an input parameter to the method

Vulnerable:
```c
int getValueFromArray(int *array, int len, int index) {
    int value;
    // check that the array index is less than the maximum
    // length of the array
    if (index < len) {
        // get the value at the specified index of the array
        value = array[index];
}
    // if array index is invalid then output error message
    // and return value indicating error
    else {
        printf("Value is: %d\n", array[index]);
        value = -1;
}
    return value;
}
```
Fixed:
```c
...
// check that the array index is within the correct
// range of values for the array
if (index >= 0 && index < len) {
...
```

However, this method only verifies that the given array index is less than the maximum length of the array but does not check for the minimum value (CWE-839). This will allow a negative value to be accepted as the input array index, which will result in reading data before the beginning of the buffer (CWE-127) and may allow access to sensitive …

### CWE-125 example 2 (C)
In the following C/C++ example, the method processMessageFromSocket() will get a message from a socket, save the message into a buffer, and place the contents of the buffer into a structure that contains the message length and the message body. Then a for loop is used to copy the message body into a local character string, which will be passed to another method for processing.

Vulnerable:
```c
                 int processMessageFromSocket(int socket) {
    // initialize variable to represent the failure case by default
       int success = -1;
                       char buffer[BUFFER_SIZE];
       char message[MESSAGE_SIZE];
    // get message from socket and store into buffer
    // for clarity of this example, ignore the possibility that buffer > BUFFER_SIZE
       if (getMessage(socket, buffer, BUFFER_SIZE) > 0) {
        // place contents of the buffer into message structure
             ExMessage *msg = recastBuffer(buffer);
        // copy message body into string for processing
                             int index;
             for (index = 0; index < msg->msgLength; index++) {
                   message[index] = msg->msgBody[index];
     }
             message[index] = '\0';
        // process message
             success = processMessage(message);
   }
       return success;
 }
```

However, the message length variable (msgLength) from the structure is used as the condition for ending the for loop without validating that msgLength accurately reflects the actual length of the message body (CWE-606). If msgLength indicates a length that is longer than the size of a message body (CWE-130), then this can result in a buffer …

### CWE-125 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* Use a language that provides appropriate memory abstractions.

### CWE-125 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-125 observed examples (real CVEs)
- CVE-2026-7320: Out-of-bounds read in audio processor used in a common web browser, allowing a read of the global data section
- CVE-2023-1018: The reference implementation code for a Trusted Platform Module does not implement length checks on data, allowing for an attacker to read 2 bytes past the end of a buffer.
- CVE-2020-11899: Out-of-bounds read in IP stack used in embedded systems, as exploited in the wild per CISA KEV.
- CVE-2014-0160: Chain: "Heartbleed" bug receives an inconsistent length parameter (CWE-130) enabling an out-of-bounds read (CWE-126), returning memory that could include private cryptographic keys and other …
- CVE-2021-40985: HTML conversion package has a buffer under-read, allowing a crash

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-126: Buffer Over-read

- **ID:** CWE-126
- **Abstraction:** Variant
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `memcpy`, `strlen`, `over-read`, `read past end`
- **Related:** ChildOf CWE-125 (Out-of-bounds Read); ChildOf CWE-788 (Access of Memory Location After End of Buffer)

### CWE-126 description
The product reads from a buffer using buffer access mechanisms such as indexes or pointers that reference memory locations after the targeted buffer.

### CWE-126 consequences
- **Confidentiality:** Read Memory
- **Confidentiality:** Bypass Protection Mechanism. By reading out-of-bounds memory, an attacker might be able to get secret values, such as memory addresses, which can bypass protection mechanisms such as ASLR in order to improve the reliability and …
- **Availability/Integrity:** DoS: Crash, Exit, or Restart. An attacker might be able to cause a crash or other denial of service by causing the product to read a memory location that is not allowed (such as a segmentation fault), or to cause other conditions …

### CWE-126 example 1 (C)
In the following C/C++ example, the method processMessageFromSocket() will get a message from a socket, save the message into a buffer, and place the contents of the buffer into a structure that contains the message length and the message body. Then a for loop is used to copy the message body into a local character string, which will be passed to another method for processing.

Vulnerable:
```c
                 int processMessageFromSocket(int socket) {
    // initialize variable to represent the failure case by default
       int success = -1;
                       char buffer[BUFFER_SIZE];
       char message[MESSAGE_SIZE];
    // get message from socket and store into buffer
    // for clarity of this example, ignore the possibility that buffer > BUFFER_SIZE
       if (getMessage(socket, buffer, BUFFER_SIZE) > 0) {
        // place contents of the buffer into message structure
             ExMessage *msg = recastBuffer(buffer);
        // copy message body into string for processing
                             int index;
             for (index = 0; index < msg->msgLength; index++) {
                   message[index] = msg->msgBody[index];
     }
             message[index] = '\0';
        // process message
             success = processMessage(message);
   }
       return success;
 }
```

However, the message length variable (msgLength) from the structure is used as the condition for ending the for loop without validating that msgLength accurately reflects the actual length of the message body (CWE-606). If msgLength indicates a length that is longer than the size of a message body (CWE-130), then this can result in a buffer …

### CWE-126 example 2 (C)
The following C/C++ example demonstrates a buffer over-read due to a missing NULL terminator. The main method of a pattern matching utility that looks for a specific pattern within a specific file uses the string strncpy() method to copy the command line user input file name and pattern to the Filename and Pattern character arrays respectively.

Vulnerable:
```c
int main(int argc, char **argv)
{
    char Filename[256];
    char Pattern[32];
    /* Validate number of parameters and ensure valid content */
    ...
    /* copy filename parameter to variable, may cause off-by-one overflow */
    strncpy(Filename, argv[1], sizeof(Filename));
    /* copy pattern parameter to variable, may cause off-by-one overflow */
    strncpy(Pattern, argv[2], sizeof(Pattern));
    printf("Searching file: %s for the pattern: %s\n", Filename, Pattern);
    Scan_File(Filename, Pattern);
}
```
Fixed:
```c
/* copy filename parameter to variable, no off-by-one overflow */
strncpy(Filename, argv[2], sizeof(Filename)-1);
Filename[255]='\0';
/* copy pattern parameter to variable, no off-by-one overflow */
strncpy(Pattern, argv[3], sizeof(Pattern)-1);
Pattern[31]='\0';
```

However, the code do not take into account that strncpy() will not add a NULL terminator when the source buffer is equal in length of longer than that provide size attribute. Therefore if a user enters a filename or pattern that are the same size as (or larger than) their respective character arrays, a NULL terminator will not be added (CWE-170) … To fix this problem, be sure to subtract 1 from the sizeof() call to allow room for the null byte to be added.

### CWE-126 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-126 observed examples (real CVEs)
- CVE-2026-7320: Out-of-bounds read in audio processor used in a common web browser, allowing a read of the global data section
- CVE-2022-1733: Text editor has out-of-bounds read past end of line while indenting C code
- CVE-2014-0160: Chain: "Heartbleed" bug receives an inconsistent length parameter (CWE-130) enabling an out-of-bounds read (CWE-126), returning memory that could include private cryptographic keys and other …
- CVE-2009-2523: Chain: product does not handle when an input string is not NULL terminated, leading to buffer over-read or heap-based buffer overflow.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-127: Buffer Under-read

- **ID:** CWE-127
- **Abstraction:** Variant
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `buffer under-read`, `negative offset`
- **Related:** ChildOf CWE-125 (Out-of-bounds Read); ChildOf CWE-786 (Access of Memory Location Before Start of Buffer)

### CWE-127 description
The product reads from a buffer using buffer access mechanisms such as indexes or pointers that reference memory locations prior to the targeted buffer.

### CWE-127 consequences
- **Confidentiality:** Read Memory
- **Confidentiality:** Bypass Protection Mechanism. By reading out-of-bounds memory, an attacker might be able to get secret values, such as memory addresses, which can bypass protection mechanisms such as ASLR in order to improve the reliability and …

### CWE-127 example 1 (C)
In the following code, the method retrieves a value from an array at a specific array index location that is given as an input parameter to the method

Vulnerable:
```c
int getValueFromArray(int *array, int len, int index) {
    int value;
    // check that the array index is less than the maximum
    // length of the array
    if (index < len) {
        // get the value at the specified index of the array
        value = array[index];
}
    // if array index is invalid then output error message
    // and return value indicating error
    else {
        printf("Value is: %d\n", array[index]);
        value = -1;
}
    return value;
}
```
Fixed:
```c
...
// check that the array index is within the correct
// range of values for the array
if (index >= 0 && index < len) {
...
```

However, this method only verifies that the given array index is less than the maximum length of the array but does not check for the minimum value (CWE-839). This will allow a negative value to be accepted as the input array index, which will result in reading data before the beginning of the buffer (CWE-127) and may allow access to sensitive …

### CWE-127 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-127 observed examples (real CVEs)
- CVE-2021-40985: HTML conversion package has a buffer under-read, allowing a crash

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-129: Improper Validation of Array Index

- **ID:** CWE-129
- **Abstraction:** Variant
- **Languages:** C, C++, Java
- **Also known as:** out-of-bounds array index, index-out-of-range, array index underflow
- **Look for in code:** `array[index]`, `index from input`, `atoi`, `strtol`, `missing bounds check`
- **Related:** ChildOf CWE-1285 (Improper Validation of Specified Index, Position, or Offset in Input); CanPrecede CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer); CanPrecede CWE-823 (Use of Out-of-range Pointer Offset); CanPrecede CWE-789 (Memory Allocation with Excessive Size Value)

### CWE-129 description
The product uses untrusted input when calculating or using an array index, but the product does not validate or incorrectly validates the index to ensure the index references a valid position within the array.

### CWE-129 consequences
- **Integrity/Availability:** DoS: Crash, Exit, or Restart. Use of an index that is outside the bounds of an array will very likely result in the corruption of relevant memory and perhaps instructions, leading to a crash, if the values are outside of the …
- **Integrity:** Modify Memory. If the memory corrupted is data, rather than instructions, the system will continue to function with improper values.
- **Confidentiality/Integrity:** Modify Memory; Read Memory. Use of an index that is outside the bounds of an array can also trigger out-of-bounds read or write operations, or operations on the wrong objects; i.e., "buffer overflows" are not always the result. …
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. If the memory accessible by the attacker can be effectively controlled, it may be possible to execute arbitrary code, as with a standard buffer overflow and possibly without the use of large inputs …

### CWE-129 example 1 (Java)
In the code snippet below, an untrusted integer value is used to reference an object in an array.

Vulnerable:
```java
public String getValue(int index) {
    return array[index];
}
```

If index is outside of the range of the array, this may result in an ArrayIndexOutOfBounds Exception being raised.

### CWE-129 example 2 (Java)
The following example takes a user-supplied value to allocate an array of objects and then operates on the array.

Vulnerable:
```java
private void buildList ( int untrustedListSize ){
    if ( 0 > untrustedListSize ){
        die("Negative value supplied for list size, die evil hacker!");
}
    Widget[] list = new Widget [ untrustedListSize ];
    list[0] = new Widget();
}
```

This example attempts to build a list from a user-specified value, and even checks to ensure a non-negative value is supplied. If, however, a 0 value is provided, the code will build an array of size 0 and then try to store a new Widget in the first location, causing an exception to be thrown.

### CWE-129 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Be especially careful to validate all input when invoking code that crosses language boundaries, such as from an interpreted language to native code. This could create an unexpected interaction between the language boundaries. Ensure that you are not violating any of the expectations of the language with which you are interfacing. For example, …
- *Architecture and Design:* Use an input validation framework such as Struts or the OWASP ESAPI Validation API. Note that using a framework does not automatically address all input validation problems; be mindful of weaknesses that could arise from misusing the framework itself (CWE-1173).
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …

### CWE-129 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis generally does not account for …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

### CWE-129 observed examples (real CVEs)
- CVE-2005-0369: large ID in packet used as array index
- CVE-2001-1009: negative array index as argument to POP LIST command
- CVE-2003-0721: Integer signedness error leads to negative array index
- CVE-2004-1189: product does not properly track a count and a maximum number, which can lead to resultant array index overflow.
- CVE-2007-5756: Chain: device driver for packet-capturing software allows access to an unintended IOCTL with resultant array index error.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-131: Incorrect Calculation of Buffer Size

- **ID:** CWE-131
- **Abstraction:** Base
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `malloc(strlen(`, `malloc(n)`, `sizeof(pointer)`, `missing +1 for NUL`
- **Related:** ChildOf CWE-682 (Incorrect Calculation); CanPrecede CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-131 description
The product does not correctly calculate the size to be used when allocating a buffer.

### CWE-131 consequences
- **Integrity/Availability/Confidentiality:** DoS: Crash, Exit, or Restart; Execute Unauthorized Code or Commands; Read Memory; Modify Memory. If the incorrect calculation is used in the context of memory allocation, then the software may create a buffer that is smaller or larger than expected. If the allocated buffer is smaller than …

### CWE-131 example 1 (C)
The following code allocates memory for a maximum number of widgets. It then gets a user-specified number of widgets, making sure that the user does not request too many. It then initializes the elements of the array using InitializeWidget(). Because the number of widgets can vary for each request, the code inserts a NULL pointer to signify the location of the last widget.

Vulnerable:
```c
int i;
unsigned int numWidgets;
Widget **WidgetList;
numWidgets = GetUntrustedSizeValue();
if ((numWidgets == 0) || (numWidgets > MAX_NUM_WIDGETS)) {
    ExitError("Incorrect number of widgets requested!");
}
WidgetList = (Widget **)malloc(numWidgets * sizeof(Widget *));
printf("WidgetList ptr=%p\n", WidgetList);
for(i=0; i<numWidgets; i++) {
    WidgetList[i] = InitializeWidget();
}
WidgetList[numWidgets] = NULL;
showWidgets(WidgetList);
```

However, this code contains an off-by-one calculation error (CWE-193). It allocates exactly enough space to contain the specified number of widgets, but it does not include the space for the NULL pointer. As a result, the allocated buffer is smaller than it is supposed to be (CWE-131). So if the user ever requests MAX_NUM_WIDGETS, there is an …

### CWE-131 example 2 (C)
The following image processing code allocates a table for images.

Vulnerable:
```c
img_t table_ptr; /*struct containing img data, 10kB each*/
int num_imgs;
...
num_imgs = get_num_imgs();
table_ptr = (img_t*)malloc(sizeof(img_t)*num_imgs);
...
```

This code intends to allocate a table of size num_imgs, however as num_imgs grows large, the calculation determining the size of the list will eventually overflow (CWE-190). This will result in a very small list to be allocated instead. If the subsequent code operates on the list as if it were num_imgs long, it may result in many types of …

### CWE-131 mitigations
- *Implementation:* When allocating a buffer for the purpose of transforming, converting, or encoding an input, allocate enough memory to handle the largest possible encoding. For example, in a routine that converts "&" characters to "&amp;" for HTML entity encoding, the output buffer needs to be at least 5 times as large as the input buffer.
- *Implementation:* Understand the programming language's underlying representation and how it interacts with numeric calculation (CWE-681). Pay close attention to byte size discrepancies, precision, signed/unsigned distinctions, truncation, conversion and casting between types, "not-a-number" calculations, and how the language handles numbers that are too large or …
- *Implementation:* Perform input validation on any numeric input by ensuring that it is within the expected range. Enforce that the input meets both the minimum and maximum requirements for the expected range.
- *Implementation:* When processing structured incoming data containing a size field followed by raw data, identify and resolve any inconsistencies between the size field and the actual size of the data (CWE-130).

### CWE-131 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis generally does not account for …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

### CWE-131 observed examples (real CVEs)
- CVE-2025-46687: Chain: Javascript engine code does not perform a length check (CWE-1284) leading to integer overflow (CWE-190) causing allocation of smaller buffer than expected (CWE-131) resulting in a heap-based …
- CVE-2025-27363: Font rendering library does not properly handle assigning a signed short value to an unsigned long (CWE-195), leading to an integer wraparound (CWE-190), causing too small of a buffer (CWE-131), …
- CVE-2020-17087: Chain: integer truncation (CWE-197) causes small buffer allocation (CWE-131) leading to out-of-bounds write (CWE-787) in kernel pool, as exploited in the wild per CISA KEV.
- CVE-2004-1363: substitution overflow: buffer overflow using environment variables that are expanded after the length check is performed
- CVE-2004-0747: substitution overflow: buffer overflow using expansion of environment variables

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-134: Use of Externally-Controlled Format String

- **ID:** CWE-134
- **Abstraction:** Base
- **Languages:** C, C++, Perl, Python
- **Look for in code:** `printf(`, `fprintf(`, `sprintf(`, `snprintf(`, `syslog(`, `vprintf`, `err(`, `warn(`
- **Related:** ChildOf CWE-668 (Exposure of Resource to Wrong Sphere); CanPrecede CWE-123 (Write-what-where Condition)

### CWE-134 description
The product uses a function that accepts a format string as an argument, but the format string originates from an external source.

### CWE-134 consequences
- **Confidentiality:** Read Memory. Format string problems allow for information disclosure which can severely simplify exploitation of the program.
- **Integrity/Confidentiality/Availability:** Modify Memory; Execute Unauthorized Code or Commands. Format string problems can result in the execution of arbitrary code, buffer overflows, denial of service, or incorrect data representation.

### CWE-134 example 1 (C)
The following program prints a string provided as an argument.

Vulnerable:
```c
#include <stdio.h>
void printWrapper(char *string) {
    printf(string);
}
int main(int argc, char **argv) {
    char buf[5012];
    memcpy(buf, argv[1], 5012);
    printWrapper(argv[1]);
    return (0);
}
```

The example is exploitable, because of the call to printf() in the printWrapper() function. Note: The stack buffer was added to make exploitation more simple.

### CWE-134 example 2 (C)
The following code copies a command line argument into a buffer using snprintf().

Vulnerable:
```c
int main(int argc, char **argv){
    char buf[128];
    ...
    snprintf(buf,128,argv[1]);
}
```

This code allows an attacker to view the contents of the stack and write to the stack using a command line argument containing a sequence of formatting directives. The attacker can read from the stack by providing more formatting directives, such as %x, than the function takes as arguments to be formatted. (In this example, the function takes no …

### CWE-134 mitigations
- *Implementation:* Ensure that all format string functions are passed a static string which cannot be controlled by the user, and that the proper number of arguments are always sent to that function as well. If at all possible, use functions that do not support the %n operator in format strings. [REF-116] [REF-117]
- *Build and Compilation:* Run compilers and linkers with high warning levels, since they may detect incorrect usage.

### CWE-134 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives.
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- Binary Weakness Analysis - including disassembler + source …

### CWE-134 observed examples (real CVEs)
- CVE-2002-1825: format string in Perl program
- CVE-2001-0717: format string in bad call to syslog function
- CVE-2002-0573: format string in bad call to syslog function
- CVE-2002-1788: format strings in NNTP server responses
- CVE-2006-2480: Format string vulnerability exploited by triggering errors or warnings, as demonstrated via format string specifiers in a .bmp filename.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-170: Improper Null Termination

- **ID:** CWE-170
- **Abstraction:** Base
- **Languages:** C, C++
- **Look for in code:** `strncpy`, `missing NUL terminator`, `read()`
- **Related:** ChildOf CWE-707 (Improper Neutralization); CanPrecede CWE-120 (Buffer Copy without Checking Size of Input); CanPrecede CWE-126 (Buffer Over-read); PeerOf CWE-573 (Improper Following of Specification by Caller); PeerOf CWE-464 (Addition of Data Structure Sentinel); PeerOf CWE-463 (Deletion of Data Structure Sentinel)

### CWE-170 description
The product does not terminate or incorrectly terminates a string or array with a null character or equivalent terminator.

### CWE-170 consequences
- **Confidentiality/Integrity/Availability:** Read Memory; Execute Unauthorized Code or Commands. The case of an omitted null character is the most dangerous of the possible issues. This will almost certainly result in information disclosure, and possibly a buffer overflow condition, which may be …
- **Confidentiality/Integrity/Availability:** DoS: Crash, Exit, or Restart; Read Memory; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). If a null character is omitted from a string, then most string-copying functions will read data until they locate a null character, even outside of the intended boundaries of the string. This could: …
- **Integrity/Availability:** Modify Memory; DoS: Crash, Exit, or Restart. Misplaced null characters may result in any number of security problems. The biggest issue is a subset of buffer overflow, and write-what-where conditions, where data corruption occurs from the …
- **Integrity/Confidentiality/Availability/Access Control/Other:** Alter Execution Logic; Execute Unauthorized Code or Commands. Should the null character corrupt the process flow, or affect a flag controlling access, it may lead to logical errors which allow for the execution of arbitrary code.

### CWE-170 example 1 (C)
The following code reads from cfgfile and copies the input into inputbuf using strcpy(). The code mistakenly assumes that inputbuf will always contain a NULL terminator.

Vulnerable:
```c
#define MAXLEN 1024
...
char *pathbuf[MAXLEN];
...
read(cfgfile,inputbuf,MAXLEN); //does not null terminate
strcpy(pathbuf,inputbuf); //requires null terminated input
...
```

The code above will behave correctly if the data read from cfgfile is null terminated on disk as expected. But if an attacker is able to modify this input so that it does not contain the expected NULL character, the call to strcpy() will continue copying from memory until it encounters an arbitrary NULL character. This will likely overflow the …

### CWE-170 example 2 (C)
In the following code, readlink() expands the name of a symbolic link stored in pathname and puts the absolute path into buf. The length of the resulting value is then calculated using strlen().

Vulnerable:
```c
char buf[MAXPATH];
...
readlink(pathname, buf, MAXPATH);
int length = strlen(buf);
...
```

The code above will not always behave correctly as readlink() does not append a NULL byte to buf. Readlink() will stop copying characters once the maximum size of buf has been reached to avoid overflowing the buffer, this will leave the value buf not NULL terminated. In this situation, strlen() will continue traversing memory until it encounters …

### CWE-170 mitigations
- *Implementation:* Ensure that all string functions used are understood fully as to how they append null characters. Also, be wary of off-by-one errors when appending nulls to the end of strings.
- *Implementation:* If performance constraints permit, special code can be added that validates null-termination of string buffers, this is a rather naive and error-prone solution.
- *Implementation:* Switch to bounded string manipulation functions. Inspect buffer lengths involved in the buffer overrun trace reported with the defect.
- *Implementation:* Add code that fills buffers with nulls (however, the length of buffers still needs to be inspected, to ensure that the non null-terminated string is not written at the physical end of the buffer).

### CWE-170 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-170 observed examples (real CVEs)
- CVE-2000-0312: Attacker does not null-terminate argv[] when invoking another program.
- CVE-2003-0777: Interrupted step causes resultant lack of null termination.
- CVE-2004-1072: Fault causes resultant lack of null termination, leading to buffer expansion.
- CVE-2001-1389: Multiple vulnerabilities related to improper null termination.
- CVE-2003-0143: Product does not null terminate a message buffer after snprintf-like call, leading to overflow.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-190: Integer Overflow or Wraparound (Year 2038 problem, Y2K38, Y2038, Epochalypse)

- **ID:** CWE-190
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024
- **Languages:** C, Java, Python
- **Also known as:** Overflow, Wraparound, wrap, wrap-around, wrap around, Year 2038 problem, Y2K38, Y2038, Epochalypse
- **Look for in code:** `malloc(count * size)`, `len + 1`, `size_t`, `int overflow`, `multiplication before allocation`, `Math.multiplyExact`
- **Related:** ChildOf CWE-682 (Incorrect Calculation); CanPrecede CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-190 description
The product performs a calculation that can produce an integer overflow or wraparound when the logic assumes that the resulting value will always be larger than the original value. This occurs when an integer value is incremented to a value that is too large to store in the associated representation. When this occurs, the value may become a very small or negative number.

### CWE-190 consequences
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (Memory); DoS: Instability. This weakness can generally lead to undefined behavior and therefore crashes. When the calculated result is used for resource allocation, this weakness can cause too many (or too few) resources to be …
- **Integrity:** Modify Memory. If the value in question is important to data (as opposed to flow), simple data corruption has occurred. Also, if the overflow/wraparound results in other conditions such as buffer overflows, further …
- **Confidentiality/Availability/Access Control:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism. This weakness can sometimes trigger buffer overflows, which can be used to execute arbitrary code. This is usually outside the scope of the product's implicit security policy.
- **Availability/Other:** Alter Execution Logic; DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU). If the overflow/wraparound occurs in a loop index variable, this could cause the loop to terminate at the wrong time - too early, too late, or not at all (i.e., infinite loops). With too many …

### CWE-190 example 1 (C)
The following image processing code allocates a table for images.

Vulnerable:
```c
img_t table_ptr; /*struct containing img data, 10kB each*/
int num_imgs;
...
num_imgs = get_num_imgs();
table_ptr = (img_t*)malloc(sizeof(img_t)*num_imgs);
...
```

This code intends to allocate a table of size num_imgs, however as num_imgs grows large, the calculation determining the size of the list will eventually overflow (CWE-190). This will result in a very small list to be allocated instead. If the subsequent code operates on the list as if it were num_imgs long, it may result in many types of …

### CWE-190 example 2 (C)
The following code excerpt from OpenSSH 3.3 demonstrates a classic case of integer overflow:

Vulnerable:
```c
nresp = packet_get_int();
if (nresp > 0) {
    response = xmalloc(nresp*sizeof(char*));
    for (i = 0; i < nresp; i++) response[i] = packet_get_string(NULL);
}
```

If nresp has the value 1073741824 and sizeof(char*) has its typical value of 4, then the result of the operation nresp*sizeof(char*) overflows, and the argument to xmalloc() will be 0. Most malloc() implementations will happily allocate a 0-byte buffer, causing the subsequent loop iterations to overflow the heap buffer response.

### CWE-190 mitigations
- *Implementation:* Perform input validation on any numeric input by ensuring that it is within the expected range. Enforce that the input meets both the minimum and maximum requirements for the expected range. Use unsigned integers where possible. This makes it easier to perform validation for integer overflows. When signed integers are required, ensure that the …
- *Implementation:* Understand the programming language's underlying representation and how it interacts with numeric calculation (CWE-681). Pay close attention to byte size discrepancies, precision, signed/unsigned distinctions, truncation, conversion and casting between types, "not-a-number" calculations, and how the language handles numbers that are too large or …
- *Implementation:* Examine compiler warnings closely and eliminate problems with potential security implications, such as signed / unsigned mismatch in memory operations, or use of uninitialized variables. Even if the weakness is rarely exploitable, a single failure may lead to the compromise of the entire system.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482]. Use libraries or frameworks that make it easier to handle numbers without unexpected consequences. Examples include safe integer handling packages such as SafeInt (C++) or IntegerLib (C or C++). …

### CWE-190 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives.
- *Manual Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session. Specifically, manual …

### CWE-190 observed examples (real CVEs)
- CVE-2025-46687: Chain: Javascript engine code does not perform a length check (CWE-1284) leading to integer overflow (CWE-190) causing allocation of smaller buffer than expected (CWE-131) resulting in a heap-based …
- CVE-2025-55067: Tank gauge system relies on Unix time values that "exceed the 2038 epoch rollover," (overflow), leading to authentication failures and other problems in some protection mechanisms.
- CVE-2025-27363: Font rendering library does not properly handle assigning a signed short value to an unsigned long (CWE-195), leading to an integer wraparound (CWE-190), causing too small of a buffer (CWE-131), …
- CVE-2021-43537: Chain: in a web browser, an unsigned 64-bit integer is forcibly cast to a 32-bit integer (CWE-681) and potentially leading to an integer overflow (CWE-190). If an integer overflow occurs, this can …
- CVE-2019-19911: Chain: Python library does not limit the resources used to process images that specify a very large number of bands (CWE-1284), leading to excessive memory consumption (CWE-789) or an integer …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-191: Integer Underflow (Wrap or Wraparound)

- **ID:** CWE-191
- **Abstraction:** Base
- **Languages:** C, C#, C++, Java, Python
- **Also known as:** Integer underflow
- **Look for in code:** `len - 1`, `size - header`, `unsigned underflow`
- **Related:** ChildOf CWE-682 (Incorrect Calculation)

### CWE-191 description
The product subtracts one value from another, such that the result is less than the minimum allowable integer value, which produces a value that is not equal to the correct result.

This can happen in signed and unsigned cases.

### CWE-191 consequences
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory); DoS: Instability. This weakness will generally lead to undefined behavior and therefore crashes. In the case of overflows involving loop index variables, the likelihood of infinite loops is also high.
- **Integrity:** Modify Memory. If the value in question is important to data (as opposed to flow), simple data corruption has occurred. Also, if the wrap around results in other conditions such as buffer overflows, further memory …
- **Confidentiality/Availability/Access Control:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism. This weakness can sometimes trigger buffer overflows which can be used to execute arbitrary code. This is usually outside the scope of a program's implicit security policy.

### CWE-191 example 1 (C)
The following example subtracts from a 32 bit signed integer.

Vulnerable:
```c
#include <stdio.h>
#include <stdbool.h>
main (void)
{
    int i;
    i = -2147483648;
    i = i - 1;
    return 0;
}
```

The example has an integer underflow. The value of i is already at the lowest negative value possible, so after subtracting 1, the new value of i is 2147483647.

### CWE-191 example 2 (C)
This code performs a stack allocation based on a length calculation.

Vulnerable:
```c
    int a = 5, b = 6;
    size_t len = a - b;
    char buf[len];    // Just blows up the stack
  }
```

Since a and b are declared as signed ints, the "a - b" subtraction gives a negative result (-1). However, since len is declared to be unsigned, len is cast to an extremely large positive number (on 32-bit systems - 4294967295). As a result, the buffer buf[len] declaration uses an extremely large size to allocate on the stack, very likely more than … Miscalculations usually will not be so obvious. The calculation will either be complicated or the result of an attacker's input to attain the negative value.

### CWE-191 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-191 observed examples (real CVEs)
- CVE-2004-0816: Integer underflow in firewall via malformed packet.
- CVE-2004-1002: Integer underflow by packet with invalid length.
- CVE-2005-0199: Long input causes incorrect length calculation.
- CVE-2005-1891: Malformed icon causes integer underflow in loop counter variable.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-193: Off-by-one Error

- **ID:** CWE-193
- **Abstraction:** Base
- **Languages:** C
- **Also known as:** off-by-five
- **Look for in code:** `<= sizeof`, `i <= len`, `off-by-one`, `buf[sizeof(buf)]`
- **Related:** ChildOf CWE-682 (Incorrect Calculation); CanPrecede CWE-617 (Reachable Assertion); CanPrecede CWE-170 (Improper Null Termination); CanPrecede CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-193 description
A product calculates or uses an incorrect maximum or minimum value that is 1 more, or 1 less, than the correct value.

### CWE-193 consequences
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory); DoS: Instability. This weakness will generally lead to undefined behavior and therefore crashes. In the case of overflows involving loop index variables, the likelihood of infinite loops is also high.
- **Integrity:** Modify Memory. If the value in question is important to data (as opposed to flow), simple data corruption has occurred. Also, if the wrap around results in other conditions such as buffer overflows, further memory …
- **Confidentiality/Availability/Access Control:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism. This weakness can sometimes trigger buffer overflows which can be used to execute arbitrary code. This is usually outside the scope of a program's implicit security policy.

### CWE-193 example 1 (C)
The following code allocates memory for a maximum number of widgets. It then gets a user-specified number of widgets, making sure that the user does not request too many. It then initializes the elements of the array using InitializeWidget(). Because the number of widgets can vary for each request, the code inserts a NULL pointer to signify the location of the last widget.

Vulnerable:
```c
int i;
unsigned int numWidgets;
Widget **WidgetList;
numWidgets = GetUntrustedSizeValue();
if ((numWidgets == 0) || (numWidgets > MAX_NUM_WIDGETS)) {
    ExitError("Incorrect number of widgets requested!");
}
WidgetList = (Widget **)malloc(numWidgets * sizeof(Widget *));
printf("WidgetList ptr=%p\n", WidgetList);
for(i=0; i<numWidgets; i++) {
    WidgetList[i] = InitializeWidget();
}
WidgetList[numWidgets] = NULL;
showWidgets(WidgetList);
```

However, this code contains an off-by-one calculation error (CWE-193). It allocates exactly enough space to contain the specified number of widgets, but it does not include the space for the NULL pointer. As a result, the allocated buffer is smaller than it is supposed to be (CWE-131). So if the user ever requests MAX_NUM_WIDGETS, there is an …

### CWE-193 example 2 (C)
In this example, the code does not account for the terminating null character, and it writes one byte beyond the end of the buffer.

Vulnerable:
```c
char firstname[20];
char lastname[20];
char fullname[40];
fullname[0] = '\0';
strncat(fullname, firstname, 20);
strncat(fullname, lastname, 20);
```
Fixed:
```c
char firstname[20];
char lastname[20];
char fullname[40];
fullname[0] = '\0';
strncat(fullname, firstname, sizeof(fullname)-strlen(fullname)-1);
strncat(fullname, lastname, sizeof(fullname)-strlen(fullname)-1);
```

The first call to strncat() appends up to 20 characters plus a terminating null character to fullname[]. There is plenty of allocated space for this, and there is no weakness associated with this first call. However, the second call to strncat() potentially appends another 20 characters. The code does not account for the terminating null character … When using a function like strncat() one must leave a free byte at the end of the buffer for a terminating null character, thus avoiding the off-by-one weakness. Additionally, the last argument to strncat() is the number of characters to append, which must be less than the remaining space in the buffer. Be careful not to just use the total size of …

### CWE-193 mitigations
- *Implementation:* When copying character arrays or using character manipulation methods, the correct size parameter must be used to account for the null terminator that needs to be added at the end of the array. Some examples of functions susceptible to this weakness in C include strcpy(), strncpy(), strcat(), strncat(), printf(), sprintf(), scanf() and sscanf().

### CWE-193 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-193 observed examples (real CVEs)
- CVE-2003-0252: Off-by-one error allows remote attackers to cause a denial of service and possibly execute arbitrary code via requests that do not contain newlines.
- CVE-2001-1391: Off-by-one vulnerability in driver allows users to modify kernel memory.
- CVE-2002-0083: Off-by-one error allows local users or remote malicious servers to gain privileges.
- CVE-2002-0653: Off-by-one buffer overflow in function usd by server allows local users to execute arbitrary code as the server user via .htaccess files with long entries.
- CVE-2002-0844: Off-by-one buffer overflow in version control system allows local users to execute arbitrary code.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-195: Signed to Unsigned Conversion Error

- **ID:** CWE-195
- **Abstraction:** Variant
- **Languages:** C, C++
- **Look for in code:** `signed to unsigned`, `int len`, `memcpy(dst, src, len)`
- **Related:** ChildOf CWE-681 (Incorrect Conversion between Numeric Types); CanPrecede CWE-119 (Improper Restriction of Operations within the Bounds of a Memory Buffer)

### CWE-195 description
The product uses a signed primitive and performs a cast to an unsigned primitive, which can produce an unexpected value if the value of the signed primitive can not be represented using an unsigned primitive.

### CWE-195 consequences
- **Integrity:** Unexpected State; Modify Memory; Read Memory. Conversion between signed and unsigned values can lead to a variety of errors, but from a security standpoint is most commonly associated with integer overflow and buffer overflow vulnerabilities. …

### CWE-195 example 1 (C)
In this example the variable amount can hold a negative value when it is returned. Because the function is declared to return an unsigned int, amount will be implicitly converted to unsigned.

Vulnerable:
```c
unsigned int readdata () {
    int amount = 0;
    ...
    if (result == ERROR)
    amount = -1;
    ...
    return amount;
}
```

If the error condition in the code above is met, then the return value of readdata() will be 4,294,967,295 on a system that uses 32-bit integers.

### CWE-195 example 2 (C)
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

### CWE-195 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-195 observed examples (real CVEs)
- CVE-2025-27363: Font rendering library does not properly handle assigning a signed short value to an unsigned long (CWE-195), leading to an integer wraparound (CWE-190), causing too small of a buffer (CWE-131), …
- CVE-2007-4268: Chain: integer signedness error (CWE-195) passes signed comparison, leading to heap overflow (CWE-122)

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-197: Numeric Truncation Error

- **ID:** CWE-197
- **Abstraction:** Base
- **Languages:** C, C#, C++, Java, Python
- **Look for in code:** `(short)`, `(char)`, `truncation`, `int to short`
- **Related:** ChildOf CWE-681 (Incorrect Conversion between Numeric Types)

### CWE-197 description
Truncation errors occur when a primitive is cast to a primitive of a smaller size and data is lost in the conversion.

### CWE-197 consequences
- **Integrity:** Modify Memory; Varies by Context. When a primitive is cast to a smaller primitive, the high order bits of the large value are lost in the conversion, potentially resulting in an unexpected value that is not equal to the original …

### CWE-197 example 1 (C)
This example, while not exploitable, shows the possible mangling of values associated with truncation errors:

Vulnerable:
```c
int intPrimitive;
short shortPrimitive;
intPrimitive = (int)(~((int)0) ^ (1 << (sizeof(int)*8-1)));
shortPrimitive = intPrimitive;
printf("Int MAXINT: %d\nShort MAXINT: %d\n", intPrimitive, shortPrimitive);
```

This problem may be exploitable when the truncated value is used as an array index, which can happen implicitly when 64-bit values are used as indexes, as they are truncated to 32 bits.

### CWE-197 example 2 (Java)
In the following Java example, the method updateSalesForProduct is part of a business application class that updates the sales information for a particular product. The method receives as arguments the product ID and the integer amount sold. The product ID is used to retrieve the total product count from an inventory object which returns the count as an integer. Before calling the method of the …

Vulnerable:
```java
...
// update sales database for number of product sold with product ID
public void updateSalesForProduct(String productID, int amountSold) {
    // get the total number of products in inventory database
    int productCount = inventory.getProductCount(productID);
    // convert integer values to short, the method for the
    // sales object requires the parameters to be of type short
    short count = (short) productCount;
    short sold = (short) amountSold;
    // update sales database for product
    sales.updateSalesCount(productID, count, sold);
}
...
```
Fixed:
```java
...
// update sales database for number of product sold with product ID
public void updateSalesForProduct(String productID, int amountSold) {
    // get the total number of products in inventory database
    int productCount = inventory.getProductCount(productID);
    // make sure that integer numbers are not greater than
    // maximum value for type short before converting
    if ((productCount < Short.MAX_VALUE) && (amountSold < Short.MAX_VALUE)) {
        // convert integer values to short, the method for the
        // sales object requires the parameters to be of type short
        short count = (short) productCount;
        short sold = (short) amountSold;
        // update sales database for product
        sales.updateSalesCount(productID, count, sold);
    else {
    // throw exception or perform other processing
        ...
}
}
...
```

However, a numeric truncation error can occur if the integer values are higher than the maximum value allowed for the primitive type short. This can cause unexpected results or loss or corruption of data. In this case the sales database may be corrupted with incorrect data. Explicit casting from a larger size primitive type to a smaller size …

### CWE-197 mitigations
- *Implementation:* Ensure that no casts, implicit or explicit, take place that move from a larger size primitive or a smaller size primitive.

### CWE-197 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-197 observed examples (real CVEs)
- CVE-2020-17087: Chain: integer truncation (CWE-197) causes small buffer allocation (CWE-131) leading to out-of-bounds write (CWE-787) in kernel pool, as exploited in the wild per CISA KEV.
- CVE-2009-0231: Integer truncation of length value leads to heap-based buffer overflow.
- CVE-2008-3282: Size of a particular type changes for 64-bit platforms, leading to an integer truncation in document processor causes incorrect index to be generated.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-200: Exposure of Sensitive Information to an Unauthorized Actor

- **ID:** CWE-200
- **Abstraction:** Class
- **CWE Top 25:** 2024, 2025
- **Also known as:** Information Disclosure, Information Leak
- **Look for in code:** `stack trace to user`, `debug=True`, `verbose error`, `information exposure`
- **Related:** ChildOf CWE-668 (Exposure of Resource to Wrong Sphere)

### CWE-200 description
The product exposes sensitive information to an actor that is not explicitly authorized to have access to that information.

### CWE-200 consequences
- **Confidentiality:** Read Application Data

### CWE-200 example 1 (Perl)
The following code checks validity of the supplied username and password and notifies the user of a successful or failed login.

Vulnerable:
```perl
my $username=param('username');
my $password=param('password');
if (IsValidUsername($username) == 1)
{
    if (IsValidPassword($username, $password) == 1)
    {
        print "Login Successful";
}
    else
    {
        print "Login Failed - incorrect password";
}
}
else
{
    print "Login Failed - unknown username";
}
```

In the above code, there are different messages for when an incorrect username is supplied, versus when the username is correct but the password is wrong. This difference enables a potential attacker to understand the state of the login function, and could allow an attacker to discover a valid username by trying different values until the …

### CWE-200 example 2 (PHP)
This code tries to open a database connection, and prints any exceptions that occur.

Vulnerable:
```php
try {
    openDbConnection();
}
//print exception message that includes exception message and configuration file location
catch (Exception $e) {
    echo 'Caught exception: ', $e->getMessage(), '\n';
    echo 'Check credentials in config file at: ', $Mysql_config_location, '\n';
}
```

If an exception occurs, the printed message exposes the location of the configuration file the script is using. An attacker can use this information to target the configuration file (perhaps exploiting a Path Traversal weakness). If the file can be read, the attacker could gain credentials for accessing the database. The attacker may also be able …

### CWE-200 mitigations
- *Architecture and Design:* Compartmentalize the system to have "safe" areas where trust boundaries can be unambiguously drawn. Do not allow sensitive data to go outside of the trust boundary and always be careful when interfacing with a compartment outside of the safe area. Ensure that appropriate compartmentalization is built into the system design, and the …

### CWE-200 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- Inter-application Flow Analysis
- *Dynamic Analysis with Automated Results Interpretation:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Web Application Scanner
- Web Services Scanner
- Database Scanners

### CWE-200 observed examples (real CVEs)
- CVE-2022-31162: Rust library leaks Oauth client details in application debug logs
- CVE-2021-25476: Digital Rights Management (DRM) capability for mobile platform leaks pointer information, simplifying ASLR bypass
- CVE-2001-1483: Enumeration of valid usernames based on inconsistent responses
- CVE-2001-1528: Account number enumeration via inconsistent responses.
- CVE-2004-2150: User enumeration via discrepancies in error messages.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-208: Observable Timing Discrepancy

- **ID:** CWE-208
- **Abstraction:** Base
- **Look for in code:** `== for HMAC compare`, `strcmp on MAC`, `timing side channel`
- **Related:** ChildOf CWE-203 (Observable Discrepancy); CanPrecede CWE-385 (Covert Timing Channel); CanPrecede CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)

### CWE-208 description
Two separate operations in a product require different amounts of time to complete, in a way that is observable to an actor and reveals security-relevant information about the state of the product, such as whether a particular operation was successful or not.

### CWE-208 consequences
- **Confidentiality/Access Control:** Read Application Data; Bypass Protection Mechanism. In security-relevant contexts, even small variations in timing can be exploited by attackers to indirectly infer certain details about the product's internal operations. For example, in some …

### CWE-208 example 1 (Verilog)
Consider an example hardware module that checks a user-provided password to grant access to a user. The user-provided password is compared against a golden value in a byte-by-byte manner.

Vulnerable:
```
                    always_comb @ (posedge clk)
                    begin
                          assign check_pass[3:0] = 4'b0;
                          for (i = 0; i < 4; i++) begin
                            	if (entered_pass[(i*8 - 1) : i] eq golden_pass([i*8 - 1) : i])
              assign check_pass[i] = 1;
                                	  continue;
                    	else
                                	  assign check_pass[i] = 0;
                                	  break;
                    	end
                      assign grant_access = (check_pass == 4'b1111) ? 1'b1: 1'b0;
                    end
```
Fixed:
```
                  always_comb @ (posedge clk)
  begin
                        assign check_pass[3:0] = 4'b0;
                   	    for (i = 0; i < 4; i++) begin
                       	      if (entered_pass[(i*8 - 1) : i] eq golden_pass([i*8 -1) : i])
                           		assign check_pass[i] = 1;
                           		continue;
               	      else
                           		assign check_pass[i] = 0;
                           		continue;
               	      end
               	    assign grant_access = (check_pass == 4'b1111) ? 1'b1: 1'b0;
  end
```

Since the code breaks on an incorrect entry of password, an attacker can guess the correct password for that byte-check iteration with few repeat attempts. To fix this weakness, either the comparison of the entire string should be done all at once, or the attacker is not given an indication whether pass or fail happened by allowing the comparison to run through all bits before the grant_access signal is set.

### CWE-208 example 2 (Python)
In this example, the attacker observes how long an authentication takes when the user types in the correct password.

Vulnerable:
```python
def validate_password(actual_pw, typed_pw):
    if len(actual_pw) <> len(typed_pw):
        return 0
    for i in len(actual_pw):
        if actual_pw[i] <> typed_pw[i]:
            return 0
    return 1
```

When the attacker tries their own values, they can first try strings of various length. When they find a string of the right length, the computation will take a bit longer, because the for loop will run at least once. Additionally, with this code, the attacker can possibly learn one character of the password at a time, because when they guess the … Note that in this example, the actual password must be handled in constant time as far as the attacker is concerned, even if the actual password is of an unusual length. This is one reason why it is good to use an algorithm that, among other things, stores a seeded cryptographic one-way hash of the password, then compare the hashes, which will …

### CWE-208 observed examples (real CVEs)
- CVE-2019-10071: Java-oriented framework compares HMAC signatures using String.equals() instead of a constant-time algorithm, causing timing discrepancies
- CVE-2019-10482: Smartphone OS uses comparison functions that are not in constant time, allowing side channels
- CVE-2014-0984: Password-checking function in router terminates validation of a password entry when it encounters the first incorrect character, which allows remote attackers to obtain passwords via a brute-force …
- CVE-2003-0078: SSL implementation does not perform a MAC computation if an incorrect block cipher padding is used, which causes an information leak (timing discrepancy) that may make it easier to launch …
- CVE-2000-1117: Virtual machine allows malicious web site operators to determine the existence of files on the client by measuring delays in the execution of the getSystemResource method.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-209: Generation of Error Message Containing Sensitive Information

- **ID:** CWE-209
- **Abstraction:** Base
- **Languages:** Go, Java, PHP, Python
- **Look for in code:** `traceback in response`, `e.printStackTrace()`, `display_errors`
- **Related:** ChildOf CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor); ChildOf CWE-755 (Improper Handling of Exceptional Conditions)

### CWE-209 description
The product generates an error message that includes sensitive information about its environment, users, or associated data.

### CWE-209 consequences
- **Confidentiality:** Read Application Data. Often this will either reveal sensitive information which may be used to launch another, more focused attack or disclose private information stored in the server. For example, an attempt to exploit a …

### CWE-209 example 1 (Java)
In the following example, sensitive information might be printed depending on the exception that occurs.

Vulnerable:
```java
try {
    /.../
}
catch (Exception e) {
    System.out.println(e);
}
```

If an exception related to SQL is handled by the catch, then the output might contain sensitive information such as SQL query structure or private information. If this output is redirected to a web user, this may represent a security problem.

### CWE-209 example 2 (PHP)
This code tries to open a database connection, and prints any exceptions that occur.

Vulnerable:
```php
try {
    openDbConnection();
}
//print exception message that includes exception message and configuration file location
catch (Exception $e) {
    echo 'Caught exception: ', $e->getMessage(), '\n';
    echo 'Check credentials in config file at: ', $Mysql_config_location, '\n';
}
```

If an exception occurs, the printed message exposes the location of the configuration file the script is using. An attacker can use this information to target the configuration file (perhaps exploiting a Path Traversal weakness). If the file can be read, the attacker could gain credentials for accessing the database. The attacker may also be able …

### CWE-209 mitigations
- *Implementation:* Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. …
- *Implementation:* Handle exceptions internally and do not display errors containing potentially sensitive information to a user.
- *Implementation:* Use naming conventions and strong types to make it easier to spot when sensitive data is being used. When creating structures, objects, or other complex entities, separate the sensitive and non-sensitive data as much as possible.
- *Implementation/Build and Compilation:* Debugging information should not make its way into a production release.

### CWE-209 detection
- *Manual Analysis:* This weakness generally requires domain-specific interpretation using manual analysis. However, the number of potential error conditions may be too large to cover completely within limited time constraints.
- *Automated Analysis:* Automated methods may be able to detect certain idioms automatically, such as exposed stack traces or pathnames, but violation of business rules or privacy requirements is not typically feasible.

### CWE-209 observed examples (real CVEs)
- CVE-2008-2049: POP3 server reveals a password in an error message after multiple APOP commands are sent. Might be resultant from another weakness.
- CVE-2007-5172: Program reveals password in error message if attacker can trigger certain database errors.
- CVE-2008-4638: Composite: application running with high privileges (CWE-250) allows user to specify a restricted file to process, which generates a parsing error that leaks the contents of the file (CWE-209).
- CVE-2008-1579: Existence of user names can be determined by requesting a nonexistent blog and reading the error message.
- CVE-2007-1409: Direct request to library file in web application triggers pathname leak in error message.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
