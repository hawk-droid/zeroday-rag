# CWE weakness cards CWE-552 to CWE-697


## CWE-552: Files or Directories Accessible to External Parties

- **ID:** CWE-552
- **Abstraction:** Base
- **Look for in code:** `files accessible to external parties`, `static directory`
- **Related:** ChildOf CWE-668 (Exposure of Resource to Wrong Sphere); ChildOf CWE-285 (Improper Authorization)

### CWE-552 description
The product makes files or directories accessible to unauthorized actors, even though they should not be.

Web servers, FTP servers, and similar servers may store a set of files underneath a "root" directory that is accessible to the server's users. Applications may store sensitive files underneath this root without also using access control to limit which users may request those files, if any. Alternately, an application might package multiple files or directories into an archive file (e.g., ZIP or tar), but the application might not exclude sensitive files that are underneath those directories.

### CWE-552 consequences
- **Confidentiality/Integrity:** Read Files or Directories; Modify Files or Directories

### CWE-552 example 1 (Shell)
The following Azure command updates the settings for a storage account:

Vulnerable:
```sh
az storage account update --name <storage-account> --resource-group <resource-group> --allow-blob-public-access true
```
Fixed:
```sh
az storage account update --name <storage-account> --resource-group <resource-group> --allow-blob-public-access false
```

However, "Allow Blob Public Access" is set to true, meaning that anonymous/public users can access blobs. The command could be modified to disable "Allow Blob Public Access" by setting it to false.

### CWE-552 example 2 (JSON, Shell)
The following Google Cloud Storage command gets the settings for a storage account named 'BUCKET_NAME':

Vulnerable:
```
     {
           "bindings":[{
         "members":[
               "projectEditor: PROJECT-ID",
               "projectOwner: PROJECT-ID"
 ],
         "role":"roles/storage.legacyBucketOwner"
       },
           {
         "members":[
               "allUsers",
               "projectViewer: PROJECT-ID"
               ],
               "role":"roles/storage.legacyBucketReader"
 }
       ]
     }
```
Fixed:
```sh
 gsutil iam ch -d allUsers gs://BUCKET_NAME
 gsutil iam ch -d allAuthenticatedUsers gs://BUCKET_NAME
```

This result includes the "allUsers" or IAM role added as members, causing this policy configuration to allow public access to cloud storage resources. There would be a similar concern if "allAuthenticatedUsers" was present.

### CWE-552 mitigations
- *Implementation/System Configuration/Operation:* When storing data in the cloud (e.g., S3 buckets, Azure blobs, Google Cloud Storage, etc.), use the provider's controls to disable public access.

### CWE-552 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-552 observed examples (real CVEs)
- CVE-2005-1835: Data file under web root.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-561: Dead Code

- **ID:** CWE-561
- **Abstraction:** Base
- **Look for in code:** `dead code`
- **Related:** ChildOf CWE-1164 (Irrelevant Code)

### CWE-561 description
The product contains dead code, which can never be executed.

### CWE-561 consequences
- **Other:** Quality Degradation. Dead code that results from code that can never be executed is an indication of problems with the source code that needs to be fixed and is an indication of poor quality.
- **Other:** Reduce Maintainability
- **Other:** Varies by Context; Execute Unauthorized Code or Commands. In some cases, dead code can be reachable or exploitable by attackers after they exploit another weakness or vulnerability that can access the code. For example, some buffer overflow exploits could …

### CWE-561 example 1 (C++)
The condition for the second if statement is impossible to satisfy. It requires that the variables be non-null. However, on the only path where s can be assigned a non-null value, there is a return statement.

Vulnerable:
```cpp
String s = null;
if (b) {
    s = "Yes";
    return;
}
if (s != null) {
    Dead();
}
```

### CWE-561 example 2 (Java)
In the following class, two private methods call each other, but since neither one is ever invoked from anywhere else, they are both dead code.

Vulnerable:
```java
public class DoubleDead {
    private void doTweedledee() {
        doTweedledumb();
}
    private void doTweedledumb() {
        doTweedledee();
}
    public static void main(String[] args) {
        System.out.println("running DoubleDead");
}
}
```

(In this case it is a good thing that the methods are dead: invoking either one would cause an infinite loop.)

### CWE-561 mitigations
- *Implementation:* Remove dead code before deploying the application.

### CWE-561 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Binary / Bytecode Quality Analysis
- Compare binary / bytecode to application permission manifest
- *Dynamic Analysis with Manual Results Interpretation:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Automated Monitored Execution

### CWE-561 observed examples (real CVEs)
- CVE-2014-1266: Chain: incorrect "goto" in Apple SSL product bypasses certificate validation, allowing Adversary-in-the-Middle (AITM) attack (Apple "goto fail" bug). CWE-705 (Incorrect Control Flow Scoping) -> …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-562: Return of Stack Variable Address

- **ID:** CWE-562
- **Abstraction:** Variant
- **Languages:** C, C++
- **Look for in code:** `return local array`, `return &local`
- **Related:** ChildOf CWE-758 (Reliance on Undefined, Unspecified, or Implementation-Defined Behavior); CanPrecede CWE-672 (Operation on a Resource after Expiration or Release); CanPrecede CWE-825 (Expired Pointer Dereference)

### CWE-562 description
A function returns the address of a stack variable.

Because local variables are allocated on the stack, when a program returns a pointer to a local variable, it is returning a stack address. A subsequent function call is likely to re-use this same stack address, thereby overwriting the value of the pointer, which no longer corresponds to the same variable since a function's stack frame is invalidated when it returns. At best this will cause the value of the pointer to change unexpectedly. In many cases it causes the program to crash the next time the pointer is dereferenced.

### CWE-562 consequences
- **Availability/Integrity/Confidentiality:** Read Memory; Modify Memory; Execute Unauthorized Code or Commands; DoS: Crash, Exit, or Restart. If the returned stack buffer address is dereferenced after the return, then an attacker may be able to modify or read memory, depending on how the address is used. If the address is used for reading, …

### CWE-562 example 1 (C)
The following function returns a stack address.

Vulnerable:
```c
char* getName() {
    char name[STR_MAX];
    fillInName(name);
    return name;
}
```

### CWE-562 mitigations
- *Implementation:* Fix the code so that it does not return a stack address.

### CWE-562 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-562 observed examples (real CVEs)
- CVE-2024-33045: product returns stack variable address, leading to memory corruption

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-565: Reliance on Cookies without Validation and Integrity Checking

- **ID:** CWE-565
- **Abstraction:** Base
- **Look for in code:** `trust cookie value`, `role in cookie`
- **Related:** ChildOf CWE-642 (External Control of Critical State Data); ChildOf CWE-602 (Client-Side Enforcement of Server-Side Security)

### CWE-565 description
The product relies on the existence or values of cookies when performing security-critical operations, but it does not properly ensure that the setting is valid for the associated user.

### CWE-565 consequences
- **Confidentiality/Integrity/Availability:** Modify Application Data; Execute Unauthorized Code or Commands. Attackers can easily modify cookies, within the browser or by implementing the client-side code outside of the browser. Reliance on cookies without detailed validation and integrity checking can …
- **Access Control:** Gain Privileges or Assume Identity. It is dangerous to use cookies to set a user's privileges. The cookie can be manipulated to escalate an attacker's privileges to an administrative level.

### CWE-565 example 1 (Java)
The following code excerpt reads a value from a browser cookie to determine the role of the user.

Vulnerable:
```java
Cookie[] cookies = request.getCookies();
for (int i =0; i< cookies.length; i++) {
    Cookie c = cookies[i];
    if (c.getName().equals("role")) {
        userRole = c.getValue();
}
}
```

It is easy for an attacker to modify the "role" value found in the locally stored cookie, allowing privilege escalation.

### CWE-565 mitigations
- *Implementation:* Perform thorough input validation (i.e.: server side validation) on the cookie data if you're going to use it for a security related decision.
- *Architecture and Design:* Avoid using cookie data for a security-related decision.
- *Architecture and Design:* Add integrity checks to detect tampering.
- *Architecture and Design:* Protect critical cookies from replay attacks, since cross-site scripting or other attacks may allow attackers to steal a strongly-encrypted cookie that also passes integrity checks. This mitigation applies to cookies that should only be valid during a single transaction or session. By enforcing timeouts, you may limit the scope of an attack. As …

### CWE-565 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-565 observed examples (real CVEs)
- CVE-2008-5784: e-dating application allows admin privileges by setting the admin cookie to 1.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-570: Expression is Always False

- **ID:** CWE-570
- **Abstraction:** Base
- **Look for in code:** `always false`
- **Related:** ChildOf CWE-710 (Improper Adherence to Coding Standards); CanPrecede CWE-561 (Dead Code)

### CWE-570 description
The product contains an expression that will always evaluate to false.

### CWE-570 consequences
- **Other:** Quality Degradation; Varies by Context

### CWE-570 example 1 (Java)
In the following Java example the updateUserAccountOrder() method used within an e-business product ordering/inventory application will validate the product number that was ordered and the user account number. If they are valid, the method will update the product inventory, the user account, and the user order appropriately.

Vulnerable:
```java
public void updateUserAccountOrder(String productNumber, String accountNumber) {
    boolean isValidProduct = false;
    boolean isValidAccount = false;
    if (validProductNumber(productNumber)) {
        isValidProduct = true;
        updateInventory(productNumber);
}
    else {
        return;
}
    if (validAccountNumber(accountNumber)) {
        isValidProduct = true;
        updateAccount(accountNumber, productNumber);
}
    if (isValidProduct && isValidAccount) {
        updateAccountOrder(accountNumber, productNumber);
}
}
```
Fixed:
```java
...
if (validAccountNumber(accountNumber)) {
    isValidAccount = true;
    updateAccount(accountNumber, productNumber);
}
...
```

However, the method never sets the isValidAccount variable after initializing it to false so the isValidProduct is mistakenly used twice. The result is that the expression "isValidProduct && isValidAccount" will always evaluate to false, so the updateAccountOrder() method will never be invoked. This will create serious problems with the product … This can be easily corrected by updating the appropriate variable.

### CWE-570 example 2 (C)
In the following example, the hasReadWriteAccess method uses bit masks and bit operators to determine if a user has read and write privileges for a particular process. The variable mask is defined as a bit mask from the BIT_READ and BIT_WRITE constants that have been defined. The variable mask is used within the predicate of the hasReadWriteAccess method to determine if the userMask input …

Vulnerable:
```c
#define BIT_READ 0x0001 // 00000001
#define BIT_WRITE 0x0010 // 00010000
unsigned int mask = BIT_READ & BIT_WRITE; /* intended to use "|" */
// using "&", mask = 00000000
// using "|", mask = 00010001
// determine if user has read and write access
int hasReadWriteAccess(unsigned int userMask) {
    // if the userMask has read and write bits set
    // then return 1 (true)
    if (userMask & mask) {
        return 1;
}
    // otherwise return 0 (false)
    return 0;
}
```

However the bit operator used to initialize the mask variable is the AND operator rather than the intended OR operator (CWE-480), this resulted in the variable mask being set to 0. As a result, the if statement will always evaluate to false and never get executed. The use of bit masks, bit operators and bitwise operations on variables can be difficult. If possible, try to use frameworks or libraries that provide appropriate functionality and abstract the implementation.

### CWE-570 mitigations
- *Implementation:* Consider refactoring the code, or determine if the code is not including a condition that could cause the expression to become false.

### CWE-570 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-571: Expression is Always True

- **ID:** CWE-571
- **Abstraction:** Base
- **Look for in code:** `always true condition`
- **Related:** ChildOf CWE-710 (Improper Adherence to Coding Standards); CanPrecede CWE-561 (Dead Code)

### CWE-571 description
The product contains an expression that will always evaluate to true.

### CWE-571 consequences
- **Other:** Quality Degradation; Varies by Context

### CWE-571 example 1 (Java)
In the following Java example the updateInventory() method used within an e-business product ordering/inventory application will check if the input product number is in the store or in the warehouse. If the product is found, the method will update the store or warehouse database as well as the aggregate product database. If the product is not found, the method intends to do some special …

Vulnerable:
```java
public void updateInventory(String productNumber) {
    boolean isProductAvailable = false;
    boolean isDelayed = false;
    if (productInStore(productNumber)) {
        isProductAvailable = true;
        updateInStoreDatabase(productNumber);
}
    else if (productInWarehouse(productNumber)) {
        isProductAvailable = true;
        updateInWarehouseDatabase(productNumber);
}
    else {
        isProductAvailable = true;
}
    if ( isProductAvailable ) {
        updateProductDatabase(productNumber);
}
    else if ( isDelayed ) {
        /* Warn customer about delay before order processing */
        ...
}
}
```

However, the method never sets the isDelayed variable and instead will always update the isProductAvailable variable to true. The result is that the predicate testing the isProductAvailable boolean will always evaluate to true and therefore always update the product database. Further, since the isDelayed variable is initialized to false and never …

### CWE-571 mitigations
- *Implementation:* Consider refactoring the code, or determine if the code is not including a condition that could cause the expression to become false.

### CWE-571 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-590: Free of Memory not on the Heap

- **ID:** CWE-590
- **Abstraction:** Variant
- **Languages:** C, Memory-Unsafe
- **Look for in code:** `free stack memory`
- **Related:** ChildOf CWE-762 (Mismatched Memory Management Routines); CanPrecede CWE-123 (Write-what-where Condition)

### CWE-590 description
The product calls free() on a pointer to memory that was not allocated using associated heap allocation functions such as malloc(), calloc(), or realloc().

### CWE-590 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands; Modify Memory. When free() is called on an invalid pointer, the program's memory management data structures may become corrupted. This corruption can cause the program to crash or, in some circumstances, an …

### CWE-590 example 1 (C)
In this example, an array of record_t structs, bar, is allocated automatically on the stack as a local variable and the programmer attempts to call free() on the array. The consequences will vary based on the implementation of free(), but it will not succeed in deallocating the memory.

Vulnerable:
```c
void foo(){
    record_t bar[MAX_SIZE];
    /* do something interesting with bar */
    ...
    free(bar);
}
```
Vulnerable:
```c
record_t bar[MAX_SIZE]; //Global var
void foo(){
    /* do something interesting with bar */
    ...
    free(bar);
}
```
Fixed:
```c
void foo(){
    record_t *bar = (record_t*)malloc(MAX_SIZE*sizeof(record_t));
    /* do something interesting with bar */
    ...
    free(bar);
}
```

This example shows the array allocated globally, as part of the data segment of memory and the programmer attempts to call free() on the array. Instead, if the programmer wanted to dynamically manage the memory, malloc() or calloc() should have been used. Additionally, global variables could be passed to free() when they are pointers to dynamically allocated memory.

### CWE-590 mitigations
- *Implementation:* Only free pointers that you have called malloc on previously. This is the recommended solution. Keep track of which pointers point at the beginning of valid chunks and free them only once.
- *Implementation:* Before freeing a pointer, the programmer should make sure that the pointer was previously allocated on the heap and that the memory belongs to the programmer. Freeing an unallocated pointer will cause undefined behavior in the program.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. For example, glibc in Linux provides protection against free of invalid pointers.
- *Architecture and Design:* Use a language that provides abstractions for memory allocation and deallocation.

### CWE-590 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518] or valgrind [REF-480].

### CWE-590 observed examples (real CVEs)
- CVE-2023-22291: parser for a word processor attempts to free a stack pointer when intending to expand memory to hold a larger buffer

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-601: URL Redirection to Untrusted Site (Open Redirect)

- **ID:** CWE-601
- **Abstraction:** Base
- **Languages:** Java, JavaScript, PHP, Python
- **Also known as:** Open Redirect, Cross-site Redirect, Cross-domain Redirect, Unvalidated Redirect, Drive-by download
- **Look for in code:** `redirect(request.args`, `sendRedirect(request.getParameter`, `res.redirect(req.query`, `header("Location: " . $_GET`
- **Related:** ChildOf CWE-610 (Externally Controlled Reference to a Resource in Another Sphere)

### CWE-601 description
The web application accepts a user-controlled input that specifies a link to an external site, and uses that link in a redirect.

### CWE-601 consequences
- **Access Control:** Bypass Protection Mechanism; Gain Privileges or Assume Identity. The user may be redirected to an untrusted page that contains malware which may then compromise the user's system. In some cases, an open redirect can also enable the immediate download of a file …
- **Access Control/Confidentiality/Other:** Bypass Protection Mechanism; Gain Privileges or Assume Identity; Other. By modifying the URL value to a malicious site, an attacker may successfully launch a phishing scam. The user may be subjected to phishing attacks by being redirected to an untrusted page. The …

### CWE-601 example 1 (PHP)
The following code obtains a URL from the query string and then redirects the user to that URL.

Vulnerable:
```php
$redirect_url = $_GET['url'];
header("Location: " . $redirect_url);
```

The user sees the link pointing to the original trusted site (example.com) and does not realize the redirection that could take place.

### CWE-601 example 2 (Java)
The following code is a Java servlet that will receive a GET request with a url parameter in the request to redirect the browser to the address specified in the url parameter. The servlet will retrieve the url parameter value from the request and send a response to redirect the browser to the url address.

Vulnerable:
```java
public class RedirectServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String query = request.getQueryString();
        if (query.contains("url")) {
            String url = request.getParameter("url");
            response.sendRedirect(url);
}
}
}
```

The user may assume that the link is safe since the URL starts with their trusted bank, bank.example.com. However, the user will then be redirected to the attacker's web site (attacker.example.net) which the attacker may have made to appear very similar to bank.example.com. The user may then unwittingly enter credentials into the attacker's web …

### CWE-601 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* Use an intermediate disclaimer page that provides the user with a clear warning that they are leaving the current site. Implement a long timeout before the redirect occurs, or force the user to click on the link. Be careful to avoid XSS problems (CWE-79) when generating the disclaimer page.
- *Architecture and Design:* When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs. For example, ID 1 could map to "/login.asp" and ID 2 could map to "http://www.example.com/". Features such as the ESAPI …
- *Architecture and Design:* Ensure that no externally-supplied requests are honored by requiring that all redirect requests include a unique nonce generated by the application [REF-483]. Be sure that the nonce is not predictable (CWE-330).

### CWE-601 detection
- *Manual Static Analysis:* Since this weakness does not typically appear frequently within a single software package, manual white box techniques may be able to provide sufficient code coverage and reduction of false positives if all potentially-vulnerable operations can be …
- *Automated Dynamic Analysis:* Automated black box tools that supply URLs to every input may be able to spot Location header modifications, but test case coverage is a factor, and custom redirects may not be detected.

### CWE-601 observed examples (real CVEs)
- CVE-2005-4206: URL parameter loads the URL into a frame and causes it to appear to be part of a valid page.
- CVE-2008-2951: An open redirect vulnerability in the search script in the software allows remote attackers to redirect users to arbitrary web sites and conduct phishing attacks via a URL as a parameter to the …
- CVE-2008-2052: Open redirect vulnerability in the software allows remote attackers to redirect users to arbitrary web sites and conduct phishing attacks via a URL in the proper parameter.
- CVE-2020-11053: Chain: Go-based Oauth2 reverse proxy can send the authenticated user to another site at the end of the authentication flow. A redirect URL with HTML-encoded whitespace characters can bypass the …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-611: Improper Restriction of XML External Entity Reference

- **ID:** CWE-611
- **Abstraction:** Base
- **Languages:** C, Java, PHP, Python, XML
- **Also known as:** XXE
- **Look for in code:** `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SAXReader`, `lxml.etree.parse`, `resolve_entities=True`, `xml.sax`, `XMLParser(`, `simplexml_load_string`, `LIBXML_NOENT`, `DOMDocument::loadXML`, `xmlReadMemory`, `XML_PARSE_NOENT`
- **Related:** ChildOf CWE-610 (Externally Controlled Reference to a Resource in Another Sphere); PeerOf CWE-441 (Unintended Proxy or Intermediary)

### CWE-611 description
The product processes an XML document that can contain XML entities with URIs that resolve to documents outside of the intended sphere of control, causing the product to embed incorrect documents into its output.

### CWE-611 consequences
- **Confidentiality:** Read Application Data; Read Files or Directories. If the attacker is able to include a crafted DTD and a default entity resolver is enabled, the attacker may be able to access arbitrary files on the system. By submitting an XML file that defines an …
- **Integrity:** Bypass Protection Mechanism. An attacker may supply a crafted DTD using URIs with schemes such as http://, forcing the application to make outgoing HTTP requests to servers that the attacker cannot reach directly, which can be …
- **Availability:** DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). The product could consume excessive CPU cycles or memory using a URI that points to a large file, or a device that always returns data such as /dev/random. Alternately, the URI could reference a file …

### CWE-611 mitigations
- *Implementation/System Configuration:* Many XML parsers and validators can be configured to disable external entity expansion.

### CWE-611 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-611 observed examples (real CVEs)
- CVE-2022-42745: Recruiter software allows reading arbitrary files using XXE
- CVE-2005-1306: A browser control can allow remote attackers to determine the existence of files via Javascript containing XML script.
- CVE-2012-5656: XXE during SVG image conversion
- CVE-2012-2239: XXE in PHP application allows reading the application's configuration file.
- CVE-2012-3489: XXE in database server

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute

- **ID:** CWE-614
- **Abstraction:** Variant
- **Look for in code:** `secure=False`, `cookie without Secure`
- **Related:** ChildOf CWE-319 (Cleartext Transmission of Sensitive Information)

### CWE-614 description
The Secure attribute for sensitive cookies in HTTPS sessions is not set.

### CWE-614 consequences
- **Confidentiality:** Read Application Data. Omitting the secure flag makes it possible for the user agent to send the cookies in plaintext over an HTTP session.

### CWE-614 example 1 (Java)
The snippet of code below, taken from a servlet doPost() method, sets an accountID cookie (sensitive) without calling setSecure(true).

Vulnerable:
```java
Cookie c = new Cookie(ACCOUNT_ID, acctID);
response.addCookie(c);
```

### CWE-614 mitigations
- *Implementation:* Always set the secure attribute when the cookie should be sent via HTTPS only.

### CWE-614 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-614 observed examples (real CVEs)
- CVE-2024-47833: python library for ML and data science does not use the Secure flag (CWE-614) or HTTPOnly security attribute (CWE-1004) for session cookies.
- CVE-2004-0462: A product does not set the Secure attribute for sensitive cookies in HTTPS sessions, which could cause the user agent to send those cookies in plaintext over an HTTP session with the product.
- CVE-2008-3663: A product does not set the secure flag for the session cookie in an https session, which can cause the cookie to be sent in http requests and make it easier for remote attackers to capture this …
- CVE-2008-3662: A product does not set the secure flag for the session cookie in an https session, which can cause the cookie to be sent in http requests and make it easier for remote attackers to capture this …
- CVE-2008-0128: A product does not set the secure flag for a cookie in an https session, which can cause the cookie to be sent in http requests and make it easier for remote attackers to capture this cookie.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-639: Authorization Bypass Through User-Controlled Key

- **ID:** CWE-639
- **Abstraction:** Base
- **CWE Top 25:** 2025
- **Also known as:** Insecure Direct Object Reference / IDOR, Broken Object Level Authorization / BOLA, Horizontal Authorization
- **Look for in code:** `user id from request`, `/users/<id>`, `IDOR`, `object id without ownership check`
- **Related:** ChildOf CWE-863 (Incorrect Authorization)

### CWE-639 description
The system's authorization functionality does not prevent one user from gaining access to another user's data or record by modifying the key value identifying the data.

It is likely that an attacker would have to be an authenticated user in the system. However, the authorization process would not properly check the data access operation to ensure that the authenticated user performing the operation has sufficient entitlements to perform the requested data access, hence bypassing any other authorization checks present in the system. For example, attackers can look at places where user specific data is retrieved (e.g. search screens) and determine whether the key for the item being looked up is controllable externally. The key may be a hidden field in the HTML form field, might be passed as a URL parameter or as an unencrypted cookie variable, then in each …

### CWE-639 consequences
- **Access Control:** Bypass Protection Mechanism. Access control checks for specific user data or functionality can be bypassed.
- **Access Control:** Gain Privileges or Assume Identity. Horizontal escalation of privilege is possible (one user can view/modify information of another user).
- **Access Control:** Gain Privileges or Assume Identity. Vertical escalation of privilege is possible if the user-controlled key is actually a flag that indicates administrator status, allowing the attacker to gain administrative access.

### CWE-639 example 1 (C#)
The following code uses a parameterized statement, which escapes metacharacters and prevents SQL injection vulnerabilities, to construct and execute a SQL query that searches for an invoice matching the specified identifier [1]. The identifier is selected from a list of all invoices associated with the current authenticated user.

Vulnerable:
```csharp
...
  conn = new SqlConnection(_ConnectionString);
  conn.Open();
  int16 id = System.Convert.ToInt16(invoiceID.Text);
  SqlCommand query = new SqlCommand( "SELECT * FROM invoices WHERE id = @id", conn);
  query.Parameters.AddWithValue("@id", id);
  SqlDataReader objReader = objCommand.ExecuteReader();
  ...
```

The problem is that the developer has not considered all of the possible values of id. Although the interface generates a list of invoice identifiers that belong to the current user, an attacker can bypass this interface to request any desired invoice. Because the code in this example does not check to ensure that the user has permission to access …

### CWE-639 mitigations
- *Architecture and Design:* For each and every data access, ensure that the user has sufficient privilege to access the record that is being requested.
- *Architecture and Design/Implementation:* Make sure that the key that is used in the lookup of a specific user's record is not controllable externally by the user or that any tampering can be detected.
- *Architecture and Design:* Use encryption in order to make it more difficult to guess other legitimate values of the key or associate a digital signature with the key so that the server can verify that there has been no tampering.

### CWE-639 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-639 observed examples (real CVEs)
- CVE-2021-36539: An educational application does not appropriately restrict file IDs to a particular user. The attacker can brute-force guess IDs, indicating IDOR.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-640: Weak Password Recovery Mechanism for Forgotten Password

- **ID:** CWE-640
- **Abstraction:** Base
- **Look for in code:** `password reset token predictable`
- **Related:** ChildOf CWE-1390 (Weak Authentication)

### CWE-640 description
The product contains a mechanism for users to recover or change their passwords without knowing the original password, but the mechanism is weak.

### CWE-640 consequences
- **Access Control:** Bypass Protection Mechanism; Gain Privileges or Assume Identity. Weak password recovery schemes completely undermine a strong password authentication scheme. An attacker could gain unauthorized access to the system by retrieving a legitimate user's authentication …
- **Availability:** DoS: Resource Consumption (Other). An attacker could deny service to legitimate system users by launching a brute force attack on the password recovery mechanism using user ids of legitimate users.
- **Integrity/Other:** Other. The system's security functionality is turned against the system by the attacker.

### CWE-640 mitigations
- *Architecture and Design:* Make sure that all input supplied by the user to the password recovery mechanism is thoroughly filtered and validated.
- *Architecture and Design:* Do not use standard weak security questions and use several security questions.
- *Architecture and Design:* Make sure that there is throttling on the number of incorrect answers to a security question. Disable the password recovery functionality after a certain (small) number of incorrect guesses.
- *Architecture and Design:* Require that the user properly answers the security question prior to resetting their password and sending the new password to the e-mail address of record.

### CWE-640 observed examples (real CVEs)
- CVE-2025-1570: password reset functionality for a WordPress plugin allows a brute force attack of the one-time password
- CVE-2024-9302: password reset functionality for a WordPress plugin allows a brute force attack of the one-time password
- CVE-2024-5277: password recovery mechanism for AI developer toolkit does not invalidate the reset password token after it is used, allowing attackers to reuse the token to change passwords of victims
- CVE-2024-38287: web conference product resets passwords to random 8-digit values, allowing brute force attacks by retrieving the hash

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-643: Improper Neutralization of Data within XPath Expressions (XPath Injection)

- **ID:** CWE-643
- **Abstraction:** Base
- **Languages:** Java, Python
- **Also known as:** XPath Injection
- **Look for in code:** `XPath.evaluate("..." +`, `tree.xpath(f"`
- **Related:** ChildOf CWE-943 (Improper Neutralization of Special Elements in Data Query Logic); ChildOf CWE-91 (XML Injection)

### CWE-643 description
The product uses external input to dynamically construct an XPath expression used to retrieve data from an XML database, but it does not neutralize or incorrectly neutralizes that input.

### CWE-643 consequences
- **Access Control:** Bypass Protection Mechanism. An attacker can control the structure of the query, possibly causing unexpected data to be returned. This can be further used to control application flow (e.g., bypassing authentication).
- **Confidentiality:** Read Application Data. By modifying the XPath query, an attacker could read restricted XML content by choosing which information is selected from the XML database.

### CWE-643 example 1 (Java)
Consider the following simple XML document that stores authentication information and a snippet of Java code that uses XPath query to retrieve authentication information:

Vulnerable:
```java
XPath xpath = XPathFactory.newInstance().newXPath();
XPathExpression xlogin = xpath.compile("//users/user[login/text()='" + login.getUserName() + "' and password/text() = '" + login.getPassword() + "']/home_dir/text()");
Document d = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new File("db.xml"));
String homedir = xlogin.evaluate(d);
```

Assume that user "john" wishes to leverage XPath Injection and login without a valid password. By providing a username "john" and password "' or ''='" the XPath expression now becomes This lets user "john" login without a valid password, thus bypassing authentication.

### CWE-643 mitigations
- *Implementation:* Use parameterized XPath queries (e.g. using XQuery). This will help ensure separation between data plane and control plane.
- *Implementation:* Properly validate user input. Reject data where appropriate, filter where appropriate and escape where appropriate. Make sure input that will be used in XPath queries is safe in that context.

### CWE-643 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-652: Improper Neutralization of Data within XQuery Expressions (XQuery Injection)

- **ID:** CWE-652
- **Abstraction:** Base
- **Languages:** Java
- **Also known as:** XQuery Injection
- **Look for in code:** `XQuery concatenation`
- **Related:** ChildOf CWE-943 (Improper Neutralization of Special Elements in Data Query Logic); ChildOf CWE-91 (XML Injection)

### CWE-652 description
The product uses external input to dynamically construct an XQuery expression used to retrieve data from an XML database, but it does not neutralize or incorrectly neutralizes that input.

### CWE-652 consequences
- **Confidentiality:** Read Application Data. An attacker could modify the structure of the query to control what information is selected by the XML database, then use that ability to control application flow, modify logic, retrieve unauthorized …

### CWE-652 mitigations
- *Implementation:* Use parameterized queries. This will help ensure separation between data plane and control plane.
- *Implementation:* Properly validate user input. Reject data where appropriate, filter where appropriate and escape where appropriate. Make sure input that will be used in XQL queries is safe in that context.

### CWE-652 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-664: Improper Control of a Resource Through its Lifetime

- **ID:** CWE-664
- **Abstraction:** Pillar
- **Look for in code:** `resource lifetime`

### CWE-664 description
The product does not maintain or incorrectly maintains control over a resource throughout its lifetime of creation, use, and release.

### CWE-664 consequences
- **Other:** Varies by Context. When code does not follow the instructions for resource management, it can lead to unexpected behaviors and potentially exploitable states.

### CWE-664 example 1 (C)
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

### CWE-664 detection
- *Automated Static Analysis:* Use Static analysis tools to check for unreleased resources.

### CWE-664 observed examples (real CVEs)
- CVE-2018-1000613: Cryptography API uses unsafe reflection when deserializing a private key
- CVE-2019-19911: Chain: Python library does not limit the resources used to process images that specify a very large number of bands (CWE-1284), leading to excessive memory consumption (CWE-789) or an integer …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-667: Improper Locking

- **ID:** CWE-667
- **Abstraction:** Class
- **Look for in code:** `missing unlock`, `lock not released`
- **Related:** ChildOf CWE-662 (Improper Synchronization)

### CWE-667 description
The product does not properly acquire or release a lock on a resource, leading to unexpected resource state changes and behaviors.

### CWE-667 consequences
- **Availability:** DoS: Resource Consumption (CPU). Inconsistent locking discipline can lead to deadlock.
- **Integrity:** Modify Memory; Modify Application Data. This can lead to data or memory corruption.
- **Other:** Varies by Context; Unexpected State. This can lead to unexpected resource state changes and behaviors.

### CWE-667 example 1 (Java)
In the following Java snippet, methods are defined to get and set a long field in an instance of a class that is shared across multiple threads. Because operations on double and long are nonatomic in Java, concurrent access may cause unexpected behavior. Thus, all operations on long and double fields should be synchronized.

Vulnerable:
```java
private long someLongValue;
public long getLongValue() {
    return someLongValue;
}
public void setLongValue(long l) {
    someLongValue = l;
}
```

### CWE-667 example 2 (PHP)
This code tries to obtain a lock for a file, then writes to it.

Vulnerable:
```php
function writeToLog($message){
    $logfile = fopen("logFile.log", "a");
    //attempt to get logfile lock
    if (flock($logfile, LOCK_EX)) {
        fwrite($logfile,$message);
        // unlock logfile
        flock($logfile, LOCK_UN);
}
    else {
        print "Could not obtain lock on logFile.log, message not recorded\n";
}
}
fclose($logFile);
```

PHP by default will wait indefinitely until a file lock is released. If an attacker is able to obtain the file lock, this code will pause execution, possibly leading to denial of service for other users. Note that in this case, if an attacker can perform an flock() on the file, they may already have privileges to destroy the log file. However, …

### CWE-667 mitigations
- *Implementation:* Use industry standard APIs to implement locking mechanism.

### CWE-667 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-667 observed examples (real CVEs)
- CVE-2021-1782: Chain: improper locking (CWE-667) leads to race condition (CWE-362), as exploited in the wild per CISA KEV.
- CVE-2009-0935: Attacker provides invalid address to a memory-reading function, causing a mutex to be unlocked twice
- CVE-2010-4210: function in OS kernel unlocks a mutex that was not previously locked, causing a panic or overwrite of arbitrary memory.
- CVE-2008-4302: Chain: OS kernel does not properly handle a failure of a function call (CWE-755), leading to an unlock of a resource that was not locked (CWE-832), with resultant crash.
- CVE-2009-1243: OS kernel performs an unlock in some incorrect circumstances, leading to panic.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-674: Uncontrolled Recursion

- **ID:** CWE-674
- **Abstraction:** Class
- **Also known as:** Stack Exhaustion
- **Look for in code:** `uncontrolled recursion`, `recursive parse depth`
- **Related:** ChildOf CWE-834 (Excessive Iteration)

### CWE-674 description
The product does not properly control the amount of recursion that takes place, consuming excessive resources, such as allocated memory or the program stack.

### CWE-674 consequences
- **Availability:** DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). Resources including CPU, memory, and stack memory could be rapidly consumed or exhausted, eventually leading to an exit or crash.
- **Confidentiality:** Read Application Data. In some cases, an application's interpreter might kill a process or thread that appears to be consuming too many resources, such as with PHP's memory_limit setting. When the interpreter kills the …

### CWE-674 example 1 (C)
In this example a mistake exists in the code where the exit condition contained in flg is never called. This results in the function calling itself over and over again until the stack is exhausted.

Vulnerable:
```c
    void do_something_recursive (int flg)
    {
          ... // Do some real work here, but the value of flg is unmodified
          if (flg) { do_something_recursive (flg); }    // flg is never modified so it is always TRUE - this call will continue until the stack explodes
    }
    int flag = 1; // Set to TRUE
    do_something_recursive (flag);
```
Fixed:
```c
    void do_something_recursive (int flg)
    {
          ... // Do some real work here
          // Modify value of flg on done condition
          if (flg) { do_something_recursive (flg); }    // returns when flg changes to 0
    }
    int flag = 1; // Set to TRUE
    do_something_recursive (flag);
```

Note that the only difference between the Good and Bad examples is that the recursion flag will change value and cause the recursive call to return.

### CWE-674 mitigations
- *Implementation:* Ensure that an end condition will be reached under all logic conditions. The end condition may include checking against the depth of recursion and exiting with an error if the recursion goes too deep. The complexity of the end condition contributes to the effectiveness of this action.
- *Implementation:* Increase the stack size.

### CWE-674 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-674 observed examples (real CVEs)
- CVE-2007-1285: Deeply nested arrays trigger stack exhaustion.
- CVE-2007-3409: Self-referencing pointers create infinite loop and resultant stack exhaustion.
- CVE-2016-10707: Javascript application accidentally changes input in a way that prevents a recursive call from detecting an exit condition.
- CVE-2016-3627: An attempt to recover a corrupted XML file infinite recursion protection counter was not always incremented missing the exit condition.
- CVE-2019-15118: USB-audio driver's descriptor code parsing allows unlimited recursion leading to stack exhaustion.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-676: Use of Potentially Dangerous Function

- **ID:** CWE-676
- **Abstraction:** Base
- **Languages:** C, C++
- **Look for in code:** `gets`, `strcpy`, `strcat`, `sprintf`, `strtok`, `rand()`, `system(`
- **Related:** ChildOf CWE-1177 (Use of Prohibited Code)

### CWE-676 description
The product invokes a potentially dangerous function that could introduce a vulnerability if it is used incorrectly, but the function can also be used safely.

### CWE-676 consequences
- **Other:** Varies by Context; Quality Degradation; Unexpected State. If the function is used incorrectly, then it could result in security problems.

### CWE-676 example 1 (C)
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

### CWE-676 mitigations
- *Build and Compilation/Implementation:* Identify a list of prohibited API functions and prohibit developers from using these functions, providing safer alternatives. In some cases, automatic code analysis tools or the compiler can be instructed to spot use of prohibited functions, such as the "banned.h" include file from Microsoft's SDL. [REF-554] [REF-1009] [REF-7]

### CWE-676 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- Binary Weakness Analysis - including disassembler + source …
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-676 observed examples (real CVEs)
- CVE-2007-1470: Library has multiple buffer overflows using sprintf() and strcpy()
- CVE-2009-3849: Buffer overflow using strcat()
- CVE-2006-2114: Buffer overflow using strcpy()
- CVE-2006-0963: Buffer overflow using strcpy()
- CVE-2011-0712: Vulnerable use of strcpy() changed to use safer strlcpy()

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-680: Integer Overflow to Buffer Overflow

- **ID:** CWE-680
- **Abstraction:** Compound
- **Languages:** C, C++, Memory-Unsafe
- **Look for in code:** `malloc(n * sizeof`, `integer overflow to buffer overflow`
- **Related:** ChildOf CWE-190 (Integer Overflow or Wraparound)

### CWE-680 description
The product performs a calculation to determine how much memory to allocate, but an integer overflow can occur that causes less memory to be allocated than expected, leading to a buffer overflow.

### CWE-680 consequences
- **Integrity/Availability/Confidentiality:** Modify Memory; DoS: Crash, Exit, or Restart; Execute Unauthorized Code or Commands

### CWE-680 example 1 (C)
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

### CWE-680 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-680 observed examples (real CVEs)
- CVE-2021-43537: Chain: in a web browser, an unsigned 64-bit integer is forcibly cast to a 32-bit integer (CWE-681) and potentially leading to an integer overflow (CWE-190). If an integer overflow occurs, this can …
- CVE-2017-1000121: Chain: unchecked message size metadata allows integer overflow (CWE-190) leading to buffer overflow (CWE-119).

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-681: Incorrect Conversion between Numeric Types

- **ID:** CWE-681
- **Abstraction:** Base
- **Languages:** C, Python
- **Look for in code:** `double to int`, `float to int`
- **Related:** ChildOf CWE-704 (Incorrect Type Conversion or Cast); CanPrecede CWE-682 (Incorrect Calculation)

### CWE-681 description
When converting from one data type to another, such as long to integer, data can be omitted or translated in a way that produces unexpected values. If the resulting values are used in a sensitive context, then dangerous behaviors may occur.

### CWE-681 consequences
- **Other/Integrity:** Unexpected State; Quality Degradation. The program could wind up using the wrong number and generate incorrect results. If the number is used to allocate resources or make a security decision, then this could introduce a vulnerability.

### CWE-681 example 1 (Java)
In the following Java example, a float literal is cast to an integer, thus causing a loss of precision.

Vulnerable:
```java
int i = (int) 33457.8f;
```

### CWE-681 example 2 (PHP)
This code adds a float and an integer together, casting the result to an integer.

Vulnerable:
```php
$floatVal = 1.8345;
$intVal = 3;
$result = (int)$floatVal + $intVal;
```

Normally, PHP will preserve the precision of this operation, making $result = 4.8345. After the cast to int, it is reasonable to expect PHP to follow rounding convention and set $result = 5. However, the explicit cast to int always rounds DOWN, so the final value of $result is 4. This behavior may have unintended consequences.

### CWE-681 mitigations
- *Implementation:* Avoid making conversion between numeric types. Always check for the allowed ranges.

### CWE-681 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-681 observed examples (real CVEs)
- CVE-2022-2639: Chain: integer coercion error (CWE-192) prevents a return value from indicating an error, leading to out-of-bounds write (CWE-787)
- CVE-2021-43537: Chain: in a web browser, an unsigned 64-bit integer is forcibly cast to a 32-bit integer (CWE-681) and potentially leading to an integer overflow (CWE-190). If an integer overflow occurs, this can …
- CVE-2007-4268: Chain: integer signedness error (CWE-195) passes signed comparison, leading to heap overflow (CWE-122)
- CVE-2007-4988: Chain: signed short width value in image processor is sign extended during conversion to unsigned int, which leads to integer overflow and heap-based buffer overflow.
- CVE-2009-0231: Integer truncation of length value leads to heap-based buffer overflow.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-682: Incorrect Calculation

- **ID:** CWE-682
- **Abstraction:** Pillar
- **Look for in code:** `incorrect calculation`
- **Related:** CanPrecede CWE-170 (Improper Null Termination)

### CWE-682 description
The product performs a calculation that generates incorrect or unintended results that are later used in security-critical decisions or resource management.

### CWE-682 consequences
- **Availability:** DoS: Crash, Exit, or Restart. If the incorrect calculation causes the program to move into an unexpected state, it may lead to a crash or impairment of service.
- **Integrity/Confidentiality/Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (Other); Execute Unauthorized Code or Commands. If the incorrect calculation is used in the context of resource allocation, it could lead to an out-of-bounds operation (CWE-119) leading to a crash or even arbitrary code execution. Alternatively, …
- **Access Control:** Gain Privileges or Assume Identity. In the context of privilege or permissions assignment, an incorrect calculation can provide an attacker with access to sensitive resources.
- **Access Control:** Bypass Protection Mechanism. If the incorrect calculation leads to an insufficient comparison (CWE-697), it may compromise a protection mechanism such as a validation routine and allow an attacker to bypass the security-critical …

### CWE-682 example 1 (C)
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

### CWE-682 example 2 (Java)
This code attempts to calculate a football team's average number of yards gained per touchdown.

Vulnerable:
```java
...
int touchdowns = team.getTouchdowns();
int yardsGained = team.getTotalYardage();
System.out.println(team.getName() + " averages " + yardsGained / touchdowns + "yards gained for every touchdown scored");
...
```

The code does not consider the event that the team they are querying has not scored a touchdown, but has gained yardage. In that case, we should expect an ArithmeticException to be thrown by the JVM. This could lead to a loss of availability if our error handling code is not set up correctly.

### CWE-682 mitigations
- *Implementation:* Understand your programming language's underlying representation and how it interacts with numeric calculation. Pay close attention to byte size discrepancies, precision, signed/unsigned distinctions, truncation, conversion and casting between types, "not-a-number" calculations, and how your language handles numbers that are too large or too small …
- *Implementation:* Perform input validation on any numeric input by ensuring that it is within the expected range. Enforce that the input meets both the minimum and maximum requirements for the expected range.
- *Implementation:* Use the appropriate type for the desired action. For example, in C/C++, only use unsigned types for values that could never be negative, such as height, width, or other numbers related to quantity.
- *Implementation:* Examine compiler warnings closely and eliminate problems with potential security implications, such as signed / unsigned mismatch in memory operations, or use of uninitialized variables. Even if the weakness is rarely exploitable, a single failure may lead to the compromise of the entire system.

### CWE-682 detection
- *Manual Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session. Specifically, manual …
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-682 observed examples (real CVEs)
- CVE-2026-7270: Chain: calculation expression does not use parentheses to address operator precedence (CWE-783), causing an incorrect calculation (CWE-682) leading to a buffer overflow (CWE-787).
- CVE-2020-0022: Chain: mobile phone Bluetooth implementation does not include offset when calculating packet length (CWE-682), leading to out-of-bounds write (CWE-787)
- CVE-2017-8932: "carry propagation" bug in cryptography implementation on x86-64 architecture adds a carry bit from a previous unrelated operation.
- CVE-2010-1378: Chain: incorrect calculation (CWE-682) allows attackers to bypass certificate checks (CWE-295)
- CVE-2004-1363: substitution overflow: buffer overflow using environment variables that are expanded after the length check is performed

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-697: Incorrect Comparison

- **ID:** CWE-697
- **Abstraction:** Pillar
- **Look for in code:** `incorrect comparison`

### CWE-697 description
The product compares two entities in a security-relevant context, but the comparison is incorrect.

### CWE-697 consequences
- **Other:** Varies by Context. When the comparison is incorrect, it may lead to resultant weaknesses.

### CWE-697 example 1 (Java)
Consider an application in which Truck objects are defined to be the same if they have the same make, the same model, and were manufactured in the same year.

Vulnerable:
```java
public class Truck {
    private String make;
    private String model;
    private int year;
    public boolean equals(Object o) {
        if (o == null) return false;
        if (o == this) return true;
        if (!(o instanceof Truck)) return false;
        Truck t = (Truck) o;
        return (this.make.equals(t.getMake()) && this.model.equals(t.getModel()));
}
}
```

Here, the equals() method only checks the make and model of the Truck objects, but the year of manufacture is not included.

### CWE-697 example 2 (C)
This example defines a fixed username and password. The AuthenticateUser() function is intended to accept a username and a password from an untrusted user, and check to ensure that it matches the username and password. If the username and password match, AuthenticateUser() is intended to indicate that authentication succeeded.

Vulnerable:
```c
/* Ignore CWE-259 (hard-coded password) and CWE-309 (use of password system for authentication) for this example. */
char *username = "admin";
char *pass = "password";
int AuthenticateUser(char *inUser, char *inPass) {
    if (strncmp(username, inUser, strlen(inUser))) {
        logEvent("Auth failure of username using strlen of inUser");
        return(AUTH_FAIL);
}
    if (! strncmp(pass, inPass, strlen(inPass))) {
        logEvent("Auth success of password using strlen of inUser");
        return(AUTH_SUCCESS);
}
    else {
        logEvent("Auth fail of password using sizeof");
        return(AUTH_FAIL);
}
}
int main (int argc, char **argv) {
                         int authResult;
    if (argc < 3) {
        ExitError("Usage: Provide a username and password");
}
... (truncated)
```

In AuthenticateUser(), the strncmp() call uses the string length of an attacker-provided inPass parameter in order to determine how many characters to check in the password. So, if the attacker only provides a password of length 1, the check will only examine the first byte of the application's password before determining success. As a result, this partial comparison leads to improper authentication (CWE-287).

### CWE-697 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-697 observed examples (real CVEs)
- CVE-2021-3116: Chain: Python-based HTTP Proxy server uses the wrong boolean operators (CWE-480) causing an incorrect comparison (CWE-697) that identifies an authN failure if all three conditions are met instead of …
- CVE-2020-15811: Chain: Proxy uses a substring search instead of parsing the Transfer-Encoding header (CWE-697), allowing request splitting (CWE-113) and cache poisoning
- CVE-2016-10003: Proxy performs incorrect comparison of request headers, leading to infoleak

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
