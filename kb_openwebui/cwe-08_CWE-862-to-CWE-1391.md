# CWE weakness cards CWE-862 to CWE-1391


## CWE-862: Missing Authorization

- **ID:** CWE-862
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go
- **Also known as:** AuthZ
- **Look for in code:** `missing authorization check`, `no permission check`, `is_admin missing`
- **Related:** ChildOf CWE-285 (Improper Authorization)

### CWE-862 description
The product does not perform an authorization check when an actor attempts to access a resource or perform an action.

### CWE-862 consequences
- **Confidentiality:** Read Application Data; Read Files or Directories. An attacker could read sensitive data, either by reading the data directly from a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to read the …
- **Integrity:** Modify Application Data; Modify Files or Directories. An attacker could modify sensitive data, either by writing the data directly to a data store that is not restricted, or by accessing insufficiently-protected, privileged functionality to write the …
- **Access Control:** Gain Privileges or Assume Identity; Bypass Protection Mechanism. An attacker could gain privileges by modifying or reading critical data directly, or by accessing privileged functionality.
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory); DoS: Resource Consumption (Other). An attacker could gain unauthorized access to resources on the system and excessively consume those resources, leading to a denial of service.

### CWE-862 example 1 (PHP)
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

### CWE-862 example 2 (Perl)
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

### CWE-862 mitigations
- *Architecture and Design:* Divide the product into anonymous, normal, privileged, and administrative areas. Reduce the attack surface by carefully mapping roles with data and functionality. Use role-based access control (RBAC) [REF-229] to enforce the roles at the appropriate boundaries. Note that this approach may not protect against horizontal authorization, i.e., it will …
- *Architecture and Design:* Ensure that access control checks are performed related to the business logic. These checks may be different than the access control checks that are applied to more generic resources such as files, connections, processes, memory, and database records. For example, a database may restrict access for medical records to a specific database user, but …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. For example, consider using authorization frameworks such as the JAAS Authorization Framework [REF-233] and the OWASP ESAPI Access Control feature [REF-45].
- *Architecture and Design:* For web applications, make sure that the access control mechanism is enforced correctly at the server side on every page. Users should not be able to access any unauthorized functionality or information by simply requesting direct access to that page. One way to do this is to ensure that all pages containing sensitive information are not cached, …

### CWE-862 detection
- *Automated Static Analysis:* Automated static analysis is useful for detecting commonly-used idioms for authorization. A tool may be able to analyze related configuration files, such as .htaccess in Apache web servers, or detect the usage of commonly-used authorization …
- *Automated Dynamic Analysis:* Automated dynamic analysis may find many or all possible interfaces that do not require authorization, but manual analysis is required to determine if the lack of authorization violates business logic.

### CWE-862 observed examples (real CVEs)
- CVE-2026-32228: workflow management product does not check authorization for running a workflow, allowing UI and API users to trigger workflow objects for which they have no access
- CVE-2024-6845: chatbot Wordpress plugin does not perform authorization on a REST endpoint, allowing retrieval of an API key
- CVE-2025-2224: AI-enabled WordPress plugin has a missing capability check for a particular function, allowing changing public status of posts
- CVE-2022-24730: Go-based continuous deployment product does not check that a user has certain privileges to update or create an app, allowing adversaries to read sensitive repository information
- CVE-2009-3168: Web application does not restrict access to admin scripts, allowing authenticated users to reset administrative passwords.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-863: Incorrect Authorization

- **ID:** CWE-863
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go
- **Also known as:** AuthZ
- **Look for in code:** `incorrect authorization`, `role check wrong`, `client-side role`
- **Related:** ChildOf CWE-285 (Improper Authorization)

### CWE-863 description
The product performs an authorization check when an actor attempts to access a resource or perform an action, but it does not correctly perform the check.

### CWE-863 consequences
- **Confidentiality:** Read Application Data; Read Files or Directories. An attacker could bypass intended access restrictions to read sensitive data, either by reading the data directly from a data store that is not correctly restricted, or by accessing …
- **Integrity:** Modify Application Data; Modify Files or Directories. An attacker could bypass intended access restrictions to modify sensitive data, either by writing the data directly to a data store that is not correctly restricted, or by accessing …
- **Access Control:** Gain Privileges or Assume Identity; Bypass Protection Mechanism. An attacker could bypass intended access restrictions to gain privileges by modifying or reading critical data directly, or by accessing privileged functionality.
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands. An attacker could use elevated privileges to execute unauthorized commands or code.

### CWE-863 example 1 (PHP)
The following code could be for a medical records application. It displays a record to already authenticated users, confirming the user's authorization using a value stored in a cookie.

Vulnerable:
```php
$role = $_COOKIES['role'];
if (!$role) {
    $role = getRole('user');
    if ($role) {
        // save the cookie to send out in future responses
        setcookie("role", $role, time()+60*60*2);
}
    else{
        ShowLoginScreen();
        die("\n");
}
}
if ($role == 'Reader') {
    DisplayMedicalHistory($_POST['patient_ID']);
}
else{
    die("You are not Authorized to view this record\n");
}
```

The programmer expects that the cookie will only be set when getRole() succeeds. The programmer even diligently specifies a 2-hour expiration for the cookie. However, the attacker can easily set the "role" cookie to the value "Reader". As a result, the $role variable is "Reader", and getRole() is never invoked. The attacker has bypassed the …

### CWE-863 mitigations
- *Architecture and Design:* Divide the product into anonymous, normal, privileged, and administrative areas. Reduce the attack surface by carefully mapping roles with data and functionality. Use role-based access control (RBAC) [REF-229] to enforce the roles at the appropriate boundaries. Note that this approach may not protect against horizontal authorization, i.e., it will …
- *Architecture and Design:* Ensure that access control checks are performed related to the business logic. These checks may be different than the access control checks that are applied to more generic resources such as files, connections, processes, memory, and database records. For example, a database may restrict access for medical records to a specific database user, but …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. For example, consider using authorization frameworks such as the JAAS Authorization Framework [REF-233] and the OWASP ESAPI Access Control feature [REF-45].
- *Architecture and Design:* For web applications, make sure that the access control mechanism is enforced correctly at the server side on every page. Users should not be able to access any unauthorized functionality or information by simply requesting direct access to that page. One way to do this is to ensure that all pages containing sensitive information are not cached, …

### CWE-863 detection
- *Automated Static Analysis:* Automated static analysis is useful for detecting commonly-used idioms for authorization. A tool may be able to analyze related configuration files, such as .htaccess in Apache web servers, or detect the usage of commonly-used authorization …
- *Automated Dynamic Analysis:* Automated dynamic analysis may not be able to find interfaces that are protected by authorization checks, even if those checks contain weaknesses.

### CWE-863 observed examples (real CVEs)
- CVE-2025-24839: collaboration platform allows attacker to access an AI bot by using a plugin to set a critical property
- CVE-2025-32796: LLM application development platform allows non-admin users to enable or disable apps using certain API endpoints
- CVE-2021-39155: Chain: A microservice integration and management platform compares the hostname in the HTTP Host header in a case-sensitive way (CWE-178, CWE-1289), allowing bypass of the authorization policy …
- CVE-2019-15900: Chain: sscanf() call is used to check if a username and group exists, but the return value of sscanf() call is not checked (CWE-252), causing an uninitialized variable to be checked (CWE-457), …
- CVE-2009-2213: Gateway uses default "Allow" configuration for its authorization settings.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-908: Use of Uninitialized Resource

- **ID:** CWE-908
- **Abstraction:** Base
- **Languages:** C
- **Look for in code:** `uninitialized memory`, `malloc without memset`, `struct padding leak`
- **Related:** ChildOf CWE-665 (Improper Initialization)

### CWE-908 description
The product uses or accesses a resource that has not been initialized.

### CWE-908 consequences
- **Confidentiality:** Read Memory; Read Application Data. When reusing a resource such as memory or a program variable, the original contents may not have been cleared before it is sent to an untrusted party.
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Instability. The uninitialized resource may contain values that cause program flow to change in ways that the programmer did not intend, possibly leading to a crash.
- **Other:** Unexpected State; Varies by Context. The consequences vary depending on the type of resource and how it is used within the product.

### CWE-908 example 1 (Java)
Here, a boolean initialized field is consulted to ensure that initialization tasks are only completed once. However, the field is mistakenly set to true during static initialization, so the initialization code is never reached.

Vulnerable:
```java
private boolean initialized = true;
public void someMethod() {
    if (!initialized) {
        // perform initialization tasks
        ...
        initialized = true;
}
```

### CWE-908 example 2 (Perl)
The following code intends to limit certain operations to the administrator only.

Vulnerable:
```perl
$username = GetCurrentUser();
$state = GetStateData($username);
if (defined($state)) {
    $uid = ExtractUserID($state);
}
# do stuff
if ($uid == 0) {
    DoAdminThings();
}
```

If the application is unable to extract the state information - say, due to a database timeout - then the $uid variable will not be explicitly set by the programmer. This will cause $uid to be regarded as equivalent to "0" in the conditional, allowing the original user to perform administrator actions. Even if the attacker cannot directly …

### CWE-908 mitigations
- *Implementation:* Explicitly initialize the resource before use. If this is performed through an API function or standard procedure, follow all required steps.
- *Implementation:* Pay close attention to complex conditionals that affect initialization, since some branches might not perform the initialization.
- *Implementation:* Avoid race conditions (CWE-362) during initialization routines.
- *Build and Compilation:* Run or compile the product with settings that generate warnings about uninitialized variables or data.

### CWE-908 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-908 observed examples (real CVEs)
- CVE-2019-9805: Chain: Creation of the packet client occurs before initialization is complete (CWE-696) resulting in a read from uninitialized memory (CWE-908), causing memory corruption.
- CVE-2008-4197: Use of uninitialized memory may allow code execution.
- CVE-2008-2934: Free of an uninitialized pointer leads to crash and possible code execution.
- CVE-2008-0063: Product does not clear memory contents when generating an error message, leading to information leak.
- CVE-2008-0062: Lack of initialization triggers NULL pointer dereference or double-free.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes

- **ID:** CWE-915
- **Abstraction:** Base
- **Languages:** ASP.NET, Java, JavaScript, PHP, Python, Ruby
- **Also known as:** Mass Assignment, AutoBinding, PHP Object Injection
- **Look for in code:** `Object.assign(user, req.body)`, `mass assignment`, `setattr(obj, key, value)`, `**request.json`, `@ModelAttribute`, `BeanUtils.populate`, `$model->fill($_POST)`
- **Related:** ChildOf CWE-913 (Improper Control of Dynamically-Managed Code Resources); PeerOf CWE-502 (Deserialization of Untrusted Data)

### CWE-915 description
The product receives input from an upstream component that specifies multiple attributes, properties, or fields that are to be initialized or updated in an object, but it does not properly control which attributes can be modified.

### CWE-915 consequences
- **Integrity:** Modify Application Data. An attacker could modify sensitive data or program variables.
- **Integrity:** Execute Unauthorized Code or Commands
- **Other/Integrity:** Varies by Context; Alter Execution Logic

### CWE-915 example 1 (JavaScript)
This function sets object attributes based on a dot-separated path.

Vulnerable:
```javascript
function setValueByPath (object, path, value) {
     const pathArray = path.split(".");
     const attributeToSet = pathArray.pop();
     let objectToModify = object;
     for (const attr of pathArray) {
        if (typeof objectToModify[attr] !== 'object') {
            objectToModify[attr] = {};
             }
         objectToModify = objectToModify[attr];
         }
     objectToModify[attributeToSet] = value;
     return object;
     }
```
Vulnerable:
```javascript
 setValueByPath({}, "__proto__.isAdmin", true)
 setValueByPath({}, "constructor.prototype.isAdmin", true)
```
Fixed:
```javascript
 function setValueByPath (object, path, value) {
       const pathArray = path.split(".");
       const attributeToSet = pathArray.pop();
       let objectToModify = object;
       for (const attr of pathArray) {
        // Ignore attributes which resolve to object prototype
             if (attr === "__proto__" || attr === "constructor" || attr === "prototype") {
                   continue;
                   }
     if (typeof objectToModify[attr] !== "object") {
                   objectToModify[attr] = {};
                   }
     objectToModify = objectToModify[attr];
             }
   objectToModify[attributeToSet] = value;
       return object;
       }
```

This function does not check if the attribute resolves to the object prototype. These codes can be used to add "isAdmin: true" to the object prototype. By using a denylist of dangerous attributes, this weakness can be eliminated.

### CWE-915 mitigations
- *Implementation:* If available, use features of the language or framework that allow specification of allowlists of attributes or fields that are allowed to be modified. If possible, prefer allowlists over denylists. For applications written with Ruby on Rails, use the attr_accessible (allowlist) or attr_protected (denylist) macros in each class that may be used in …
- *Implementation:* For any externally-influenced input, check the input against an allowlist of internal object attributes or fields that are allowed to be modified.
- *Implementation/Architecture and Design:* Refactor the code so that object attributes or fields do not need to be dynamically identified, and only expose getter/setter functionality for the intended attributes.
- *Architecture and Design/Implementation:* If available, use the signing/sealing features of the programming language to assure that deserialized data has not been tainted. For example, a hash-based message authentication code (HMAC) could be used to ensure that data has not been modified.

### CWE-915 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-915 observed examples (real CVEs)
- CVE-2024-3283: Application for using LLMs allows modification of a sensitive variable using mass assignment.
- CVE-2012-2054: Mass assignment allows modification of arbitrary attributes using modified URL.
- CVE-2012-2055: Source version control product allows modification of trusted key using mass assignment.
- CVE-2008-7310: Attackers can bypass payment step in e-commerce product.
- CVE-2013-1465: Use of PHP unserialize function on untrusted input allows attacker to modify application configuration.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-916: Use of Password Hash With Insufficient Computational Effort

- **ID:** CWE-916
- **Abstraction:** Base
- **Look for in code:** `fast hash for password`, `sha256(password)`, `no salt`
- **Related:** ChildOf CWE-328 (Use of Weak Hash)

### CWE-916 description
The product generates a hash for a password, but it uses a scheme that does not provide a sufficient level of computational effort that would make password cracking attacks infeasible or expensive.

Many password storage mechanisms compute a hash and store the hash, instead of storing the original password in plaintext. In this design, authentication involves accepting an incoming password, computing its hash, and comparing it to the stored hash. Many hash algorithms are designed to execute quickly with minimal overhead, even cryptographic hashes. However, this efficiency is a problem for password storage, because it can reduce an attacker's workload for brute-force password cracking. If an attacker can obtain the hashes through some other method (such as SQL injection on a database that stores hashes), then the attacker can store the hashes offline and use various techniques to crack …

### CWE-916 consequences
- **Access Control:** Bypass Protection Mechanism; Gain Privileges or Assume Identity. If an attacker can gain access to the hashes, then the lack of sufficient computational effort will make it easier to conduct brute force attacks using techniques such as rainbow tables, or …

### CWE-916 example 1 (Python)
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

### CWE-916 mitigations
- *Implementation/Architecture and Design:* When using industry-approved techniques, use them correctly. Don't cut corners by skipping resource-intensive steps (CWE-325). These steps are often essential for preventing common attacks.
- *Architecture and Design:* Use an adaptive hash function that can be configured to change the amount of computational effort needed to compute the hash, such as the number of iterations ("stretching") or the amount of memory required. Some hash functions perform salting automatically. These functions can significantly increase the overhead for a brute force attack compared …

### CWE-916 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- Binary Weakness Analysis - including …
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-916 observed examples (real CVEs)
- CVE-2008-1526: Router does not use a salt with a hash, making it easier to crack passwords.
- CVE-2006-1058: Router does not use a salt with a hash, making it easier to crack passwords.
- CVE-2008-4905: Blogging software uses a hard-coded salt when calculating a password hash.
- CVE-2002-1657: Database server uses the username for a salt when encrypting passwords, simplifying brute force attacks.
- CVE-2001-0967: Server uses a constant salt when encrypting passwords, simplifying brute force attacks.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-917: Improper Neutralization of Special Elements used in an Expression Language Statement (Expression Language Injection)

- **ID:** CWE-917
- **Abstraction:** Base
- **Languages:** Java
- **Also known as:** EL Injection, Expression Language Injection
- **Look for in code:** `SpEL`, `parseExpression(`, `OGNL`, `${...} expression language`, `lookup(`, `JNDI`
- **Related:** ChildOf CWE-77 (Improper Neutralization of Special Elements used in a Command); PeerOf CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine)

### CWE-917 description
The product constructs all or part of an expression language (EL) statement in a framework such as a Java Server Page (JSP) using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended EL statement before it is executed.

### CWE-917 consequences
- **Confidentiality:** Read Application Data. An attacker could insert an expression that references private data, which is then included in the output.
- **Integrity:** Execute Unauthorized Code or Commands. An attacker could execute arbitrary expressions.

### CWE-917 mitigations
- *Implementation:* If user-controlled data must be added to an expression interpreter, one or more of the following should be performed:
- Validate that the user input will not evaluate as an expression
- Encode the user input in a way that ensures it is not evaluated as an expression
- *Architecture and Design:* Avoid adding user-controlled data into an expression interpreter when possible.

### CWE-917 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-917 observed examples (real CVEs)
- CVE-2021-44228: Product does not neutralize ${xyz} style expressions, allowing remote code execution. (log4shell vulnerability in log4j)

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-918: Server-Side Request Forgery (SSRF)

- **ID:** CWE-918
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go, Java, JavaScript, PHP, Python
- **Also known as:** XSPA, SSRF
- **Look for in code:** `requests.get(url`, `urllib.request.urlopen(`, `httpx.get(`, `new URL(`, `openConnection(`, `RestTemplate.getForObject`, `HttpClient.send`, `file_get_contents($url`, `curl_exec`, `fetch(req.`, `axios.get(req.`, `http.get(url`, `http.Get(url`
- **Related:** ChildOf CWE-441 (Unintended Proxy or Intermediary)

### CWE-918 description
The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but it does not sufficiently ensure that the request is being sent to the expected destination.

### CWE-918 consequences
- **Confidentiality:** Read Application Data
- **Integrity:** Execute Unauthorized Code or Commands
- **Access Control:** Bypass Protection Mechanism. By providing URLs to unexpected hosts or ports, attackers can make it appear that the server is sending the request, possibly bypassing access controls such as firewalls that prevent the attackers …

### CWE-918 example 1 (PHP)
This code intends to receive a URL from a user, access the URL, and return the results to the user.

Vulnerable:
```php
$url = $_GET['url'];# User-controlled input
# Fetch the content of the provided URL
$response = file_get_contents($url);
echo $response;
```
Fixed:
```php
# Define allowed URLs (or domains)
$allowed_urls = [
    'https://example.com/data.json',
    'https://api.example.com/info',
];
# Get the user-provided URL
$url = $_GET['url'] ?? '';
# Validate against allowed URLs
if (!in_array($url, $allowed_urls)) {
    http_response_code(400);
    echo "Invalid or unauthorized URL.";
    exit;
}
# Fetch content safely
$response = @file_get_contents($url);
if ($response === false) {
    http_response_code(500);
    echo "Failed to fetch content.";
    exit;
}
echo htmlspecialchars($response);# Escape output for safety
```

The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions. This allows an attacker to request internal or restricted resources within the server's network, such as …

### CWE-918 mitigations
- *Implementation/Operation:* If there is a known list of applications, IP, hostname, and/or domains to which the product is allowed to communicate, then use allowlists to ensure that outgoing requests are restricted to these known entities. The allowlists could be in the application code or possibly enforced by firewalls or network segmentation [REF-1511].
- *Implementation/Operation:* If the product is expected to be able to connect to arbitrary IP addresses or domains, consider using a denylist that includes private network addresses, internal domain names, etc. The denylist could be in the application code or possibly enforced by firewalls or network segmentation [REF-1511].
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

### CWE-918 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-918 observed examples (real CVEs)
- CVE-2026-33626: SSRF in LLM toolkit accesses arbitrary URLs for images, as exploited in the wild in April 2026 to conduct port scanning [REF-1519]
- CVE-2024-3095: SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header
- CVE-2023-32786: Chain: LLM integration framework has prompt injection (CWE-1427) that allows an attacker to force the service to retrieve data from an arbitrary URL, essentially providing SSRF (CWE-918) and …
- CVE-2021-26855: Server Side Request Forgery (SSRF) in mail server, as exploited in the wild per CISA KEV.
- CVE-2021-21973: Server Side Request Forgery in cloud platform, as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains

- **ID:** CWE-942
- **Abstraction:** Variant
- **Look for in code:** `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Credentials: true`, `reflect Origin header`
- **Related:** ChildOf CWE-863 (Incorrect Authorization); ChildOf CWE-923 (Improper Restriction of Communication Channel to Intended Endpoints); ChildOf CWE-183 (Permissive List of Allowed Inputs); CanPrecede CWE-668 (Exposure of Resource to Wrong Sphere)

### CWE-942 description
The product uses a web-client protection mechanism such as a Content Security Policy (CSP) or cross-domain policy file, but the policy includes untrusted domains with which the web client is allowed to communicate.

### CWE-942 consequences
- **Confidentiality/Integrity/Availability/Access Control:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism; Read Application Data; Varies by Context. If a cross-domain policy file includes domains that should not be trusted, such as when using wildcards under a high-level domain, then the application could be attacked by these untrusted domains. …

### CWE-942 example 1 (XML)
These cross-domain policy files mean to allow Flash and Silverlight applications hosted on other domains to access its data:

Vulnerable:
```xml
<cross-domain-policy xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
xsi:noNamespaceSchemaLocation="http://www.adobe.com/xml/schemas/PolicyFile.xsd">
<allow-access-from domain="*.example.com"/>
<allow-access-from domain="*"/>
</cross-domain-policy>
```
Vulnerable:
```xml
<?xml version="1.0" encoding="utf-8"?>
<access-policy>
<cross-domain-access>
<policy>
<allow-from http-request-headers="SOAPAction">
<domain uri="*"/>
</allow-from>
<grant-to>
<resource path="/" include-subpaths="true"/>
</grant-to>
</policy>
</cross-domain-access>
</access-policy>
```

These entries are far too permissive, allowing any Flash or Silverlight application to send requests. A malicious application hosted on any other web site will be able to send requests on behalf of any user tricked into executing it.

### CWE-942 mitigations
- *Architecture and Design/Operation:* Define a restrictive Content Security Policy [REF-1486] or cross-domain policy file.
- *Architecture and Design/Operation:* Avoid using wildcards in the CSP / cross-domain policy file. Any domain matching the wildcard expression will be implicitly trusted, and can perform two-way interaction with the target server.
- *Architecture and Design/Operation:* For Flash, modify crossdomain.xml to use meta-policy options such as 'master-only' or 'none' to reduce the possibility of an attacker planting extraneous cross-domain policy files on a server.

### CWE-942 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-942 observed examples (real CVEs)
- CVE-2012-2292: Product has a Silverlight cross-domain policy that does not restrict access to another application, which allows remote attackers to bypass the Same Origin Policy.
- CVE-2014-2049: The default Flash Cross Domain policies in a product allow remote attackers to access user files.
- CVE-2007-6243: Chain: Adobe Flash Player does not sufficiently restrict the interpretation and usage of cross-domain policy files, which makes it easier for remote attackers to conduct cross-domain and cross-site …
- CVE-2008-4822: Chain: Adobe Flash Player and earlier does not properly interpret policy files, which allows remote attackers to bypass a non-root domain policy.
- CVE-2010-3636: Chain: Adobe Flash Player does not properly handle unspecified encodings during the parsing of a cross-domain policy file, which allows remote web servers to bypass intended access restrictions via …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-943: Improper Neutralization of Special Elements in Data Query Logic

- **ID:** CWE-943
- **Abstraction:** Class
- **Languages:** JavaScript, Python
- **Also known as:** NoSQL Injection, NoSQLi
- **Look for in code:** `find({ $where`, `collection.find(req.body)`, `$ne`, `$gt operator injection`, `find(request.json`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)

### CWE-943 description
The product generates a query intended to access or manipulate data in a data store such as a database, but it does not neutralize or incorrectly neutralizes special elements that can modify the intended logic of the query.

### CWE-943 consequences
- **Confidentiality/Integrity/Availability/Access Control:** Bypass Protection Mechanism; Read Application Data; Modify Application Data; Varies by Context. Depending on the capabilities of the query language, an attacker could inject additional logic into the query to:
- Modify the intended selection criteria, thus changing which data entities (e.g., …

### CWE-943 example 1 (C#)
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

### CWE-943 example 2 (Java)
The code below constructs an LDAP query using user input address data:

Vulnerable:
```java
context = new InitialDirContext(env);
String searchFilter = "StreetAddress=" + address;
NamingEnumeration answer = context.search(searchBase, searchFilter, searchCtls);
```

Because the code fails to neutralize the address string used to construct the query, an attacker can supply an address that includes additional LDAP queries.

### CWE-943 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-943 observed examples (real CVEs)
- CVE-2024-50672: NoSQL injection in product for building eLearning courses allows password resets using a query processed by the Mongoose find function
- CVE-2021-20736: NoSQL injection in team collaboration product
- CVE-2020-35666: NoSQL injection in a PaaS platform using a MongoDB operator
- CVE-2014-2503: Injection using Documentum Query Language (DQL)
- CVE-2014-2508: Injection using Documentum Query Language (DQL)

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag

- **ID:** CWE-1004
- **Abstraction:** Variant
- **Look for in code:** `httponly=False`, `Set-Cookie without HttpOnly`
- **Related:** ChildOf CWE-732 (Incorrect Permission Assignment for Critical Resource)

### CWE-1004 description
The product uses a cookie to store sensitive information, but the cookie is not marked with the HttpOnly flag.

### CWE-1004 consequences
- **Confidentiality:** Read Application Data. If the HttpOnly flag is not set, then sensitive information stored in the cookie may be exposed to unintended parties.
- **Integrity:** Gain Privileges or Assume Identity. If the cookie in question is an authentication cookie, then not setting the HttpOnly flag may allow an adversary to steal authentication data (e.g., a session ID) and assume the identity of the user.

### CWE-1004 example 1 (Java)
In this example, a cookie is used to store a session ID for a client's interaction with a website. The intention is that the cookie will be sent to the website with each request made by the client.

Vulnerable:
```java
String sessionID = generateSessionId();
Cookie c = new Cookie("session_id", sessionID);
response.addCookie(c);
```
Fixed:
```java
String sessionID = generateSessionId();
Cookie c = new Cookie("session_id", sessionID);
c.setHttpOnly(true);
response.addCookie(c);
```

The snippet of code below establishes a new cookie to hold the sessionID. When the client loads and executes this script, it makes a request to the attacker-controlled web site. The attacker can then log the request and steal the cookie.

### CWE-1004 mitigations
- *Implementation:* Leverage the HttpOnly flag when setting a sensitive cookie in a response.

### CWE-1004 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1004 observed examples (real CVEs)
- CVE-2024-47833: python library for ML and data science does not use the Secure flag (CWE-614) or HTTPOnly security attribute (CWE-1004) for session cookies.
- CVE-2022-24045: Web application for a room automation system has client-side Javascript that sets a sensitive cookie without the HTTPOnly security attribute, allowing the cookie to be accessed.
- CVE-2014-3852: CMS written in Python does not include the HTTPOnly flag in a Set-Cookie header, allowing remote attackers to obtain potentially sensitive information via script access to this cookie.
- CVE-2015-4138: Appliance for managing encrypted communications does not use HttpOnly flag.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1021: Improper Restriction of Rendered UI Layers or Frames

- **ID:** CWE-1021
- **Abstraction:** Base
- **Also known as:** Clickjacking, UI Redress Attack, Tapjacking
- **Look for in code:** `X-Frame-Options missing`, `frame-ancestors`
- **Related:** ChildOf CWE-441 (Unintended Proxy or Intermediary); ChildOf CWE-451 (User Interface (UI) Misrepresentation of Critical Information)

### CWE-1021 description
The web application does not restrict or incorrectly restricts frame objects or UI layers that belong to another application or domain.

### CWE-1021 consequences
- **Access Control:** Gain Privileges or Assume Identity; Bypass Protection Mechanism; Read Application Data; Modify Application Data. An attacker can trick a user into performing actions that are masked and hidden from the user's view. The impact varies widely, depending on the functionality of the underlying application. For …

### CWE-1021 mitigations
- *Implementation:* Use the "frame-ancestors" directive in the Content Security Policy, which is intended to define restrictions when it comes to allowing embedded content [REF-1544].
- *Implementation:* The use of X-Frame-Options (now partially obsolete as of September 2026 [REF-1545]) allows developers of web content to restrict the usage of their application within the form of overlays, frames, or iFrames. The developer can indicate from which domains can frame the content. The concept of X-Frame-Options is well documented, but implementation …
- *Implementation:* Use a "frame-breaker" script in each page that should not be framed. This is very helpful for legacy browsers that do not support the X-Frame-Options security feature previously mentioned (which is now partially obsolete).
- *Implementation:* In addition to frames or iframes as previously mentioned, the web application is expected to place restrictions on whether it is allowed to be rendered within objects, embed, or applet elements.

### CWE-1021 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1021 observed examples (real CVEs)
- CVE-2017-7440: E-mail preview feature in a desktop application allows clickjacking attacks via a crafted e-mail message
- CVE-2017-5697: Hardware/firmware product has insufficient clickjacking protection in its web user interface
- CVE-2017-4015: Clickjacking in data-loss prevention product via HTTP response header.
- CVE-2016-2496: Tapjacking in permission dialog for mobile OS allows access of private storage using a partially-overlapping window.
- CVE-2015-1241: Tapjacking in web browser related to page navigation and touch/gesture events.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1188: Initialization of a Resource with an Insecure Default

- **ID:** CWE-1188
- **Abstraction:** Base
- **Look for in code:** `insecure default`, `default password`
- **Related:** ChildOf CWE-1419 (Incorrect Initialization of Resource); ChildOf CWE-344 (Use of Invariant Value in Dynamically Changing Context)

### CWE-1188 description
The product initializes or sets a resource with a default that is intended to be changed by the product's installer, administrator, or maintainer, but the default is not secure.

### CWE-1188 consequences
- **Other:** Varies by Context. The impact of insecure defaults varies widely depending on the functionality that the product controls.

### CWE-1188 example 1 (PHP)
This code attempts to login a user using credentials from a POST request:

Vulnerable:
```php
// $user and $pass automatically set from POST request
if (login_user($user,$pass)) {
    $authorized = true;
}
...
if ($authorized) {
    generatePage();
}
```
Fixed:
```php
$user = $_POST['user'];
$pass = $_POST['pass'];
$authorized = false;
if (login_user($user,$pass)) {
    $authorized = true;
}
...
```

Because the $authorized variable is never initialized, PHP will automatically set $authorized to any value included in the POST request if register_globals is enabled. An attacker can send a POST request with an unexpected third value 'authorized' set to 'true' and gain authorized status without supplying valid credentials. This code avoids the issue by initializing the $authorized variable to false and explicitly retrieving the login credentials from the $_POST variable. Regardless, register_globals should never be enabled and is disabled by default in current versions of PHP.

### CWE-1188 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1188 observed examples (real CVEs)
- CVE-2022-36349: insecure default variable initialization in BIOS firmware for a hardware board allows DoS
- CVE-2022-42467: A generic database browser interface has a default mode that exposes a web server to the network, allowing queries to the database.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1236: Improper Neutralization of Formula Elements in a CSV File

- **ID:** CWE-1236
- **Abstraction:** Base
- **Also known as:** CSV Injection, Formula Injection, Excel Macro Injection
- **Look for in code:** `CSV formula injection`, `=cmd`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)

### CWE-1236 description
The product saves user-provided information into a Comma-Separated Value (CSV) file, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as a command when the file is opened by a spreadsheet product.

### CWE-1236 consequences
- **Confidentiality:** Read Application Data; Execute Unauthorized Code or Commands. Attackers can populate data fields which, when saved to a CSV file, may attempt information exfiltration or other malicious activity when automatically executed by the spreadsheet software. Note that …

### CWE-1236 example 1 (Other)
Hyperlinks or other commands can be executed when a cell begins with the formula identifier, '='

Fixed:
```
HYPERLINK(link_location, [friendly_name])
```

Stripping the leading equals sign, or simply not executing formulas from untrusted sources, impedes malicious activity.

### CWE-1236 mitigations
- *Implementation:* When generating CSV output, ensure that formula-sensitive metacharacters are effectively escaped or removed from all data before storage in the resultant CSV. Risky characters include '=' (equal), '+' (plus), '-' (minus), and '@' (at).
- *Implementation:* If a field starts with a formula character, prepend it with a ' (single apostrophe), which prevents Excel from executing the formula.
- *Architecture and Design:* Certain implementations of spreadsheet software might disallow formulas from executing if the file is untrusted, or if the file is not authored by the current user.

### CWE-1236 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1236 observed examples (real CVEs)
- CVE-2019-12134: Low privileged user can trigger CSV injection through a contact form field value
- CVE-2019-4521: Cloud management product allows arbitrary command execution via CSV injection
- CVE-2019-17661: CSV injection in content management system via formula code in a first or last name

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1284: Improper Validation of Specified Quantity in Input

- **ID:** CWE-1284
- **Abstraction:** Base
- **Look for in code:** `quantity not validated`, `negative quantity`
- **Related:** ChildOf CWE-20 (Improper Input Validation); CanPrecede CWE-789 (Memory Allocation with Excessive Size Value)

### CWE-1284 description
The product receives input that is expected to specify a quantity (such as size or length), but it does not validate or incorrectly validates that the quantity has the required properties.

### CWE-1284 consequences
- **Other/Integrity/Availability:** Varies by Context; DoS: Resource Consumption (CPU); Modify Memory; Read Memory. When the quantity is not properly validated, then attackers can specify malicious quantities to cause excessive resource allocation, trigger unexpected failures, enable buffer overflows, etc.

### CWE-1284 example 1 (Java)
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

### CWE-1284 example 2 (C)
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

### CWE-1284 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

### CWE-1284 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1284 observed examples (real CVEs)
- CVE-2025-4037: ATM simulator does not check for negative values with deposits or withdrawals, allowing attackers to increase their balance
- CVE-2025-46687: Chain: Javascript engine code does not perform a length check (CWE-1284) leading to integer overflow (CWE-190) causing allocation of smaller buffer than expected (CWE-131) resulting in a heap-based …
- CVE-2019-19911: Chain: Python library does not limit the resources used to process images that specify a very large number of bands (CWE-1284), leading to excessive memory consumption (CWE-789) or an integer …
- CVE-2008-1440: lack of validation of length field leads to infinite loop
- CVE-2008-2374: lack of validation of string length fields allows memory consumption or buffer over-read

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1286: Improper Validation of Syntactic Correctness of Input

- **ID:** CWE-1286
- **Abstraction:** Base
- **Look for in code:** `syntactic validation missing`
- **Related:** ChildOf CWE-20 (Improper Input Validation)

### CWE-1286 description
The product receives input that is expected to be well-formed - i.e., to comply with a certain syntax - but it does not validate or incorrectly validates that the input complies with the syntax.

### CWE-1286 consequences
- **Other:** Varies by Context. When untrusted input is not properly validated for the expected syntax, attackers could cause parsing failures, trigger unexpected errors, or expose latent vulnerabilities that might not be directly …

### CWE-1286 example 1 (Java)
The following code loads and parses an XML file.

Vulnerable:
```java
// Read DOM
try {
    ...
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setValidating( false );
    ....
    c_dom = factory.newDocumentBuilder().parse( xmlFile );
} catch(Exception ex) {
    ...
}
```

The XML file is loaded without validating it against a known XML Schema or DTD.

### CWE-1286 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

### CWE-1286 observed examples (real CVEs)
- CVE-2016-4029: Chain: incorrect validation of intended decimal-based IP address format (CWE-1286) enables parsing of octal or hexadecimal formats (CWE-1389), allowing bypass of an SSRF protection mechanism …
- CVE-2007-5893: HTTP request with missing protocol version number leads to crash

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1287: Improper Validation of Specified Type of Input

- **ID:** CWE-1287
- **Abstraction:** Base
- **Look for in code:** `type confusion in request`, `array instead of string`
- **Related:** ChildOf CWE-20 (Improper Input Validation); PeerOf CWE-843 (Access of Resource Using Incompatible Type)

### CWE-1287 description
The product receives input that is expected to be of a certain type, but it does not validate or incorrectly validates that the input is actually of the expected type.

### CWE-1287 consequences
- **Other:** Varies by Context. When input does not comply with the expected type, attackers could trigger unexpected errors, cause incorrect actions to take place, or exploit latent vulnerabilities that would not be possible if …

### CWE-1287 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

### CWE-1287 observed examples (real CVEs)
- CVE-2024-37032: Large language model (LLM) management tool does not validate the format of a digest value (CWE-1287) from a private, untrusted model registry, enabling relative path traversal (CWE-23), a.k.a. …
- CVE-2008-2223: SQL injection through an ID that was supposed to be numeric.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1321: Improperly Controlled Modification of Object Prototype Attributes (Prototype Pollution)

- **ID:** CWE-1321
- **Abstraction:** Variant
- **Languages:** JavaScript
- **Also known as:** Prototype Pollution
- **Look for in code:** `__proto__`, `constructor.prototype`, `merge(`, `deepMerge`, `extend(`, `set(obj, path`, `lodash.merge`, `Object.assign recursive`, `for (key in source)`
- **Related:** ChildOf CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes); CanPrecede CWE-471 (Modification of Assumed-Immutable Data (MAID))

### CWE-1321 description
The product receives input from an upstream component that specifies attributes that are to be initialized or updated in an object, but it does not properly control modifications of attributes of the object prototype.

### CWE-1321 consequences
- **Confidentiality/Integrity/Availability:** Read Application Data; Modify Application Data. This weakness is usually exploited by using a special attribute of objects called proto, constructor, or prototype. Such attributes give access to the object prototype. An attacker can inject …
- **Availability:** DoS: Crash, Exit, or Restart. An attacker can override existing attributes with ones that have incompatible type, which may lead to a crash.

### CWE-1321 example 1 (JavaScript)
This function sets object attributes based on a dot-separated path.

Vulnerable:
```javascript
function setValueByPath (object, path, value) {
        const pathArray = path.split(".");
        const attributeToSet = pathArray.pop();
        let objectToModify = object;
        for (const attr of pathArray) {
        if (typeof objectToModify[attr] !== 'object') {
            objectToModify[attr] = {};
                    }
                objectToModify = objectToModify[attr];
            }
        objectToModify[attributeToSet] = value;
        return object;
    }
```
Vulnerable:
```javascript
  setValueByPath({}, "__proto__.isAdmin", true)
  setValueByPath({}, "constructor.prototype.isAdmin", true)
```
Fixed:
```javascript
function setValueByPath (object, path, value) {
        const pathArray = path.split(".");
        const attributeToSet = pathArray.pop();
        let objectToModify = object;
        for (const attr of pathArray) {
        // Ignore attributes which resolve to object prototype
                if (attr === "__proto__" || attr === "constructor" || attr === "prototype") {
                        continue;
                    }
        if (typeof objectToModify[attr] !== "object") {
                        objectToModify[attr] = {};
                    }
        objectToModify = objectToModify[attr];
            }
    objectToModify[attributeToSet] = value;
        return object;
    }
```

This function does not check if the attribute resolves to the object prototype. These codes can be used to add "isAdmin: true" to the object prototype. By using a denylist of dangerous attributes, this weakness can be eliminated.

### CWE-1321 mitigations
- *Implementation:* By freezing the object prototype first (for example, Object.freeze(Object.prototype)), modification of the prototype becomes impossible.
- *Implementation:* When handling untrusted objects, validating using a schema can be used.
- *Implementation:* By using an object without prototypes (via Object.create(null) ), adding object prototype attributes by accessing the prototype via the special attributes becomes impossible, mitigating this weakness.
- *Implementation:* Map can be used instead of objects in most cases. If Map methods are used instead of object attributes, it is not possible to access the object prototype or modify it.

### CWE-1321 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1321 observed examples (real CVEs)
- CVE-2018-3721: Prototype pollution by merging objects.
- CVE-2019-10744: Prototype pollution by setting default values to object attributes recursively.
- CVE-2019-11358: Prototype pollution by merging objects recursively.
- CVE-2020-8203: Prototype pollution by setting object attributes based on dot-separated path.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1333: Inefficient Regular Expression Complexity

- **ID:** CWE-1333
- **Abstraction:** Base
- **Languages:** Go
- **Also known as:** ReDoS, Regular Expression Denial of Service, Catastrophic backtracking
- **Look for in code:** `(a+)+`, `(.*)*`, `nested quantifier`, `new RegExp(user input)`, `re.compile(user`
- **Related:** ChildOf CWE-407 (Inefficient Algorithmic Complexity)

### CWE-1333 description
The product uses a regular expression with a worst-case computational complexity that is inefficient and possibly exponential.

### CWE-1333 consequences
- **Availability:** DoS: Resource Consumption (CPU). Attackers can create crafted inputs that intentionally cause the regular expression to use excessive backtracking in a way that causes the CPU consumption to spike.

### CWE-1333 example 1 (JavaScript)
This example attempts to check if an input string is a "sentence" [REF-1164].

Vulnerable:
```javascript
                        var test_string = "Bad characters: $@#";
                        var bad_pattern  = /^(\w+\s?)*$/i;
                        var result = test_string.search(bad_pattern);
```
Fixed:
```javascript
                        var test_string = "Bad characters: $@#";
                        var good_pattern  = /^((?=(\w+))\2\s?)*$/i;
                        var result = test_string.search(good_pattern);
```

The regular expression has a vulnerable backtracking clause inside (\w+\s?)*$ which can be triggered to cause a Denial of Service by processing particular phrases. To fix the backtracking problem, backtracking is removed with the ?= portion of the expression which changes it to a lookahead and the \2 which prevents the backtracking. The modified … Note that [REF-1164] has a more thorough (and lengthy) explanation of everything going on within the RegEx.

### CWE-1333 example 2 (Perl)
This example attempts to check if an input string is a "sentence" and is modified for Perl [REF-1164].

Vulnerable:
```perl
                        my $test_string = "Bad characters: \$\@\#";
                        my $bdrslt = $test_string;
                        $bdrslt =~ /^(\w+\s?)*$/i;
```
Fixed:
```perl
                        my $test_string = "Bad characters: \$\@\#";
                        my $gdrslt = $test_string;
                         $gdrslt =~ /^((?=(\w+))\2\s?)*$/i;
```

The regular expression has a vulnerable backtracking clause inside (\w+\s?)*$ which can be triggered to cause a Denial of Service by processing particular phrases. To fix the backtracking problem, backtracking is removed with the ?= portion of the expression which changes it to a lookahead and the \2 which prevents the backtracking. The modified … Note that [REF-1164] has a more thorough (and lengthy) explanation of everything going on within the RegEx.

### CWE-1333 mitigations
- *Implementation:* Do not use regular expressions with untrusted input. If regular expressions must be used, avoid using backtracking in the expression.
- *Implementation:* Limit the length of the input that the regular expression will process.
- *Architecture and Design:* Use regular expressions that do not support backtracking, e.g. by removing nested quantifiers.

### CWE-1333 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1333 observed examples (real CVEs)
- CVE-2020-5243: server allows ReDOS with crafted User-Agent strings, due to overlapping capture groups that cause excessive backtracking.
- CVE-2021-21317: npm package for user-agent parser prone to ReDoS due to overlapping capture groups
- CVE-2019-16215: Markdown parser uses inefficient regex when processing a message, allowing users to cause CPU consumption and delay preventing processing of other messages.
- CVE-2019-6785: Long string in a version control product allows DoS due to an inefficient regex.
- CVE-2019-12041: Javascript code allows ReDoS via a long string due to excessive backtracking.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1335: Incorrect Bitwise Shift of Integer

- **ID:** CWE-1335
- **Abstraction:** Base
- **Languages:** C, C#, C++, Java, JavaScript, Python
- **Look for in code:** `<<`, `shift by negative`, `shift >= width`
- **Related:** ChildOf CWE-682 (Incorrect Calculation)

### CWE-1335 description
An integer value is specified to be shifted by a negative amount or an amount greater than or equal to the number of bits contained in the value.

Specifying a value to be shifted by a negative amount is undefined in various languages. Various computer architectures implement this action in different ways. The compilers and interpreters when generating code to accomplish a shift generally do not do a check for this issue. Specifying an over-shift - a shift greater than or equal to the number of bits contained in a value to be shifted - produces a result that varies by architecture and compiler. In some languages, this action is undefined.

### CWE-1335 consequences
- **Integrity:** DoS: Crash, Exit, or Restart
- **Other:** Undefined Behavior; Unexpected State; Alter Execution Logic

### CWE-1335 example 1 (C)
A negative shift amount for an x86 or x86_64 shift instruction will produce the number of bits to be shifted by taking a 2's-complement of the shift amount and effectively masking that amount to the lowest 6 bits for a 64 bit shift instruction.

Vulnerable:
```c
unsigned int r = 1 << -5;
```
Vulnerable:
```c
  int choose_bit(int reg_bit, int bit_number_from_elsewhere)
  {
        if (NEED_TO_SHIFT)
        {
              reg_bit -= bit_number_from_elsewhere;
    }
        return reg_bit;
  }
  unsigned int handle_io_register(unsigned int *r)
  {
        unsigned int the_bit = 1 << choose_bit(5, 10);
        *r |= the_bit;
        return the_bit;
  }
```
Fixed:
```c
  int choose_bit(int reg_bit, int bit_number_from_elsewhere)
  {
        if (NEED_TO_SHIFT)
        {
              reg_bit -= bit_number_from_elsewhere;
    }
        return reg_bit;
  }
  unsigned int handle_io_register(unsigned int *r)
  {
        int the_bit_number = choose_bit(5, 10);
        if ((the_bit_number > 0) && (the_bit_number < 63))
        {
              unsigned int the_bit = 1 << the_bit_number;
              *r |= the_bit;
    }
        return the_bit;
  }
```

The example above ends up with a shift amount of -5. The hexadecimal value is FFFFFFFFFFFFFFFD which, when bits above the 6th bit are masked off, the shift amount becomes a binary shift value of 111101 which is 61 decimal. A shift of 61 produces a very different result than -5. The previous example is a very simple version of the following code … Note that the good example not only checks for negative shifts and disallows them, but it also checks for over-shifts. No bit operation is done if the shift is out of bounds. Depending on the program, perhaps an error message should be logged.

### CWE-1335 mitigations
- *Implementation:* Implicitly or explicitly add checks and mitigation for negative or over-shift values.

### CWE-1335 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1335 observed examples (real CVEs)
- CVE-2023-4720: multimedia product performs a left shift with a negative value, leading to a crash
- CVE-2009-4307: An unexpected large value in the ext4 filesystem causes an overshift condition resulting in a divide by zero.
- CVE-2012-2100: An unexpected large value in the ext4 filesystem causes an overshift condition resulting in a divide by zero - fix of CVE-2009-4307.
- CVE-2020-8835: An overshift in a kernel allowed out of bounds reads and writes resulting in a root takeover.
- CVE-2015-1607: Program is not properly handling signed bitwise left-shifts causing an overlapping memcpy memory range error.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine

- **ID:** CWE-1336
- **Abstraction:** Base
- **Languages:** Interpreted, Java, JavaScript, PHP, Python
- **Also known as:** Server-Side Template Injection / SSTI, Client-Side Template Injection / CSTI
- **Look for in code:** `Template(user_input).render`, `render_template_string(`, `jinja2.Template(`, `Velocity.evaluate`, `FreeMarker Template(user`, `ejs.render(user`, `pug.compile(user`, `handlebars.compile(user`
- **Related:** ChildOf CWE-94 (Improper Control of Generation of Code)

### CWE-1336 description
The product uses a template engine to insert or process externally-influenced input, but it does not neutralize or incorrectly neutralizes special elements or syntax that can be interpreted as template expressions or other code directives when processed by the engine.

In some cases, XSS-style attacks can work, which can obscure the root cause if the developer does not closely investigate the root cause of the error. Template engines can be used on the server or client, so both "sides" could be affected by injection. The mechanisms of attack or the affected technologies might be different, but the mistake is fundamentally the same.

### CWE-1336 consequences
- **Integrity:** Execute Unauthorized Code or Commands. If an attacker can influence input into a template before it is processed, then the attacker can invoke arbitrary expressions, i.e. perform injection attacks. For example, in some template languages, …

### CWE-1336 mitigations
- *Implementation:* Use the template engine's sandbox or restricted mode, if available.
- *Architecture and Design:* Choose a template engine that offers a sandbox or restricted mode, or at least limits the power of any available expressions, function calls, or commands.

### CWE-1336 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-1336 observed examples (real CVEs)
- CVE-2024-34359: Chain: Python bindings for LLM library do not use a sandboxed environment when parsing a template and constructing a prompt, allowing jinja2 Server Side Template Injection and code execution - one …
- CVE-2017-16783: server-side template injection in content management server
- CVE-2020-9437: authentication / identity management product has client-side template injection
- CVE-2020-12790: Server-Side Template Injection using a Twig template
- CVE-2021-21244: devops platform allows SSTI

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1390: Weak Authentication

- **ID:** CWE-1390
- **Abstraction:** Class
- **Languages:** Go
- **Look for in code:** `weak authentication`
- **Related:** ChildOf CWE-287 (Improper Authentication)

### CWE-1390 description
The product uses an authentication mechanism to restrict access to specific users or identities, but the mechanism does not sufficiently prove that the claimed identity is correct.

### CWE-1390 consequences
- **Integrity/Confidentiality/Availability/Access Control:** Read Application Data; Gain Privileges or Assume Identity; Execute Unauthorized Code or Commands. Attackers may be able to bypass weak authentication faster and/or with less effort than expected. This weakness can lead to the exposure of resources or functionality to unintended actors, possibly …

### CWE-1390 observed examples (real CVEs)
- CVE-2024-48445: Chain: e-commerce app relies on an easily-guessable timestamp (CWE-341) in a weak authentication algorithm (CWE-1390)
- CVE-2022-30034: Chain: Web UI for a Python RPC framework does not use regex anchors to validate user login emails (CWE-777), potentially allowing bypass of OAuth (CWE-1390).
- CVE-2022-35248: Chat application skips validation when Central Authentication Service (CAS) is enabled, effectively removing the second factor from two-factor authentication
- CVE-2021-3116: Chain: Python-based HTTP Proxy server uses the wrong boolean operators (CWE-480) causing an incorrect comparison (CWE-697) that identifies an authN failure if all three conditions are met instead of …
- CVE-2022-29965: Distributed Control System (DCS) uses a deterministic algorithm to generate utility passwords

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-1391: Use of Weak Credentials

- **ID:** CWE-1391
- **Abstraction:** Class
- **Look for in code:** `default credentials`, `admin/admin`
- **Related:** ChildOf CWE-1390 (Weak Authentication)

### CWE-1391 description
The product uses weak credentials (such as a default key or hard-coded password) that can be calculated, derived, reused, or guessed by an attacker.

### CWE-1391 consequences
- **Access Control:** Bypass Protection Mechanism. When credentials are easily predictable or even fixed (as with default or hard-coded passwords and keys), an adversary could bypass intended authentication restrictions without relying on brute force …

### CWE-1391 mitigations
- *Architecture and Design/Operation:* When the user changes or sets a password, check the password against a database of already compromised or breached passwords. These passwords are likely to be used in password guessing attacks.

### CWE-1391 observed examples (real CVEs)
- [REF-1374]: Chain: JavaScript-based cryptocurrency library can fall back to the insecure Math.random() function instead of reporting a failure (CWE-392), thus reducing the entropy (CWE-332) and leading to …
- CVE-2022-30270: Remote Terminal Unit (RTU) uses default credentials for some SSH accounts
- CVE-2022-29965: Distributed Control System (DCS) uses a deterministic algorithm to generate utility passwords
- CVE-2022-30271: Remote Terminal Unit (RTU) uses a hard-coded SSH private key that is likely to be used in typical deployments.
- CVE-2021-38759: microcontroller board has default password, allowing admin access

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
