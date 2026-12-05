# CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component (Injection)

- **ID:** CWE-74
- **Abstraction:** Class
- **Also known as:** Injection
- **Look for in code:** `string concatenation into interpreter`
- **Related:** ChildOf CWE-707 (Improper Neutralization)

## CWE-74 description
The product constructs all or part of a command, data structure, or record using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify how it is parsed or interpreted when it is sent to a downstream component.

## CWE-74 consequences
- **Confidentiality:** Read Application Data. Many injection attacks involve the disclosure of important information -- in terms of both data sensitivity and usefulness in further exploitation.
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Other:** Alter Execution Logic. Injection attacks are characterized by the ability to significantly change the flow of a given process, and in some cases, to the execution of arbitrary code.
- **Integrity/Other:** Other. Data injection attacks lead to loss of data integrity in nearly all cases as the control-plane data injected is always incidental to data recall or writing.

## CWE-74 example 1 (PHP)
This example code intends to take the name of a user and list the contents of that user's home directory. It is subject to the first variant of OS command injection.

Vulnerable:
```php
$userName = $_POST["user"];
$command = 'ls -l /home/' . $userName;
system($command);
```

Since the semi-colon is a command separator in Unix, the OS would first execute the ls command, then the rm command, deleting the entire file system.

## CWE-74 example 2 (Java)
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

## CWE-74 mitigations
- *Implementation:* Utilize an appropriate mix of allowlist and denylist parsing to filter control-plane syntax from all input.

## CWE-74 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-74 observed examples (real CVEs)
- CVE-2024-5184: ML-based email analysis product uses an API service that allows a malicious user to inject a direct prompt and take over the service logic, forcing it to leak the standard hard-coded system prompts …
- CVE-2022-36069: Python-based dependency management tool avoids OS command injection when generating Git commands but allows injection of optional arguments with input beginning with a dash (CWE-88), potentially …
- CVE-1999-0067: Canonical example of OS command injection. CGI program does not neutralize "|" metacharacter when invoking a phonebook program.
- CVE-2022-1509: injection of sed script syntax ("sed injection")
- CVE-2020-9054: Chain: improper input validation (CWE-20) in username parameter, leading to OS command injection (CWE-78), as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
