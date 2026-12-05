# CWE-96: Improper Neutralization of Directives in Statically Saved Code (Static Code Injection)

- **ID:** CWE-96
- **Abstraction:** Base
- **Languages:** Interpreted, PHP, Perl
- **Also known as:** Static Code Injection
- **Look for in code:** `file_put_contents(... .php`, `fwrite config.php`
- **Related:** ChildOf CWE-94 (Improper Control of Generation of Code)

## CWE-96 description
The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before inserting the input into an executable resource, such as a library, configuration file, or template.

## CWE-96 consequences
- **Confidentiality:** Read Files or Directories; Read Application Data. The injected code could access restricted data / files.
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Access Control:** Gain Privileges or Assume Identity. Injected code can access resources that the attacker is directly prevented from accessing.
- **Integrity/Confidentiality/Availability/Other:** Execute Unauthorized Code or Commands. Code injection attacks can lead to loss of data integrity in nearly all cases as the control-plane data injected is always incidental to data recall or writing. Additionally, code injection can often …

## CWE-96 example 1 (PHP)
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

## CWE-96 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Perform proper output validation and escaping to neutralize all code syntax from data written to code files.

## CWE-96 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-96 observed examples (real CVEs)
- CVE-2002-0495: Perl code directly injected into CGI library file from parameters to another CGI program.
- CVE-2005-1876: Direct PHP code injection into supporting template file.
- CVE-2005-1894: Direct code injection into PHP script that can be accessed by attacker.
- CVE-2003-0395: PHP code from User-Agent HTTP header directly inserted into log file implemented as PHP script.
- CVE-2007-6652: Chain: execution after redirect allows non-administrator to perform static code injection.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
