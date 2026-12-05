# CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program (PHP Remote File Inclusion")

- **ID:** CWE-98
- **Abstraction:** Variant
- **Languages:** PHP
- **Also known as:** Remote file include, RFI, Local file inclusion, PHP Remote File Inclusion
- **Look for in code:** `include $`, `require $`, `include_once $`, `require_once $`, `include($_GET`
- **Related:** ChildOf CWE-706 (Use of Incorrectly-Resolved Name or Reference); ChildOf CWE-829 (Inclusion of Functionality from Untrusted Control Sphere); CanPrecede CWE-94 (Improper Control of Generation of Code)

## CWE-98 description
The PHP application receives input from an upstream component, but it does not restrict or incorrectly restricts the input before its usage in "require," "include," or similar functions.

## CWE-98 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. In certain versions and configurations of PHP with the allow_url_include setting enabled, an attacker could specify a URL to a remote location from which the product will obtain the code to execute. …

## CWE-98 example 1 (PHP)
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

## CWE-98 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482].
- *Architecture and Design:* When the set of acceptable objects, such as filenames or URLs, is limited or known, create a mapping from a set of fixed input values (such as numeric IDs) to the actual filenames or URLs, and reject all other inputs. For example, ID 1 could map to "inbox.txt" and ID 2 could map to "profile.txt". Features such as the ESAPI AccessReferenceMap …
- *Architecture and Design:* For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values …

## CWE-98 detection
- *Manual Analysis:* Manual white-box analysis can be very effective for finding this issue, since there is typically a relatively small number of include or require statements in each program.
- *Automated Static Analysis:* The external control or influence of filenames can often be detected using automated static analysis that models data flow within the product. Automated static analysis might not be able to recognize when proper input validation is being performed, …

## CWE-98 observed examples (real CVEs)
- CVE-2004-0285: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2004-0030: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2004-0068: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2005-2157: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.
- CVE-2005-2162: Modification of assumed-immutable configuration variable in include file allows file inclusion via direct request.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
