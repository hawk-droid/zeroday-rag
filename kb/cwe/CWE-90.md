# CWE-90: Improper Neutralization of Special Elements used in an LDAP Query (LDAP Injection)

- **ID:** CWE-90
- **Abstraction:** Base
- **Languages:** Java, Python
- **Also known as:** LDAP Injection
- **Look for in code:** `DirContext.search`, `LDAP filter concatenation`, `ldap.search_s(`
- **Related:** ChildOf CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)

## CWE-90 description
The product constructs all or part of an LDAP query using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended LDAP query when it is sent to a downstream component.

## CWE-90 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands; Read Application Data; Modify Application Data. An attacker could include input that changes the LDAP query which allows unintended commands or code to be executed, allows sensitive data to be read or modified or causes other unintended behavior.

## CWE-90 example 1 (Java)
The code below constructs an LDAP query using user input address data:

Vulnerable:
```java
context = new InitialDirContext(env);
String searchFilter = "StreetAddress=" + address;
NamingEnumeration answer = context.search(searchBase, searchFilter, searchCtls);
```

Because the code fails to neutralize the address string used to construct the query, an attacker can supply an address that includes additional LDAP queries.

## CWE-90 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

## CWE-90 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-90 observed examples (real CVEs)
- CVE-2021-41232: Chain: authentication routine in Go-based agile development product does not escape user name (CWE-116), allowing LDAP injection (CWE-90)
- CVE-2005-2301: Server does not properly escape LDAP queries, which allows remote attackers to cause a DoS and possibly conduct an LDAP injection attack.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
