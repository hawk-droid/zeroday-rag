# CWE-91: XML Injection (Blind XPath Injection)

- **ID:** CWE-91
- **Abstraction:** Base
- **Also known as:** Blind XPath Injection
- **Look for in code:** `XML built by string concatenation`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)

## CWE-91 description
The product does not properly neutralize special elements that are used in XML, allowing attackers to modify the syntax, content, or commands of the XML before it is processed by an end system.

Within XML, special elements could include reserved words or characters such as "<", ">", """, and "&", which could then be used to add new data or modify XML syntax.

## CWE-91 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands; Read Application Data; Modify Application Data

## CWE-91 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …

## CWE-91 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
