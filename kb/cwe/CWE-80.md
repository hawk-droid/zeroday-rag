# CWE-80: Improper Neutralization of Script-Related HTML Tags in a Web Page

- **ID:** CWE-80
- **Abstraction:** Variant
- **Also known as:** Basic XSS
- **Look for in code:** `<script> filtering`, `blacklist script tags`
- **Related:** ChildOf CWE-79 (Improper Neutralization of Input During Web Page Generation)

## CWE-80 description
The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special characters such as "<", ">", and "&" that could be interpreted as web-scripting elements when they are sent to a downstream component that processes web pages.

## CWE-80 consequences
- **Confidentiality/Integrity/Availability:** Read Application Data; Execute Unauthorized Code or Commands. An attacker could insert special characters that are processed client-side in the context of the user's session.

## CWE-80 example 1 (JSP)
In the following example, a guestbook comment isn't properly encoded, filtered, or otherwise neutralized for script-related tags before being displayed in a client browser.

Vulnerable:
```jsp
<% for (Iterator i = guestbook.iterator(); i.hasNext(); ) {
    Entry e = (Entry) i.next(); %>
    <p>Entry #<%= e.getId() %></p>
    <p><%= e.getText() %></p>
    <%
    } %>
```

## CWE-80 mitigations
- *Implementation:* Carefully check each input parameter against a rigorous positive specification (allowlist) defining the specific characters and format allowed. All input should be neutralized, not just parameters that the user is supposed to specify, but all data in the request, including hidden fields, cookies, headers, the URL itself, and so forth. A common …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* With Struts, write all data from form beans with the bean's filter attribute set to true.
- *Implementation:* To help mitigate XSS attacks against the user's session cookie, set the session cookie to be HttpOnly. In browsers that support the HttpOnly feature (such as more recent versions of Internet Explorer and Firefox), this attribute can prevent the user's session cookie from being accessible to malicious client-side scripts that use document.cookie. …

## CWE-80 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-80 observed examples (real CVEs)
- CVE-2002-0938: XSS in parameter in a link.
- CVE-2002-1495: XSS in web-based email product via attachment filenames.
- CVE-2003-1136: HTML injection in posted message.
- CVE-2004-2171: XSS not quoted in error page.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
