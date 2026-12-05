# CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)

- **ID:** CWE-79
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go, Java, JavaScript, PHP, Python
- **Also known as:** Cross-site Scripting, XSS, HTML Injection, Reflected XSS / Non-Persistent XSS / Type 1 XSS, Stored XSS / Persistent XSS / Type 2 XSS, DOM-Based XSS / Type 0 XSS, CSS
- **Look for in code:** `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `res.send(req.query`, `v-html`, `$().html(`, `render_template_string`, `Markup(`, `|safe`, `mark_safe`, `autoescape false`, `make_response(f"`, `echo $_GET`, `echo $_POST`, `print $_REQUEST`, `<?= $`, `response.getWriter().write(request.getParameter`, `out.println(request.getParameter`, `th:utext`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component); CanPrecede CWE-494 (Download of Code Without Integrity Check); PeerOf CWE-352 (Cross-Site Request Forgery)

## CWE-79 description
The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.

## CWE-79 consequences
- **Access Control/Confidentiality:** Bypass Protection Mechanism; Read Application Data. The most common attack performed with cross-site scripting involves the disclosure of private information stored in user cookies, such as session information. Typically, a malicious user will craft a …
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. In some circumstances it may be possible to run arbitrary code on a victim's computer when cross-site scripting is combined with other flaws, for example, "drive-by hacking."
- **Confidentiality/Integrity/Availability/Access Control:** Execute Unauthorized Code or Commands; Bypass Protection Mechanism; Read Application Data. The consequence of an XSS attack is the same regardless of whether it is stored or reflected. The difference is in how the payload arrives at the server. XSS can cause a variety of problems for the …

## CWE-79 example 1 (PHP)
The following code displays a welcome message on a web page based on the HTTP GET username parameter (covers a Reflected XSS (Type 1) scenario).

Vulnerable:
```php
$username = $_GET['username'];
echo '<div class="header"> Welcome, ' . $username . '</div>';
```

Because the parameter can be arbitrary, the url of the page could be modified so $username contains scripting syntax, such as This results in a harmless alert dialog popping up. Initially this might not appear to be much of a vulnerability. After all, why would someone enter a URL that causes malicious code to run on their own computer? The real danger is that an attacker will create the malicious URL, then use e-mail or social engineering tricks to lure victims into …

## CWE-79 example 2 (ASP.NET, JSP)
The following code displays a Reflected XSS (Type 1) scenario.

Vulnerable:
```jsp
<% String eid = request.getParameter("eid"); %>
...
Employee ID: <%= eid %>
```
Vulnerable:
```aspx
<%
protected System.Web.UI.WebControls.TextBox Login;
protected System.Web.UI.WebControls.Label EmployeeID;
...
EmployeeID.Text = Login.Text;
%>
<p><asp:label id="EmployeeID" runat="server" /></p>
```

The following JSP code segment reads an employee ID, eid, from an HTTP request and displays it to the user. The following ASP.NET code segment reads an employee ID number from an HTTP request and displays it to the user. The code in this example operates correctly if the Employee ID variable contains only standard alphanumeric text. If it has a value that includes meta-characters or source code, then the code will be executed by the web browser as it displays the HTTP response.

## CWE-79 mitigations
- *Implementation/Architecture and Design:* Understand the context in which your data will be used and the encoding that will be expected. This is especially important when transmitting data between different components, or when generating outputs that can contain multiple encodings at the same time, such as web pages or multi-part mail messages. Study all expected communication protocols …
- *Implementation:* Use and specify an output encoding that can be handled by the downstream component that is reading the output. Common encodings include ISO-8859-1, UTF-7, and UTF-8. When an encoding is not specified, a downstream component may choose a different encoding, either by assuming a default encoding or automatically inferring which encoding is being …
- *Implementation:* With Struts, write all data from form beans with the bean's filter attribute set to true.
- *Implementation:* To help mitigate XSS attacks against the user's session cookie, set the session cookie to be HttpOnly. In browsers that support the HttpOnly feature (such as more recent versions of Internet Explorer and Firefox), this attribute can prevent the user's session cookie from being accessible to malicious client-side scripts that use document.cookie. …

## CWE-79 detection
- *Automated Static Analysis:* Use automated static analysis tools that target this type of weakness. Many modern techniques use data flow analysis to minimize the number of false positives. This is not a perfect solution, since 100% accuracy and coverage are not feasible, …

## CWE-79 observed examples (real CVEs)
- CVE-2024-49038: XSS in AI assistant
- CVE-2024-54142: Plugin that enables AI features allows input with html entities, leading to XSS
- CVE-2021-25926: Python Library Manager did not sufficiently neutralize a user-supplied search term, allowing reflected XSS.
- CVE-2021-25963: Python-based e-commerce platform did not escape returned content on error pages, allowing for reflected Cross-Site Scripting attacks.
- CVE-2021-1879: Universal XSS in mobile operating system, as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
