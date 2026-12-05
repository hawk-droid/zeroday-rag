# Java security guide: sources, sinks and vulnerable patterns


## Java security guide: sources, sinks and vulnerable patterns

- **Language:** Java (Servlets, Spring, Jakarta EE, Android, libraries)
- **Covers:** CWE-89, CWE-78, CWE-22, CWE-502, CWE-611, CWE-917, CWE-918, CWE-79, CWE-90, CWE-643, CWE-470, CWE-330, CWE-327, CWE-295, CWE-862, CWE-915, CWE-117
- **Look for in code:** `request.getParameter`, `@RequestParam`, `@PathVariable`, `@RequestBody`, `getHeader`, `Statement`, `executeQuery`, `createQuery`, `Runtime.getRuntime().exec`, `ProcessBuilder`, `new File(`, `Paths.get`, `ObjectInputStream`, `readObject`, `DocumentBuilderFactory`, `XMLInputFactory`, `parseExpression`, `lookup(`, `new URL(`, `Class.forName`, `java.util.Random`

### Java: untrusted input sources
Servlet `request.getParameter`, `getParameterValues`, `getHeader`, `getCookies`, `getInputStream`, `getPathInfo`, `getQueryString`; Spring `@RequestParam`, `@PathVariable`, `@RequestHeader`, `@CookieValue`, `@RequestBody` DTOs, `@ModelAttribute`; JAX-RS `@QueryParam`, `@PathParam`; uploaded `MultipartFile` names and content; deserialized messages (JMS, Kafka, RMI); log messages and headers that reach expression evaluators (Log4Shell pattern: `User-Agent` logged and interpreted).

### Java: SQL and query injection (CWE-89, CWE-564)
Sink: `Statement.executeQuery/executeUpdate/execute(sql)` where `sql` is concatenated; `PreparedStatement` built from a concatenated string (still injectable); JPA/Hibernate `createQuery("... " + x)` (HQL/JPQL injection), `createNativeQuery`; Spring `JdbcTemplate.query("..." + x)`; MyBatis `${}` (unsafe) vs `#{}` (safe). `ORDER BY`, column and table names cannot be bound as parameters: allow-list them.

Vulnerable:
```java
String q = "SELECT * FROM users WHERE email = '" + email + "'";
ResultSet rs = conn.createStatement().executeQuery(q);
```
Fixed:
```java
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE email = ?");
ps.setString(1, email);
ResultSet rs = ps.executeQuery();
```

### Java: OS command injection (CWE-78, CWE-88)
`Runtime.getRuntime().exec(String)` splits on whitespace and does not invoke a shell, so metacharacters are not interpreted, but attackers can still add arguments; `exec(new String[]{"sh", "-c", cmd})` or `new ProcessBuilder("bash", "-c", cmd)` with input in `cmd` is full shell injection. Fix: fixed executable path, argument list, validate arguments, `--` before user arguments.

### Java: path traversal and Zip Slip (CWE-22)
`new File(baseDir, userName)`, `Paths.get(base, user)`, `FileInputStream`, `Files.readAllBytes`, `getResourceAsStream(user)`, Spring `Resource` loading, and archive extraction using `ZipEntry.getName()` directly as output path (`../` entries write outside the target: Zip Slip). Fix: `Path p = base.resolve(name).normalize(); if (!p.startsWith(base)) reject;` and use canonical paths (`toRealPath`) when symlinks are possible.

### Java: insecure deserialization (CWE-502)
`ObjectInputStream.readObject()` on bytes from the network, cookies, files or caches lets attackers instantiate gadget chains (Commons Collections, Spring, etc.) for remote code execution. Same class: `XMLDecoder.readObject`, XStream `fromXML` without allow-list, Jackson `enableDefaultTyping()` / `@JsonTypeInfo(use = Id.CLASS)` with untrusted JSON, SnakeYAML `new Yaml().load(input)` (pre-2.0 default constructor), Kryo without registration, RMI/JMX endpoints. Fix: avoid native serialization of untrusted data; use `ObjectInputFilter` allow-lists, JSON to fixed DTOs, `SafeConstructor`.

### Java: XML external entities (CWE-611, CWE-776)
`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `SAXReader` (dom4j), `SAXBuilder` (JDOM) are XXE-prone by default when parsing user XML (uploads, SOAP, SAML, SVG, DOCX). Fix: `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`, disable external general/parameter entities, `XMLConstants.FEATURE_SECURE_PROCESSING`, `setExpandEntityReferences(false)`.

Vulnerable:
```java
DocumentBuilder db = DocumentBuilderFactory.newInstance().newDocumentBuilder();
Document doc = db.parse(request.getInputStream());
```

### Java: expression language, JNDI and template injection (CWE-917, CWE-94, CWE-1336)
User input evaluated as an expression: Spring `SpelExpressionParser().parseExpression(user).getValue()`, OGNL (Struts), JSP EL / `ELProcessor.eval`, MVEL, `ScriptEngine.eval`, Groovy `GroovyShell.evaluate`, Velocity/FreeMarker templates built from user strings. JNDI injection: `InitialContext.lookup(user)` or libraries that resolve `${jndi:ldap://...}` lookups in logged strings (Log4Shell, CVE-2021-44228) load remote classes. Fix: never evaluate input; use `SimpleEvaluationContext`; disable lookups/message pattern substitution.

### Java: SSRF (CWE-918) and open redirect (CWE-601)
`new URL(userUrl).openConnection()`, `openStream()`, `RestTemplate.getForObject(userUrl)`, `WebClient`, `HttpClient.send` with user-chosen hosts. `response.sendRedirect(request.getParameter("next"))` without validating the destination.

### Java: XSS and response splitting (CWE-79, CWE-113)
Writing parameters into HTML via `response.getWriter().print(...)`, JSP `<%= request.getParameter("q") %>`, Thymeleaf `th:utext`, disabled escaping in JSTL `<c:out escapeXml="false">`. Header injection with `setHeader`/`addHeader`/`addCookie` values containing CR/LF.

### Java: LDAP and XPath injection (CWE-90, CWE-643)
`ctx.search(base, "(uid=" + user + ")", controls)` allows `*)(|(uid=*` style filter manipulation; `xpath.evaluate("//user[name='" + name + "']", doc)`. Use parameterized filters (`search(base, "(uid={0})", new Object[]{user}, ctls)`) and escaping.

### Java: unsafe reflection (CWE-470)
`Class.forName(request.getParameter("type")).newInstance()`, `Method.invoke` with user-chosen names, Spring `BeanWrapper` property paths from requests (Spring4Shell, CVE-2022-22965, reached `class.module.classLoader` through data binding). Fix: allow-list classes/properties, `@InitBinder` with `setAllowedFields`.

### Java: crypto, randomness and TLS (CWE-327, CWE-330, CWE-295, CWE-798)
`Cipher.getInstance("AES")` defaults to ECB; `DES`, `RC4`, `MD5`/`SHA-1` for passwords; constant IVs; `java.util.Random` or `Math.random()` for tokens (use `SecureRandom`); custom `X509TrustManager` whose `checkServerTrusted` is empty, `HostnameVerifier` returning `true`; hard-coded keystore passwords and keys.

### Java: authorization and mass assignment (CWE-862, CWE-639, CWE-915)
Controller methods missing `@PreAuthorize`/security config entries; loading entities by ID from `@PathVariable` without ownership checks (IDOR); binding request bodies directly onto JPA entities so clients can set `role`, `enabled`, `price`. Fix: DTOs with only allowed fields, server-side ownership checks.

### Java: log injection and information exposure (CWE-117, CWE-209, CWE-532)
Logging raw user input lets attackers forge log lines (CR/LF) or trigger lookups in vulnerable logging libraries; `e.printStackTrace()` or exception messages sent to clients; passwords and tokens written to logs.
