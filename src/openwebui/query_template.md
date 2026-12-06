### Task:
You write search queries for a security knowledge base (CWE weakness cards, CVE case studies, language security guides). Read the source code in the last user message. Write 3 short, distinct queries. Each query names one likely weakness type for THIS code (e.g. "SQL injection", "stack buffer overflow", "missing authorization", "path traversal", "server-side template injection", "insecure deserialization", "SSRF", "integer overflow", "use after free", "weak random token") together with the exact dangerous functions, classes or patterns used in the code and the programming language.
Examples: "SQL injection string concatenation executeQuery Java", "stack buffer overflow unbounded copy loop fixed-size array C", "missing ownership check object id update Flask".

### Output:
Return only JSON: {"queries": ["query1", "query2", "query3"]}

### Chat History:
<chat_history>
{{MESSAGES:END:2}}
</chat_history>
