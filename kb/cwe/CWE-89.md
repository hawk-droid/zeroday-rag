# CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)

- **ID:** CWE-89
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, Go, Java, JavaScript, PHP, Python, SQL
- **Also known as:** SQL Injection, SQLi
- **Look for in code:** `cursor.execute(f"`, `cursor.execute("..." %`, `cursor.execute("..." +`, `.format( in SQL`, `executescript`, `raw(`, `extra(`, `Statement.executeQuery`, `createStatement`, `executeUpdate("..." +`, `" + request.getParameter`, `ORDER BY " +`, `createQuery("..." +`, `createNativeQuery`, `mysqli_query`, `mysql_query`, `->query("SELECT ... $_GET`, `PDO::query`, `db.query(`SELECT ${`, `sequelize.query(`, `knex.raw(`, `sqlite3_exec`, `sprintf(sql,`, `db.Query(fmt.Sprintf`, `db.Exec("..." +`
- **Related:** ChildOf CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)

## CWE-89 description
The product constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component. Without sufficient removal or quoting of SQL syntax in user-controllable inputs, the generated SQL query can cause those inputs to be interpreted as SQL instead of ordinary user data.

## CWE-89 consequences
- **Confidentiality/Integrity/Availability:** Execute Unauthorized Code or Commands. Adversaries could execute system commands, typically by changing the SQL statement to redirect output to a file that can then be executed.
- **Confidentiality:** Read Application Data. Since SQL databases generally hold sensitive data, loss of confidentiality is a frequent problem with SQL injection vulnerabilities.
- **Authentication:** Gain Privileges or Assume Identity; Bypass Protection Mechanism. If poor SQL commands are used to check user names and passwords or perform other kinds of authentication, it may be possible to connect to the product as another user with no previous knowledge of …
- **Access Control:** Bypass Protection Mechanism. If authorization information is held in a SQL database, it may be possible to change this information through the successful exploitation of a SQL injection vulnerability.

## CWE-89 example 1 (C#)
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

## CWE-89 example 2 (SQL)
This example examines the effects of a different malicious value passed to the query constructed and executed in the previous example.

Vulnerable:
```sql
procedure get_item ( itm_cv IN OUT ItmCurTyp, usr in varchar2, itm in varchar2)
is open itm_cv for
' SELECT * FROM items WHERE ' || 'owner = '|| usr || ' AND itemname = ' || itm || ';
end get_item;
```

Many database servers, including Microsoft(R) SQL Server 2000, allow multiple SQL statements separated by semicolons to be executed at once. While this attack string results in an error on Oracle and other database servers that do not allow the batch-execution of statements separated by semicolons, on databases that do allow batch execution, this …

## CWE-89 mitigations
- *Implementation:* While it is risky to use dynamically-generated query strings, code, or commands that mix control and data together, sometimes it may be unavoidable. Properly quote arguments and escape any special characters within those arguments. The most conservative approach is to escape or filter all characters that do not pass an extremely strict allowlist …
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. …
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482]. For example, consider using persistence layers such as Hibernate or Enterprise Java Beans, which can provide significant protection against SQL injection if used properly.

## CWE-89 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis might not be able to recognize …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …

## CWE-89 observed examples (real CVEs)
- CVE-2024-6847: SQL injection in AI chatbot via a conversation message
- CVE-2025-26794: SQL injection in e-mail agent through SQLite integration
- CVE-2023-32530: SQL injection in security product dashboard using crafted certificate fields
- CVE-2021-42258: SQL injection in time and billing software, as exploited in the wild per CISA KEV.
- CVE-2021-27101: SQL injection in file-transfer system via a crafted Host header, as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
