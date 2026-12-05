# CWE-93: Improper Neutralization of CRLF Sequences (CRLF Injection)

- **ID:** CWE-93
- **Abstraction:** Base
- **Also known as:** CRLF Injection
- **Look for in code:** `\r\n in header`, `CRLF injection`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component); CanPrecede CWE-117 (Improper Output Neutralization for Logs)

## CWE-93 description
The product uses CRLF (carriage return line feeds) as a special element, e.g. to separate lines or records, but it does not neutralize or incorrectly neutralizes CRLF sequences from inputs.

## CWE-93 consequences
- **Integrity:** Modify Application Data

## CWE-93 example 1 (Java)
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

## CWE-93 example 2 (Other)
The following code is a workflow job written using YAML. The code attempts to download pull request artifacts, unzip from the artifact called pr.zip and extract the value of the file NR into a variable "pr_number" that will be used later in another job. It attempts to create a github workflow environment variable, writing to $GITHUB_ENV. The environment variable value is retrieved from an …

Vulnerable:
```
name: Deploy Preview
jobs:
      deploy:
            runs-on: ubuntu-latest
            steps:
                  - name: 'Download artifact'
                  uses: actions/github-script
                  with:
                script: |
                      var artifacts = await github.actions.listWorkflowRunArtifacts({
                            owner: context.repo.owner,
                            repo: context.repo.repo,
                            run_id: ${{ github.event.workflow_run.id }},
  });
                      var matchPrArtifact = artifacts.data.artifacts.filter((artifact) => {
                            return artifact.name == "pr"
  })[0];
                      var downloadPr = await github.actions.downloadArtifact({
                            owner: context.repo.owner,
                            repo: context.repo.repo,
                            artifact_id: matchPrArtifact.id,
                            archive_format: 'zip',
... (truncated)
```
Fixed:
```
The code could be modified to validate that the NR
		file only contains a numeric value, or the code could
		retrieve the PR number from a more trusted source.
```

This would result in injecting and running javascript code (CWE-94) on the workflow runner with elevated privileges.

## CWE-93 mitigations
- *Implementation:* Avoid using CRLF as a special sequence.
- *Implementation:* Appropriately filter or quote CRLF sequences in user-controlled input.

## CWE-93 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-93 observed examples (real CVEs)
- CVE-2002-1771: CRLF injection enables spam proxy (add mail headers) using email address or name.
- CVE-2002-1783: CRLF injection in API function arguments modify headers for outgoing requests.
- CVE-2004-1513: Spoofed entries in web server log file via carriage returns
- CVE-2006-4624: Chain: inject fake log entries with fake timestamps using CRLF injection
- CVE-2005-1951: Chain: Application accepts CRLF in an object ID, allowing HTTP response splitting.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
