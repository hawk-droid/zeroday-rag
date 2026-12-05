# CWE-77: Improper Neutralization of Special Elements used in a Command (Command Injection)

- **ID:** CWE-77
- **Abstraction:** Class
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** PHP, Python
- **Also known as:** Command injection
- **Look for in code:** `command string built from input`, `os.system`, `os.popen`, `exec`, `system`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)

## CWE-77 description
The product constructs all or part of a command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended command when it is sent to a downstream component.

Many protocols and products have their own custom command language. While OS or shell command strings are frequently discovered and targeted, developers may not realize that these other command languages might also be vulnerable to attacks.

## CWE-77 consequences
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. If a malicious user injects a character (such as a semi-colon) that delimits the end of one command and the beginning of another, it may be possible to then insert an entirely new and unrelated …

## CWE-77 example 1 (Python)
Consider a "CWE Differentiator" application that uses an LLM generative AI based "chatbot" to explain the difference between two weaknesses. As input, it accepts two CWE IDs, constructs a prompt string, sends the prompt to the chatbot, and prints the results. The prompt string effectively acts as a command to the chatbot component. Assume that invokeChatbot() calls the chatbot and returns the …

Vulnerable:
```python
   prompt = "Explain the difference between {} and {}".format(arg1, arg2)
   result = invokeChatbot(prompt)
   resultHTML = encodeForHTML(result)
   print resultHTML
```
Fixed:
```python
   cweRegex = re.compile("^CWE-\d+$")
   match1 = cweRegex.search(arg1)
   match2 = cweRegex.search(arg2)
   if match1 is None or match2 is None:
     # throw exception, generate error, etc.
   prompt = "Explain the difference between {} and {}".format(arg1, arg2)
   ...
```

## CWE-77 example 2 (Perl)
Consider the following program. It intends to perform an "ls -l" on an input filename. The validate_name() subroutine performs validation on the input to make sure that only alphanumeric and "-" characters are allowed, which avoids path traversal (CWE-22) and OS command injection (CWE-78) weaknesses. Only filenames like "abc" or "d-e-f" are intended to be allowed.

Vulnerable:
```perl
      my $arg = GetArgument("filename");
      do_listing($arg);
      sub do_listing {
    my($fname) = @_;
    if (! validate_name($fname)) {
          print "Error: name is not well-formed!\n";
          return;
}
    # build command
    my $cmd = "/bin/ls -l $fname";
    system($cmd);
      }
      sub validate_name {
    my($name) = @_;
    if ($name =~ /^[\w\-]+$/) {
          return(1);
}
    else {
          return(0);
}
      }
```
Fixed:
```perl
      if ($name =~ /^\w[\w\-]+$/) ...
```

However, validate_name() allows filenames that begin with a "-". An adversary could supply a filename like "-aR", producing the "ls -l -aR" command (CWE-88), thereby getting a full recursive listing of the entire directory and all of its sub-directories. There are a couple possible mitigations for this weakness. One would be to refactor the code …

## CWE-77 mitigations
- *Implementation:* If possible, ensure that all external commands called from the program are statically created.
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Architecture and Design:* If at all possible, use library calls rather than external processes to recreate the desired functionality.

## CWE-77 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-77 observed examples (real CVEs)
- CVE-2026-27806: Device management product allows injection of Tcl/expect commands
- CVE-2022-1509: injection of sed script syntax ("sed injection")
- CVE-2024-5184: ML-based email analysis product uses an API service that allows a malicious user to inject a direct prompt and take over the service logic, forcing it to leak the standard hard-coded system prompts …
- CVE-2020-11698: anti-spam product allows injection of SNMP commands into configuration file
- CVE-2019-12921: image program allows injection of commands in "Magick Vector Graphics (MVG)" language.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
