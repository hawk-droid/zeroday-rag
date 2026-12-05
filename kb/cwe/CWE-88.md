# CWE-88: Improper Neutralization of Argument Delimiters in a Command (Argument Injection)

- **ID:** CWE-88
- **Abstraction:** Base
- **Languages:** PHP, Python
- **Also known as:** Argument Injection
- **Look for in code:** `argument injection`, `--option from user input`, `subprocess.run(["git", user_arg`
- **Related:** ChildOf CWE-77 (Improper Neutralization of Special Elements used in a Command)

## CWE-88 description
The product constructs a string for a command to be executed by a separate component in another control sphere, but it does not properly delimit the intended arguments, options, or switches within that command string.

## CWE-88 consequences
- **Confidentiality/Integrity/Availability/Other:** Execute Unauthorized Code or Commands; Alter Execution Logic; Read Application Data; Modify Application Data. If an attacker can provide an untrusted input that contains argument-separating delimiters, then the resulting command will have more arguments than intended by the developer, potentially changing …

## CWE-88 example 1 (Perl)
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

## CWE-88 mitigations
- *Implementation:* Where possible, avoid building a single string that contains the command and its arguments. Some languages or frameworks have functions that support specifying independent arguments, e.g. as an array, which is used to automatically perform the appropriate quoting or escaping while building the command. For example, in PHP, escapeshellarg() can be …
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Directly convert your input type into the expected data type, such as using a conversion function that translates a string into a number. After converting to the expected data type, ensure that the input's values fall within the expected range of allowable values and that multi-field consistencies are maintained.
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180, CWE-181). Make sure that your application does not inadvertently decode the same input twice (CWE-174). Such errors could be used to bypass allowlist schemes by introducing dangerous inputs after they have been checked. …

## CWE-88 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-88 observed examples (real CVEs)
- CVE-2022-36069: Python-based dependency management tool avoids OS command injection when generating Git commands but allows injection of optional arguments with input beginning with a dash (CWE-88), potentially …
- CVE-1999-0113: Canonical Example - "-froot" argument is passed on to another program, where the "-f" causes execution as user "root"
- CVE-2001-0150: Web browser executes Telnet sessions using command line arguments that are specified by the web site, which could allow remote attackers to execute arbitrary commands.
- CVE-2001-0667: Web browser allows remote attackers to execute commands by spawning Telnet with a log file option on the command line and writing arbitrary code into an executable file which is later executed.
- CVE-2002-0985: Argument injection vulnerability in the mail function for PHP may allow attackers to bypass safe mode restrictions and modify command line arguments to the MTA (e.g. sendmail) possibly executing …

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
