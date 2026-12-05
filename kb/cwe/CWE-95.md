# CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code (Eval Injection)

- **ID:** CWE-95
- **Abstraction:** Variant
- **Languages:** Interpreted, Java, JavaScript, PHP, Perl, Python, Ruby
- **Also known as:** Eval Injection
- **Look for in code:** `eval(request`, `exec(request`, `eval(req.`, `eval($_`
- **Related:** ChildOf CWE-94 (Improper Control of Generation of Code)

## CWE-95 description
The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before using the input in a dynamic evaluation call (e.g. "eval").

## CWE-95 consequences
- **Confidentiality:** Read Files or Directories; Read Application Data. The injected code could access restricted data / files.
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Access Control:** Gain Privileges or Assume Identity. Injected code can access resources that the attacker is directly prevented from accessing.
- **Integrity/Confidentiality/Availability/Other:** Execute Unauthorized Code or Commands. Code injection attacks can lead to loss of data integrity in nearly all cases as the control-plane data injected is always incidental to data recall or writing. Additionally, code injection can often …

## CWE-95 example 1 (Perl)
edit-config.pl: This CGI script is used to modify settings in a configuration file.

Vulnerable:
```perl
use CGI qw(:standard);
sub config_file_add_key {
    my ($fname, $key, $arg) = @_;
    # code to add a field/key to a file goes here
}
sub config_file_set_key {
    my ($fname, $key, $arg) = @_;
    # code to set key to a particular file goes here
}
sub config_file_delete_key {
    my ($fname, $key, $arg) = @_;
    # code to delete key from a particular file goes here
}
sub handleConfigAction {
    my ($fname, $action) = @_;
    my $key = param('key');
    my $val = param('val');
    # this is super-efficient code, especially if you have to invoke
    # any one of dozens of different functions!
    my $code = "config_file_$action_key(\$fname, \$key, \$val);";
    eval($code);
}
... (truncated)
```

The script intends to take the 'action' parameter and invoke one of a variety of functions based on the value of that parameter - config_file_add_key(), config_file_set_key(), or config_file_delete_key(). It could set up a conditional to invoke each function separately, but eval() is a powerful way of doing the same thing in fewer lines of code, … Any arbitrary Perl code could be added after the attacker has "closed off" the construction of the original function call, in order to prevent parsing errors from causing the malicious eval() to fail before the attacker's payload is activated. This particular manipulation would fail after the system() call, because the "_key(\$fname, \$key, …

## CWE-95 example 2 (Python)
This simple python3 script asks a user to supply a comma-separated list of numbers as input and adds them together.

Vulnerable:
```python
                  def main():
                        sum = 0
        try:
                              numbers = eval(input("Enter a comma-separated list of numbers: "))
    except SyntaxError:
              print("Error: invalid input")
              return
                    for num in numbers:
                              sum = sum + num
                    print(f"Sum of {numbers} = {sum}")
                  main()
```
Fixed:
```python
                  def main():
                        sum = 0
                        numbers = input("Enter a comma-separated list of numbers: ").split(",")
                        try:
                              for num in numbers:
                                    sum = sum + int(num)
                      print(f"Sum of {numbers} = {sum}")
                    except ValueError:
                              print("Error: invalid input")
                  main()
```

This would delete all the files in the current directory. For this reason, it is not recommended to use eval() with untrusted input. A way to accomplish this without the use of eval() is to apply an integer conversion on the input within a try/except block. If the user-supplied input is not numeric, this will raise a ValueError. By avoiding eval(), there is no opportunity for the input string to be executed as code.

## CWE-95 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Inputs should be decoded and canonicalized to the application's current internal representation before being validated (CWE-180, CWE-181). Make sure that your application does not inadvertently decode the same input twice (CWE-174). Such errors could be used to bypass allowlist schemes by introducing dangerous inputs after they have been checked. …
- *Implementation:* For Python programs, it is frequently encouraged to use the ast.literal_eval() function instead of eval, since it is intentionally designed to avoid executing code. However, an adversary could still cause excessive memory or stack consumption via deeply nested structures [REF-1372], so the python documentation discourages use of ast.literal_eval() …
- *Architecture and Design/Implementation:* If possible, refactor your code so that it does not need to use eval() at all.

## CWE-95 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-95 observed examples (real CVEs)
- CVE-2024-4181: Framework for LLM applications allows eval injection via a crafted response from a hosting provider.
- CVE-2022-2054: Python compiler uses eval() to execute malicious strings as Python code.
- CVE-2021-22204: Chain: regex in EXIF processor code does not correctly determine where a string ends (CWE-625), enabling eval injection (CWE-95), as exploited in the wild per CISA KEV.
- CVE-2021-22205: Chain: backslash followed by a newline can bypass a validation step (CWE-20), leading to eval injection (CWE-95), as exploited in the wild per CISA KEV.
- CVE-2008-5071: Eval injection in PHP program.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
