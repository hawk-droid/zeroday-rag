# CWE-94: Improper Control of Generation of Code (Code Injection)

- **ID:** CWE-94
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Interpreted, Java, JavaScript, PHP, Python
- **Also known as:** Code Injection
- **Look for in code:** `eval(`, `exec(`, `compile(`, `__import__`, `new Function(`, `vm.runInContext`, `setTimeout(string`, `assert(`, `create_function`, `preg_replace /e`, `ScriptEngine.eval`, `GroovyShell.evaluate`
- **Related:** ChildOf CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component); ChildOf CWE-913 (Improper Control of Dynamically-Managed Code Resources)

## CWE-94 description
The product constructs all or part of a code segment using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the syntax or behavior of the intended code segment.

## CWE-94 consequences
- **Access Control:** Bypass Protection Mechanism. In some cases, injectable code controls authentication; this may lead to a remote vulnerability.
- **Access Control:** Gain Privileges or Assume Identity. Injected code can access resources that the attacker is directly prevented from accessing.
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. When a product allows a user's input to contain code syntax, it might be possible for an attacker to craft the code in such a way that it will alter the intended control flow of the product. As a …
- **Non-Repudiation:** Hide Activities. Often the actions performed by injected control code are unlogged.

## CWE-94 example 1 (PHP)
This example attempts to write user messages to a message file and allow users to view them.

Vulnerable:
```php
$MessageFile = "messages.out";
if ($_GET["action"] == "NewMessage") {
    $name = $_GET["name"];
    $message = $_GET["message"];
    $handle = fopen($MessageFile, "a+");
    fwrite($handle, "<b>$name</b> says '$message'<hr>\n");
    fclose($handle);
    echo "Message Saved!<p>\n";
}
else if ($_GET["action"] == "ViewMessages") {
    include($MessageFile);
}
```

The programmer thought they were just including the contents of a regular data file, but PHP parsed it and executed the code. Now, this code is executed any time people view messages.

## CWE-94 example 2 (Perl)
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

## CWE-94 mitigations
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* For Python programs, it is frequently encouraged to use the ast.literal_eval() function instead of eval, since it is intentionally designed to avoid executing code. However, an adversary could still cause excessive memory or stack consumption via deeply nested structures [REF-1372], so the python documentation discourages use of ast.literal_eval() …
- *Architecture and Design:* Refactor your program so that you do not have to dynamically generate code.
- *Architecture and Design:* Run your code in a "jail" or similar sandbox environment that enforces strict boundaries between the process and the operating system. This may effectively restrict which code can be executed by your product. Examples include the Unix chroot jail and AppArmor. In general, managed code may provide some protection. This may not be a feasible …

## CWE-94 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

## CWE-94 observed examples (real CVEs)
- CVE-2023-29374: Math component in an LLM framework translates user input into a Python expression that is input into the Python exec() method, allowing code execution - one variant of a "prompt injection" attack.
- CVE-2024-5565: Python-based library uses an LLM prompt containing user input to dynamically generate code that is then fed as input into the Python exec() method, allowing code execution - one variant of a "prompt …
- CVE-2024-4181: Framework for LLM applications allows eval injection via a crafted response from a hosting provider.
- CVE-2022-2054: Python compiler uses eval() to execute malicious strings as Python code.
- CVE-2021-22204: Chain: regex in EXIF processor code does not correctly determine where a string ends (CWE-625), enabling eval injection (CWE-95), as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
