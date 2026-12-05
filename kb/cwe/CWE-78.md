# CWE-78: Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)

- **ID:** CWE-78
- **Abstraction:** Base
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, Go, Java, JavaScript, PHP, Python
- **Also known as:** Shell injection, Shell metacharacters, OS Command Injection
- **Look for in code:** `system(`, `popen(`, `execl`, `execlp`, `execvp`, `os.system`, `os.popen`, `subprocess.call(..., shell=True)`, `subprocess.run(..., shell=True)`, `subprocess.Popen(..., shell=True)`, `check_output(..., shell=True)`, `commands.getoutput`, `Runtime.getRuntime().exec`, `ProcessBuilder("sh", "-c"`, `exec(`, `shell_exec(`, `passthru(`, `proc_open(`, `backticks ``, `child_process.exec`, `execSync`, `spawn(..., {shell: true})`, `exec.Command("sh", "-c"`
- **Related:** ChildOf CWE-77 (Improper Neutralization of Special Elements used in a Command)

## CWE-78 description
The product constructs all or part of an OS command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command before it is sent to a downstream component.

## CWE-78 consequences
- **Confidentiality/Integrity/Availability/Non-Repudiation:** Execute Unauthorized Code or Commands; DoS: Crash, Exit, or Restart; Read Files or Directories; Modify Files or Directories; Read Application Data; Modify Application Data; Hide Activities. Attackers could execute unauthorized operating system commands, which could then be used to disable the product, or read and modify data for which the attacker does not have permissions to access …

## CWE-78 example 1 (PHP)
This example code intends to take the name of a user and list the contents of that user's home directory. It is subject to the first variant of OS command injection.

Vulnerable:
```php
$userName = $_POST["user"];
$command = 'ls -l /home/' . $userName;
system($command);
```

Since the semi-colon is a command separator in Unix, the OS would first execute the ls command, then the rm command, deleting the entire file system.

## CWE-78 example 2 (C)
The following simple program accepts a filename as a command line argument and displays the contents of the file back to the user. The program is installed setuid root because it is intended for use as a learning tool to allow system administrators in-training to inspect privileged system files without giving them the ability to modify them or damage the system.

Vulnerable:
```c
int main(int argc, char** argv) {
    char cmd[CMD_MAX] = "/usr/bin/cat ";
    strcat(cmd, argv[1]);
    system(cmd);
}
```

Because the program runs with root privileges, the call to system() also executes with root privileges. If a user specifies a standard filename, the call works as expected. However, if an attacker passes a string of the form ";rm -rf /", then the call to system() fails to execute cat due to a lack of arguments and then plows on to recursively … Note that if argv[1] is a very long argument, then this issue might also be subject to a buffer overflow (CWE-120).

## CWE-78 mitigations
- *Implementation:* While it is risky to use dynamically-generated query strings, code, or commands that mix control and data together, sometimes it may be unavoidable. Properly quote arguments and escape any special characters within those arguments. The most conservative approach is to escape or filter all characters that do not pass an extremely strict allowlist …
- *Implementation:* If the program to be executed allows arguments to be specified within an input file or from standard input, then consider using that mode to pass arguments instead of the command line.
- *Implementation:* Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. When performing input validation, consider all potentially relevant …
- *Implementation:* Ensure that error messages only contain minimal details that are useful to the intended audience and no one else. The messages need to strike the balance between being too cryptic (which can confuse users) or being too detailed (which may reveal more than intended). The messages should not reveal the methods that were used to determine the error. …

## CWE-78 detection
- *Automated Static Analysis:* This weakness can often be detected using automated static analysis tools. Many modern tools use data flow analysis or constraint-based techniques to minimize the number of false positives. Automated static analysis might not be able to recognize …
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the product using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The product's operation may …

## CWE-78 observed examples (real CVEs)
- CVE-2024-53899: Virtual environment builder does not correctly quote "magic" template strings, allowing OS command injection using a directory whose name contains shell metacharacters
- CVE-2025-44844: file upload functionality in wireless access point allows OS command injection via shell metacharacters through the file name in a Content-Disposition header
- CVE-2024-6091: Chain: AI agent platform does not restrict pathnames containing internal "/./" sequences (CWE-55), leading to an incomplete denylist (CWE-184) that does not prevent OS command injection (CWE-78)
- CVE-2024-41316: Lua application in network device allows OS command injection into os.execute()
- CVE-2024-44335: Chain: filter only checks for some shell-injection characters (CWE-184), enabling OS command injection (CWE-78)

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
