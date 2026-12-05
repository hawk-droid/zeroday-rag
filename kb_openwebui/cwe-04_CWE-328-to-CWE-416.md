# CWE weakness cards CWE-328 to CWE-416


## CWE-328: Use of Weak Hash

- **ID:** CWE-328
- **Abstraction:** Base
- **Languages:** Go
- **Look for in code:** `md5(password)`, `sha1(password)`, `hashlib.md5`, `MessageDigest.getInstance("MD5")`
- **Related:** ChildOf CWE-326 (Inadequate Encryption Strength); ChildOf CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)

### CWE-328 description
The product uses an algorithm that produces a digest (output value) that does not meet security expectations for a hash function that allows an adversary to reasonably determine the original input (preimage attack), find another input that can produce the same hash (2nd preimage attack), or find multiple inputs that evaluate to the same hash (birthday attack).

A hash function is defined as an algorithm that maps arbitrarily sized data into a fixed-sized digest (output) such that the following properties hold:
- The algorithm is not invertible (also called "one-way" or "not reversible")
- The algorithm is deterministic; the same input produces the same digest every time Building on this definition, a cryptographic hash function must also ensure that a malicious actor cannot leverage the hash function to have a reasonable chance of success at determining any of the following:
- the original input (preimage attack), given only the digest
- another input that can produce the same digest (2nd preimage attack), given the original input
- a set of two …

### CWE-328 consequences
- **Access Control:** Bypass Protection Mechanism

### CWE-328 example 1 (C, Java)
In both of these examples, a user is logged in if their given password matches a stored password:

Vulnerable:
```c
unsigned char *check_passwd(char *plaintext) {
    ctext = simple_digest("sha1",plaintext,strlen(plaintext), ... );
    //Login if hash matches stored hash
    if (equal(ctext, secret_password())) {
        login_user();
}
}
```
Vulnerable:
```java
String plainText = new String(plainTextIn);
MessageDigest encer = MessageDigest.getInstance("SHA");
encer.update(plainTextIn);
byte[] digest = password.digest();
//Login if hash matches stored hash
if (equal(digest,secret_password())) {
    login_user();
}
```

This code relies exclusively on a password mechanism (CWE-309) using only one factor of authentication (CWE-308). If an attacker can steal or guess a user's password, they are given full access to their account. Note this code also uses SHA-1, which is a weak hash (CWE-328). It also does not use a salt (CWE-759).

### CWE-328 example 2 (SystemVerilog)
The example code below is taken from the JTAG access control mechanism of the Hack@DAC'21 buggy OpenPiton SoC [REF-1360]. Access to JTAG allows users to access sensitive information in the system. Hence, access to JTAG is controlled using cryptographic authentication of the users. In this example (see the vulnerable code source), the password checker uses HMAC-SHA256 for authentication. It takes …

Vulnerable:
```
               ...
logic [31:0] data_d, data_q
logic [512-1:0] pass_data;
               ...
                      Write: begin
                             ...
                                    if (pass_mode) begin
                pass_data = { {60{8'h00}}, data_d};
                                           state_d = PassChk;
                                           pass_mode = 1'b0;
                        ...
                  end
               ...
```
Fixed:
```
               ...
logic [512-1:0] data_d, data_q
               logic [512-1:0] pass_data;
               ...
                      Write: begin
                             ...
                                    if (pass_mode) begin
                pass_data = data_d;
                                           state_d = PassChk;
                                           pass_mode = 1'b0;
                        ...
                  end
               ...
```

The vulnerable code shows an incorrect implementation of the HMAC authentication where it only uses the least significant 32 bits of the secret message for the authentication (the remaining 480 bits are hard coded as zeros). As a result, the system is susceptible to brute-force attacks where the attacker only needs to determine 32 bits of the … To mitigate, remove the zero padding and use all 512 bits of the secret message for HMAC authentication [REF-1361].

### CWE-328 mitigations
- *Architecture and Design:* Use an adaptive hash function that can be configured to change the amount of computational effort needed to compute the hash, such as the number of iterations ("stretching") or the amount of memory required. Some hash functions perform salting automatically. These functions can significantly increase the overhead for a brute force attack compared …

### CWE-328 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-328 observed examples (real CVEs)
- CVE-2022-30320: Programmable Logic Controller (PLC) uses a protocol with a cryptographically insecure hashing algorithm for passwords.
- CVE-2005-4900: SHA-1 algorithm is not collision-resistant.
- CVE-2020-25685: DNS product uses a weak hash (CRC32 or SHA-1) of the query name, allowing attacker to forge responses by computing domain names with the same hash.
- CVE-2012-6707: blogging product uses MD5-based algorithm for passwords.
- CVE-2019-14855: forging of certificate signatures using SHA-1 collisions.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-329: Generation of Predictable IV with CBC Mode

- **ID:** CWE-329
- **Abstraction:** Variant
- **Look for in code:** `static IV`, `IV = 0`, `reused nonce`
- **Related:** ChildOf CWE-1204 (Generation of Weak Initialization Vector (IV)); ChildOf CWE-573 (Improper Following of Specification by Caller)

### CWE-329 description
The product generates and uses a predictable initialization Vector (IV) with Cipher Block Chaining (CBC) Mode, which causes algorithms to be susceptible to dictionary attacks when they are encrypted under the same key.

CBC mode eliminates a weakness of Electronic Code Book (ECB) mode by allowing identical plaintext blocks to be encrypted to different ciphertext blocks. This is possible by the XOR-ing of an IV with the initial plaintext block so that every plaintext block in the chain is XOR'd with a different value before encryption. If IVs are reused, then identical plaintexts would be encrypted to identical ciphertexts. However, even if IVs are not identical but are predictable, then they still break the security of CBC mode against Chosen Plaintext Attacks (CPA).

### CWE-329 consequences
- **Confidentiality:** Read Application Data. If the IV is not properly initialized, data that is encrypted can be compromised and leak information.

### CWE-329 example 1 (C, Java)
In the following examples, CBC mode is used when encrypting data:

Vulnerable:
```c
EVP_CIPHER_CTX ctx;
char key[EVP_MAX_KEY_LENGTH];
char iv[EVP_MAX_IV_LENGTH];
RAND_bytes(key, b);
memset(iv,0,EVP_MAX_IV_LENGTH);
EVP_EncryptInit(&ctx,EVP_bf_cbc(), key,iv);
```
Vulnerable:
```java
public class SymmetricCipherTest {
    public static void main() {
        byte[] text ="Secret".getBytes();
        byte[] iv ={
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
};
        KeyGenerator kg = KeyGenerator.getInstance("DES");
        kg.init(56);
        SecretKey key = kg.generateKey();
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
        IvParameterSpec ips = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, ips);
        return cipher.doFinal(inpBytes);
}
}
```

In both of these examples, the initialization vector (IV) is always a block of zeros. This makes the resulting cipher text much more predictable and susceptible to a dictionary attack.

### CWE-329 mitigations
- *Implementation:* NIST recommends two methods of generating unpredictable IVs for CBC mode [REF-1172]. The first is to generate the IV randomly. The second method is to encrypt a nonce with the same key and cipher to be used to encrypt the plaintext. In this case the nonce must be unique but can be predictable, since the block cipher will act as a pseudo random …

### CWE-329 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-329 observed examples (real CVEs)
- CVE-2020-5408: encryption functionality in an authentication framework uses a fixed null IV with CBC mode, allowing attackers to decrypt traffic in applications that use this functionality
- CVE-2017-17704: messages for a door-unlocking product use a fixed IV in CBC mode, which is the same after each restart
- CVE-2017-11133: application uses AES in CBC mode, but the pseudo-random secret and IV are generated using math.random, which is not cryptographically strong.
- CVE-2007-3528: Blowfish-CBC implementation constructs an IV where each byte is calculated modulo 8 instead of modulo 256, resulting in less than 12 bits for the effective IV length, and less than 4096 possible IV …
- CVE-2011-3389: BEAST attack in SSL 3.0 / TLS 1.0. In CBC mode, chained initialization vectors are non-random, allowing decryption of HTTPS traffic using a chosen plaintext attack.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-330: Use of Insufficiently Random Values

- **ID:** CWE-330
- **Abstraction:** Class
- **Languages:** C, Go, Java, JavaScript, PHP, Python
- **Look for in code:** `random.random`, `random.randint`, `random.choice`, `java.util.Random`, `Math.random`, `rand()`, `srand(time`, `rand(`, `mt_rand(`, `uniqid(`
- **Related:** ChildOf CWE-693 (Protection Mechanism Failure); CanPrecede CWE-804 (Guessable CAPTCHA)

### CWE-330 description
The product uses insufficiently random numbers or values in a security context that depends on unpredictable numbers.

### CWE-330 consequences
- **Confidentiality/Other:** Other. When a protection mechanism relies on random values to restrict access to a sensitive resource, such as a session ID or a seed for generating a cryptographic key, then the resource being protected …
- **Access Control/Other:** Bypass Protection Mechanism; Other. If product relies on unique, unguessable IDs to identify a resource, an attacker might be able to guess an ID for a resource that is owned by another user. The attacker could then read the resource, …
- **Access Control:** Bypass Protection Mechanism; Gain Privileges or Assume Identity. When an authorization or authentication mechanism relies on random values to restrict access to restricted functionality, such as a session ID or a seed for generating a cryptographic key, then an …

### CWE-330 example 1 (PHP)
This code attempts to generate a unique random identifier for a user's session.

Vulnerable:
```php
function generateSessionID($userID){
    srand($userID);
    return rand();
}
```

Because the seed for the PRNG is always the user's ID, the session ID will always be the same. An attacker could thus predict any user's session ID and potentially hijack the session. This example also exhibits a Small Seed Space (CWE-339).

### CWE-330 example 2 (Java)
The following code uses a statistical PRNG to create a URL for a receipt that remains active for some period of time after a purchase.

Vulnerable:
```java
String GenerateReceiptURL(String baseUrl) {
    Random ranGen = new Random();
    ranGen.setSeed((new Date()).getTime());
    return(baseUrl + ranGen.nextInt(400000000) + ".html");
}
```

This code uses the Random.nextInt() function to generate "unique" identifiers for the receipt pages it generates. Because Random.nextInt() is a statistical PRNG, it is easy for an attacker to guess the strings it generates. Although the underlying design of the receipt system is also faulty, it would be more secure if it used a random number …

### CWE-330 mitigations
- *Implementation:* Consider a PRNG that re-seeds itself as needed from high quality pseudo-random output sources, such as hardware devices.
- *Architecture and Design:* Use a well-vetted algorithm that is currently considered to be strong by experts in the field, and select well-tested implementations with adequate length seeds. In general, if a pseudo-random number generator is not advertised as being cryptographically secure, then it is probably a statistical PRNG and should not be used in security-sensitive …
- *Architecture and Design/Requirements:* Use products or modules that conform to FIPS 140-2 [REF-267] to avoid obvious entropy problems. Consult FIPS 140-2 Annex C ("Approved Random Number Generators").

### CWE-330 detection
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis
- Binary Weakness Analysis - including …
- *Manual Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Cost effective for partial coverage:
- Binary / Bytecode disassembler - then use manual analysis for vulnerabilities & anomalies

### CWE-330 observed examples (real CVEs)
- CVE-2021-3692: PHP framework uses mt_rand() function (Marsenne Twister) when generating tokens
- CVE-2020-7010: Cloud application on Kubernetes generates passwords using a weak random number generator based on deployment time.
- CVE-2009-3278: Crypto product uses rand() library function to generate a recovery key, making it easier to conduct brute force attacks.
- CVE-2009-3238: Random number generator can repeatedly generate the same value.
- CVE-2009-2367: Web application generates predictable session IDs, allowing session hijacking.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-331: Insufficient Entropy

- **ID:** CWE-331
- **Abstraction:** Base
- **Look for in code:** `low entropy`
- **Related:** ChildOf CWE-330 (Use of Insufficiently Random Values)

### CWE-331 description
The product uses an algorithm or scheme that produces insufficient entropy, leaving patterns or clusters of values that are more likely to occur than others.

### CWE-331 consequences
- **Access Control/Other:** Bypass Protection Mechanism; Other. An attacker could guess the random numbers generated and could gain unauthorized access to a system if the random numbers are used for authentication and authorization.

### CWE-331 example 1 (PHP)
This code generates a unique random identifier for a user's session.

Vulnerable:
```php
function generateSessionID($userID){
    srand($userID);
    return rand();
}
```

Because the seed for the PRNG is always the user's ID, the session ID will always be the same. An attacker could thus predict any user's session ID and potentially hijack the session. This example also exhibits a Small Seed Space (CWE-339).

### CWE-331 example 2 (Java)
The following code uses a statistical PRNG to create a URL for a receipt that remains active for some period of time after a purchase.

Vulnerable:
```java
String GenerateReceiptURL(String baseUrl) {
    Random ranGen = new Random();
    ranGen.setSeed((new Date()).getTime());
    return(baseUrl + ranGen.nextInt(400000000) + ".html");
}
```

This code uses the Random.nextInt() function to generate "unique" identifiers for the receipt pages it generates. Because Random.nextInt() is a statistical PRNG, it is easy for an attacker to guess the strings it generates. Although the underlying design of the receipt system is also faulty, it would be more secure if it used a random number …

### CWE-331 mitigations
- *Implementation:* Determine the necessary entropy to adequately provide for randomness and predictability. This can be achieved by increasing the number of bits of objects such as keys and seeds.

### CWE-331 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-331 observed examples (real CVEs)
- CVE-2001-0950: Insufficiently random data used to generate session tokens using C rand(). Also, for certificate/key generation, uses a source that does not block when entropy is low.
- CVE-2008-2108: Chain: insufficient precision (CWE-1339) in random-number generator causes some zero bits to be reliably generated, reducing the amount of entropy (CWE-331)

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-335: Incorrect Usage of Seeds in Pseudo-Random Number Generator (PRNG)

- **ID:** CWE-335
- **Abstraction:** Base
- **Look for in code:** `srand(time(NULL))`, `fixed seed`, `random.seed(`
- **Related:** ChildOf CWE-330 (Use of Insufficiently Random Values)

### CWE-335 description
The product uses a Pseudo-Random Number Generator (PRNG) but does not correctly manage seeds.

PRNGs are deterministic and, while their output appears random, they cannot actually create entropy. They rely on cryptographically secure and unique seeds for entropy so proper seeding is critical to the secure operation of the PRNG. Management of seeds could be broken down into two main areas: - (1) protecting seeds as cryptographic material (such as a cryptographic key); - (2) whenever possible, using a uniquely generated seed from a cryptographically secure source PRNGs require a seed as input to generate a stream of numbers that are functionally indistinguishable from random numbers. While the output is, in many cases, sufficient for cryptographic uses, the output of any PRNG is …

### CWE-335 consequences
- **Access Control/Other:** Bypass Protection Mechanism; Other. If a PRNG is used incorrectly, such as using the same seed for each initialization or using a predictable seed, then an attacker may be able to easily guess the seed and thus the random numbers. This …

### CWE-335 example 1 (Java)
The following code uses a statistical PRNG to generate account IDs.

Vulnerable:
```java
private static final long SEED = 1234567890;
public int generateAccountID() {
    Random random = new Random(SEED);
    return random.nextInt();
}
```

Because the program uses the same seed value for every invocation of the PRNG, its values are predictable, making the system vulnerable to attack.

### CWE-335 example 2 (C, Java)
Both of these examples use a statistical PRNG seeded with the current value of the system clock to generate a random number:

Vulnerable:
```java
Random random = new Random(System.currentTimeMillis());
int accountID = random.nextInt();
```
Vulnerable:
```c
srand(time());
int randNum = rand();
```

An attacker can easily predict the seed used by these PRNGs, and so also predict the stream of random numbers generated. Note these examples also exhibit CWE-338 (Use of Cryptographically Weak PRNG).

### CWE-335 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-335 observed examples (real CVEs)
- CVE-2020-7010: Cloud application on Kubernetes generates passwords using a weak random number generator based on deployment time.
- CVE-2019-11495: server uses erlang:now() to seed the PRNG, which results in a small search space for potential random seeds
- CVE-2018-12520: Product's PRNG is not seeded for the generation of session IDs
- CVE-2016-10180: Router's PIN generation is based on rand(time(0)) seeding.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)

- **ID:** CWE-338
- **Abstraction:** Base
- **Look for in code:** `Math.random for token`, `random module for secrets`
- **Related:** ChildOf CWE-330 (Use of Insufficiently Random Values)

### CWE-338 description
The product uses a Pseudo-Random Number Generator (PRNG) in a security context, but the PRNG's algorithm is not cryptographically strong.

When a non-cryptographic PRNG is used in a cryptographic context, it can expose the cryptography to certain types of attacks. Often a pseudo-random number generator (PRNG) is not designed for cryptography. Sometimes a mediocre source of randomness is sufficient or preferable for algorithms that use random numbers. Weak generators generally take less processing power and/or do not use the precious, finite, entropy sources on a system. While such PRNGs might have very useful features, these same features could be used to break the cryptography.

### CWE-338 consequences
- **Access Control:** Bypass Protection Mechanism. If a PRNG is used for authentication and authorization, such as a session ID or a seed for generating a cryptographic key, then an attacker may be able to easily guess the ID or cryptographic key and …

### CWE-338 example 1 (C, Java)
Both of these examples use a statistical PRNG seeded with the current value of the system clock to generate a random number:

Vulnerable:
```java
Random random = new Random(System.currentTimeMillis());
int accountID = random.nextInt();
```
Vulnerable:
```c
srand(time());
int randNum = rand();
```

The random number functions used in these examples, rand() and Random.nextInt(), are not considered cryptographically strong. An attacker may be able to predict the random numbers generated by these functions. Note that these example also exhibit CWE-337 (Predictable Seed in PRNG).

### CWE-338 mitigations
- *Implementation:* Use functions or hardware which use a hardware-based random number generation for all crypto. This is the recommended solution. Use CyptGenRandom on Windows, or hw_rand() on Linux.

### CWE-338 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-338 observed examples (real CVEs)
- CVE-2021-3692: PHP framework uses mt_rand() function (Marsenne Twister) when generating tokens
- CVE-2009-3278: Crypto product uses rand() library function to generate a recovery key, making it easier to conduct brute force attacks.
- CVE-2009-3238: Random number generator can repeatedly generate the same value.
- CVE-2009-2367: Web application generates predictable session IDs, allowing session hijacking.
- CVE-2008-0166: SSL library uses a weak random number generator that only generates 65,536 unique keys.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-345: Insufficient Verification of Data Authenticity

- **ID:** CWE-345
- **Abstraction:** Class
- **Look for in code:** `data authenticity not verified`
- **Related:** ChildOf CWE-693 (Protection Mechanism Failure)

### CWE-345 description
The product does not sufficiently verify the origin or authenticity of data, in a way that causes it to accept invalid data.

### CWE-345 consequences
- **Integrity/Other:** Varies by Context; Unexpected State

### CWE-345 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-345 observed examples (real CVEs)
- CVE-2022-30260: Distributed Control System (DCS) does not sign firmware images and only relies on insecure checksums for integrity checks
- CVE-2022-30267: Distributed Control System (DCS) does not sign firmware images and only relies on insecure checksums for integrity checks
- CVE-2022-30272: Remote Terminal Unit (RTU) does not use signatures for firmware images and relies on insecure checksums

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-346: Origin Validation Error

- **ID:** CWE-346
- **Abstraction:** Class
- **Languages:** JavaScript
- **Look for in code:** `postMessage without origin check`, `event.origin`, `origin validation`, `Access-Control-Allow-Origin: *`
- **Related:** ChildOf CWE-345 (Insufficient Verification of Data Authenticity); ChildOf CWE-284 (Improper Access Control)

### CWE-346 description
The product does not properly verify that the source of data or communication is valid.

### CWE-346 consequences
- **Access Control/Other:** Gain Privileges or Assume Identity; Varies by Context. An attacker can access any functionality that is inadvertently accessible to the source.

### CWE-346 example 1 (Java)
This Android application will remove a user account when it receives an intent to do so:

Vulnerable:
```java
IntentFilter filter = new IntentFilter("com.example.RemoveUser");
MyReceiver receiver = new MyReceiver();
registerReceiver(receiver, filter);
public class DeleteReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        int userID = intent.getIntExtra("userID");
        destroyUserData(userID);
}
}
```

This application does not check the origin of the intent, thus allowing any malicious application to remove a user. Always check the origin of an intent, or create an allowlist of trusted applications using the manifest.xml file.

### CWE-346 example 2 (Java, Objective-C)
These Android and iOS applications intercept URL loading within a WebView and perform special actions if a particular URL scheme is used, thus allowing the Javascript within the WebView to communicate with the application:

Vulnerable:
```java
// Android
@Override
public boolean shouldOverrideUrlLoading(WebView view, String url){
    if (url.substring(0,14).equalsIgnoreCase("examplescheme:")){
        if(url.substring(14,25).equalsIgnoreCase("getUserInfo")){
            writeDataToView(view, UserData);
            return false;
}
        else{
            return true;
}
}
}
```
Vulnerable:
```
// iOS
-(BOOL) webView:(UIWebView *)exWebView shouldStartLoadWithRequest:(NSURLRequest *)exRequest navigationType:(UIWebViewNavigationType)exNavigationType
{
    NSURL *URL = [exRequest URL];
    if ([[URL scheme] isEqualToString:@"exampleScheme"])
    {
        NSString *functionString = [URL resourceSpecifier];
        if ([functionString hasPrefix:@"specialFunction"])
        {
            // Make data available back in webview.
            UIWebView *webView = [self writeDataToView:[URL query]];
}
        return NO;
}
    return YES;
}
```

Because the application does not check the source, a malicious website loaded within this WebView has the same access to the API as a trusted site.

### CWE-346 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-346 observed examples (real CVEs)
- CVE-2000-1218: DNS server can accept DNS updates from hosts that it did not query, leading to cache poisoning
- CVE-2018-6074: Browser does not set Mark-of-the-Web (MotW) for a downloaded .EXE file if the name is close to the maximum path length, preventing recording of a zone identifier in the filename
- CVE-2025-0411: Zip file extraction program does not propagate Mark-of-the-Web (MotW) metadata to files that are extracted from an Internet-downloaded Zip file
- CVE-2025-46652: Zip file extraction program does not propagate Mark-of-the-Web (MotW) metadata to files that are extracted from an Internet-downloaded Zip file
- CVE-2005-0877: DNS server can accept DNS updates from hosts that it did not query, leading to cache poisoning

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-347: Improper Verification of Cryptographic Signature

- **ID:** CWE-347
- **Abstraction:** Base
- **Look for in code:** `jwt.decode(verify=False)`, `algorithms=["none"]`, `signature not verified`, `alg: none`
- **Related:** ChildOf CWE-345 (Insufficient Verification of Data Authenticity)

### CWE-347 description
The product does not verify, or incorrectly verifies, the cryptographic signature for data.

### CWE-347 consequences
- **Access Control/Integrity/Confidentiality:** Gain Privileges or Assume Identity; Modify Application Data; Execute Unauthorized Code or Commands. An attacker could gain access to sensitive data and possibly execute unauthorized code.

### CWE-347 example 1 (Java)
In the following code, a JarFile object is created from a downloaded file.

Vulnerable:
```java
File f = new File(downloadedFilePath);
JarFile jf = new JarFile(f);
```

The JAR file that was potentially downloaded from an untrusted source is created without verifying the signature (if present). An alternate constructor that accepts a boolean verify parameter should be used instead.

### CWE-347 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-347 observed examples (real CVEs)
- CVE-2002-1796: Does not properly verify signatures for "trusted" entities.
- CVE-2005-2181: Insufficient verification allows spoofing.
- CVE-2005-2182: Insufficient verification allows spoofing.
- CVE-2002-1706: Accepts a configuration file without a Message Integrity Check (MIC) signature.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-350: Reliance on Reverse DNS Resolution for a Security-Critical Action

- **ID:** CWE-350
- **Abstraction:** Variant
- **Look for in code:** `reverse DNS trust`
- **Related:** ChildOf CWE-290 (Authentication Bypass by Spoofing); ChildOf CWE-807 (Reliance on Untrusted Inputs in a Security Decision); CanPrecede CWE-923 (Improper Restriction of Communication Channel to Intended Endpoints)

### CWE-350 description
The product performs reverse DNS resolution on an IP address to obtain the hostname and make a security decision, but it does not properly ensure that the IP address is truly associated with the hostname.

### CWE-350 consequences
- **Access Control:** Gain Privileges or Assume Identity; Bypass Protection Mechanism. Attackers can spoof DNS names by either (1) compromising a DNS server and modifying its records (sometimes called DNS cache poisoning), or (2) having legitimate control over a DNS server associated …

### CWE-350 example 1 (C, C#, Java)
The following code samples use a DNS lookup in order to decide whether or not an inbound request is from a trusted host. If an attacker can poison the DNS cache, they can gain trusted status.

Vulnerable:
```c
struct hostent *hp;struct in_addr myaddr;
char* tHost = "trustme.example.com";
myaddr.s_addr=inet_addr(ip_addr_string);
hp = gethostbyaddr((char *) &myaddr, sizeof(struct in_addr), AF_INET);
if (hp && !strncmp(hp->h_name, tHost, sizeof(tHost))) {
    trusted = true;
} else {
    trusted = false;
}
```
Vulnerable:
```java
String ip = request.getRemoteAddr();
InetAddress addr = InetAddress.getByName(ip);
if (addr.getCanonicalHostName().endsWith("trustme.com")) {
    trusted = true;
}
```
Vulnerable:
```csharp
IPAddress hostIPAddress = IPAddress.Parse(RemoteIpAddress);
IPHostEntry hostInfo = Dns.GetHostByAddress(hostIPAddress);
if (hostInfo.HostName.EndsWith("trustme.com")) {
    trusted = true;
}
```

IP addresses are more reliable than DNS names, but they can also be spoofed. Attackers can easily forge the source IP address of the packets they send, but response packets will return to the forged IP address. To see the response packets, the attacker has to sniff the traffic between the victim machine and the forged IP address. In order to …

### CWE-350 example 2 (C, Java)
In these examples, a connection is established if a request is made by a trusted host.

Vulnerable:
```c
sd = socket(AF_INET, SOCK_DGRAM, 0);
serv.sin_family = AF_INET;
serv.sin_addr.s_addr = htonl(INADDR_ANY);
servr.sin_port = htons(1008);
bind(sd, (struct sockaddr *) & serv, sizeof(serv));
while (1) {
    memset(msg, 0x0, MAX_MSG);
    clilen = sizeof(cli);
    h=gethostbyname(inet_ntoa(cliAddr.sin_addr));
    if (h->h_name==...) n = recvfrom(sd, msg, MAX_MSG, 0, (struct sockaddr *) & cli, &clilen);
}
```
Vulnerable:
```java
while(true) {
    DatagramPacket rp=new DatagramPacket(rData,rData.length);
    outSock.receive(rp);
    String in = new String(p.getData(),0, rp.getLength());
    InetAddress IPAddress = rp.getAddress();
    int port = rp.getPort();
    if ((rp.getHostName()==...) & (in==...)) {
        out = secret.getBytes();
        DatagramPacket sp =new DatagramPacket(out,out.length, IPAddress, port);
        outSock.send(sp);
}
}
```

These examples check if a request is from a trusted host before responding to a request, but the code only verifies the hostname as stored in the request packet. An attacker can spoof the hostname, thus impersonating a trusted client.

### CWE-350 mitigations
- *Implementation:* Perform proper forward and reverse DNS lookups to detect DNS spoofing.
- *Architecture and Design:* Use other means of identity verification that cannot be simply spoofed. Possibilities include a username/password or certificate.

### CWE-350 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-350 observed examples (real CVEs)
- CVE-2001-1488: Does not do double-reverse lookup to prevent DNS spoofing.
- CVE-2001-1500: Does not verify reverse-resolved hostnames in DNS.
- CVE-2000-1221: Authentication bypass using spoofed reverse-resolved DNS hostnames.
- CVE-2002-0804: Authentication bypass using spoofed reverse-resolved DNS hostnames.
- CVE-2001-1155: Filter does not properly check the result of a reverse DNS lookup, which could allow remote attackers to bypass intended access restrictions via DNS spoofing.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-352: Cross-Site Request Forgery (Cross Site Reference Forgery)

- **ID:** CWE-352
- **Abstraction:** Compound
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** Go
- **Also known as:** Session Riding, Cross Site Reference Forgery, XSRF, CSRF
- **Look for in code:** `csrf_exempt`, `no CSRF token`, `state change via GET`, `SameSite=None`
- **Related:** ChildOf CWE-345 (Insufficient Verification of Data Authenticity)

### CWE-352 description
The web application does not, or cannot, sufficiently verify whether a request was intentionally provided by the user who sent the request, which could have originated from an unauthorized actor.

### CWE-352 consequences
- **Confidentiality/Integrity/Availability/Non-Repudiation/Access Control:** Gain Privileges or Assume Identity; Bypass Protection Mechanism; Read Application Data; Modify Application Data; DoS: Crash, Exit, or Restart. The consequences will vary depending on the nature of the functionality that is vulnerable to CSRF. An attacker could trick a client into making an unintentional request to the web server via a URL, …

### CWE-352 example 1 (HTML, PHP)
This example PHP code attempts to secure the form submission process by validating that the user submitting the form has a valid session. A CSRF attack would not be prevented by this countermeasure because the attacker forges a request through the user's web browser in which a valid session already exists.

Vulnerable:
```html
<form action="/url/profile.php" method="post">
<input type="text" name="firstname"/>
<input type="text" name="lastname"/>
<br/>
<input type="text" name="email"/>
<input type="submit" name="submit" value="Update"/>
</form>
```
Vulnerable:
```php
// initiate the session in order to validate sessions
session_start();
//if the session is registered to a valid user then allow update
if (! session_is_registered("username")) {
    echo "invalid session detected!";
    // Redirect user to login page
    [...]
    exit;
}
// The user session is valid, so process the request
// and update the information
update_profile();
function update_profile {
    // read in the data from $POST and send an update
    // to the database
    SendUpdateToDatabase($_SESSION['username'], $_POST['email']);
    [...]
    echo "Your profile has been successfully updated.";
}
```

The following HTML is intended to allow a user to update a profile. profile.php contains the following code. This code may look protected since it checks for a valid session. However, CSRF attacks can be staged from virtually any tag or HTML construct, including image tags, links, embed or object tags, or other attributes that load background images.

### CWE-352 mitigations
- *Implementation:* Ensure that the application is free of cross-site scripting issues (CWE-79), because most CSRF defenses can be bypassed using attacker-controlled script.
- *Implementation:* Check the HTTP Referer header to see if the request originated from an expected page. This could break legitimate functionality, because users or proxies may have disabled sending the Referer for privacy reasons.
- *Architecture and Design:* Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid [REF-1482]. For example, use anti-CSRF packages such as the OWASP CSRFGuard. [REF-330] Another example is the ESAPI Session Management control, which includes a component for CSRF. [REF-45]
- *Architecture and Design:* Generate a unique nonce for each form, place the nonce into the form, and verify the nonce upon receipt of the form. Be sure that the nonce is not predictable (CWE-330). [REF-332]

### CWE-352 detection
- *Manual Analysis:* This weakness can be detected using tools and techniques that require manual (human) analysis, such as penetration testing, threat modeling, and interactive tools that allow the tester to record and modify an active session. Specifically, manual …
- *Automated Static Analysis:* CSRF is currently difficult to detect reliably using automated techniques. This is because each application has its own implicit security policy that dictates which requests can be influenced by an outsider and automatically performed on behalf of a …

### CWE-352 observed examples (real CVEs)
- CVE-2004-1703: Add user accounts via a URL in an img tag
- CVE-2004-1995: Add user accounts via a URL in an img tag
- CVE-2004-1967: Arbitrary code execution by specifying the code in a crafted img tag or URL
- CVE-2004-1842: Gain administrative privileges via a URL in an img tag
- CVE-2005-1947: Delete a victim's information via a URL or an img tag

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-354: Improper Validation of Integrity Check Value

- **ID:** CWE-354
- **Abstraction:** Base
- **Look for in code:** `checksum not verified`
- **Related:** ChildOf CWE-345 (Insufficient Verification of Data Authenticity); ChildOf CWE-754 (Improper Check for Unusual or Exceptional Conditions); PeerOf CWE-353 (Missing Support for Integrity Check)

### CWE-354 description
The product does not validate or incorrectly validates the integrity check values or "checksums" of a message.

### CWE-354 consequences
- **Integrity/Other:** Modify Application Data; Other. Integrity checks usually use a secret key that helps authenticate the data origin. Skipping integrity checking generally opens up the possibility that new data from an invalid source can be injected.
- **Integrity/Other:** Other. Data that is parsed and used may be corrupted.
- **Non-Repudiation/Other:** Hide Activities; Other. Without a checksum check, it is impossible to determine if any changes have been made to the data after it was sent.

### CWE-354 example 1 (C, Java)
The following example demonstrates the weakness.

Vulnerable:
```c
sd = socket(AF_INET, SOCK_DGRAM, 0); serv.sin_family = AF_INET;
serv.sin_addr.s_addr = htonl(INADDR_ANY);
servr.sin_port = htons(1008);
bind(sd, (struct sockaddr *) & serv, sizeof(serv));
while (1) {
    memset(msg, 0x0, MAX_MSG);
    clilen = sizeof(cli);
    if (inet_ntoa(cli.sin_addr)==...) n = recvfrom(sd, msg, MAX_MSG, 0, (struct sockaddr *) & cli, &clilen);
}
```
Vulnerable:
```java
while(true) {
    DatagramPacket packet = new DatagramPacket(data,data.length,IPAddress, port);
    socket.send(sendPacket);
}
```

### CWE-354 mitigations
- *Implementation:* The protocol specification describes the algorithm used for calculating the checksum. It is then a matter of implementing the calculation and verifying that the calculated checksum and the received checksum match.

### CWE-354 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-354 observed examples (real CVEs)
- CVE-2024-47573: network analysis tool does not properly validate an integrity check value, allowing installation of malicious firmware

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)

- **ID:** CWE-362
- **Abstraction:** Class
- **CWE Top 25:** 2023
- **Languages:** C, C++, Java, Python
- **Also known as:** Race Condition
- **Look for in code:** `pthread`, `shared variable without lock`, `static field non-synchronized`, `HashMap in threads`, `race condition`, `check then act`
- **Related:** ChildOf CWE-662 (Improper Synchronization); CanPrecede CWE-416 (Use After Free); CanPrecede CWE-476 (NULL Pointer Dereference)

### CWE-362 description
The product contains a concurrent code sequence that requires temporary, exclusive access to a shared resource, but a timing window exists in which the shared resource can be modified by another code sequence operating concurrently.

### CWE-362 consequences
- **Availability:** DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory); DoS: Resource Consumption (Other). When a race condition makes it possible to bypass a resource cleanup routine or trigger multiple initialization routines, it may lead to resource exhaustion.
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Instability. When a race condition allows multiple control flows to access a resource simultaneously, it might lead the product(s) into unexpected states, possibly resulting in a crash.
- **Confidentiality/Integrity:** Read Files or Directories; Read Application Data. When a race condition is combined with predictable resource names and loose permissions, it may be possible for an attacker to overwrite or access confidential data (CWE-59).
- **Access Control:** Execute Unauthorized Code or Commands; Gain Privileges or Assume Identity; Bypass Protection Mechanism. This can have security implications when the expected synchronization is in security-critical code, such as recording whether a user is authenticated or modifying important state information that …

### CWE-362 example 1 (Perl)
This code could be used in an e-commerce application that supports transfers between accounts. It takes the total amount of the transfer, sends it to the new account, and deducts the amount from the original account.

Vulnerable:
```perl
$transfer_amount = GetTransferAmount();
$balance = GetBalanceFromDatabase();
if ($transfer_amount < 0) {
    FatalError("Bad Transfer Amount");
}
$newbalance = $balance - $transfer_amount;
if (($balance - $transfer_amount) < 0) {
    FatalError("Insufficient Funds");
}
SendNewBalanceToDatabase($newbalance);
NotifyUser("Transfer of $transfer_amount succeeded.");
NotifyUser("New balance: $newbalance");
```

A race condition could occur between the calls to GetBalanceFromDatabase() and SendNewBalanceToDatabase(). At this stage, the attacker should have a balance of 19.00 (due to 81.00 worth of transfers), but the balance is 99.00, as recorded in the database.

### CWE-362 example 2 (C)
The following function attempts to acquire a lock in order to perform operations on a shared resource.

Vulnerable:
```c
void f(pthread_mutex_t *mutex) {
    pthread_mutex_lock(mutex);
    /* access shared resource */
    pthread_mutex_unlock(mutex);
}
```
Fixed:
```c
int f(pthread_mutex_t *mutex) {
    int result;
    result = pthread_mutex_lock(mutex);
    if (0 != result)
        return result;
    /* access shared resource */
    return pthread_mutex_unlock(mutex);
}
```

However, the code does not check the value returned by pthread_mutex_lock() for errors. If pthread_mutex_lock() cannot acquire the mutex for any reason, the function may introduce a race condition into the program and result in undefined behavior. In order to avoid data races, correctly written programs must check the result of thread synchronization functions and appropriately handle all errors, either by attempting to recover from them or reporting them to higher levels.

### CWE-362 mitigations
- *Implementation:* When using multithreading and operating on shared variables, only use thread-safe functions.
- *Implementation:* Use atomic operations on shared variables. Be wary of innocent-looking constructs such as "x++". This may appear atomic at the code layer, but it is actually non-atomic at the instruction layer, since it involves a read, followed by a computation, followed by a write.
- *Implementation:* Use a mutex if available, but be sure to avoid related weaknesses such as CWE-412.
- *Implementation:* Avoid double-checked locking (CWE-609) and other implementation errors that arise when trying to avoid the overhead of synchronization.

### CWE-362 detection
- *Automated Dynamic Analysis:* This weakness can be detected using dynamic tools and techniques that interact with the software using large test suites with many diverse inputs, such as fuzz testing (fuzzing), robustness testing, and fault injection. The software's operation may …
- *Automated Static Analysis - Binary or Bytecode:* According to SOAR [REF-1479], the following detection techniques may be useful: Highly cost effective:
- Bytecode Weakness Analysis - including disassembler + source code weakness analysis Cost effective for partial coverage:
- Binary Weakness …

### CWE-362 observed examples (real CVEs)
- CVE-2024-38106: OS kernel stores sensitive data in improperly locked memory, allowing local users to gain privileges by winning a race condition
- CVE-2022-29527: Go application for cloud management creates a world-writable sudoers file that allows local attackers to inject sudo rules and escalate privileges to root by winning a race condition.
- CVE-2021-1782: Chain: improper locking (CWE-667) leads to race condition (CWE-362), as exploited in the wild per CISA KEV.
- CVE-2021-0920: Chain: mobile platform race condition (CWE-362) leading to use-after-free (CWE-416), as exploited in the wild per CISA KEV.
- CVE-2020-6819: Chain: race condition (CWE-362) leads to use-after-free (CWE-416), as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-364: Signal Handler Race Condition

- **ID:** CWE-364
- **Abstraction:** Base
- **Languages:** C, C++
- **Look for in code:** `signal handler`, `non-reentrant function in handler`
- **Related:** ChildOf CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization); CanPrecede CWE-415 (Double Free); CanPrecede CWE-416 (Use After Free); CanPrecede CWE-123 (Write-what-where Condition)

### CWE-364 description
The product uses a signal handler that introduces a race condition.

These issues occur when non-reentrant functions, or state-sensitive actions occur in the signal handler, where they may be called at any time. These behaviors can violate assumptions being made by the "regular" code that is interrupted, or by other signal handlers that may also be invoked. If these functions are called at an inopportune moment - such as while a non-reentrant function is already running - memory corruption could occur that may be exploitable for code execution. Another signal race condition commonly found occurs when free() is called within a signal handler, resulting in a double free and therefore a write-what-where condition. Even if a given pointer is set to NULL after it …

### CWE-364 consequences
- **Integrity/Confidentiality/Availability:** Modify Application Data; Modify Memory; DoS: Crash, Exit, or Restart; Execute Unauthorized Code or Commands. Attackers may be able to exploit a signal handler race condition to cause the product state to be corrupted. It may be possible to execute arbitrary code by modifying global variables or data …
- **Access Control:** Gain Privileges or Assume Identity. If a signal handler interrupts code that is executing with privileges, it may be possible that the signal handler will also be executed with elevated privileges, possibly making subsequent exploits …

### CWE-364 example 1 (C)
This code registers the same signal handler function with two different signals (CWE-831). If those signals are sent to the process, the handler creates a log message (specified in the first argument to the program) and exits.

Vulnerable:
```c
char *logMessage;
void handler (int sigNum) {
    syslog(LOG_NOTICE, "%s\n", logMessage);
    free(logMessage);
    /* artificially increase the size of the timing window to make demonstration of this weakness easier. */
    sleep(10);
    exit(0);
}
int main (int argc, char* argv[]) {
    logMessage = strdup(argv[1]);
    /* Register signal handlers. */
    signal(SIGHUP, handler);
    signal(SIGTERM, handler);
    /* artificially increase the size of the timing window to make demonstration of this weakness easier. */
    sleep(10);
}
```

- The program begins execution, initializes logMessage, and registers the signal handlers for SIGHUP and SIGTERM. - The program begins its "normal" functionality, which is simplified as sleep(), but could be any functionality that consumes some time. - The attacker sends SIGHUP, which invokes handler (call this "SIGHUP-handler"). - SIGHUP-handler … At this point, the state of the heap is uncertain, because malloc is still modifying the metadata for the heap; the metadata might be in an inconsistent state. The SIGTERM-handler call to free() is assuming that the metadata is inconsistent, possibly causing it to write data to the wrong location while managing the heap. The result is memory …

### CWE-364 example 2 (C)
The following code registers a signal handler with multiple signals in order to log when a specific event occurs and to free associated memory before exiting.

Vulnerable:
```c
#include <signal.h>
#include <syslog.h>
#include <string.h>
#include <stdlib.h>
void *global1, *global2;
char *what;
void sh (int dummy) {
    syslog(LOG_NOTICE,"%s\n",what);
    free(global2);
    free(global1);
    /* Sleep statements added to expand timing window for race condition */
    sleep(10);
    exit(0);
}
int main (int argc,char* argv[]) {
    what=argv[1];
    global1=strdup(argv[2]);
    global2=malloc(340);
    signal(SIGHUP,sh);
    signal(SIGTERM,sh);
    /* Sleep statements added to expand timing window for race condition */
    sleep(10);
... (truncated)
```

- a SIGHUP is delivered to the process - sh() is invoked to process the SIGHUP - This first invocation of sh() reaches the point where global1 is freed - At this point, a SIGTERM is sent to the process - the second invocation of sh() might do another free of global1 - this results in a double-free (CWE-415) This is just one possible exploitation of the above code. As another example, the syslog call may use malloc calls which are not async-signal safe. This could cause corruption of the heap management structures. For more details, consult the example within "Delivering Signals for Fun and Profit" [REF-360].

### CWE-364 mitigations
- *Implementation:* Only use reentrant functions within signal handlers. Also, use validation to ensure that state is consistent while performing asynchronous actions that affect the state of execution.
- *Architecture and Design:* Design signal handlers to only set flags, rather than perform complex functionality. These flags can then be checked and acted upon within the main program loop.

### CWE-364 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-364 observed examples (real CVEs)
- CVE-1999-0035: Signal handler does not disable other signal handlers, allowing it to be interrupted, causing other functionality to access files/etc. with raised privileges
- CVE-2001-0905: Attacker can send a signal while another signal handler is already running, leading to crash or execution with root privileges
- CVE-2001-1349: unsafe calls to library functions from signal handler
- CVE-2004-0794: SIGURG can be used to remotely interrupt signal handler; other variants exist.
- CVE-2004-2259: SIGCHLD signal to FTP server can cause crash under heavy load while executing non-reentrant functions like malloc/free.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-366: Race Condition within a Thread

- **ID:** CWE-366
- **Abstraction:** Base
- **Languages:** C, C#, C++, Java
- **Look for in code:** `race within thread`
- **Related:** ChildOf CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)

### CWE-366 description
If two threads of execution use a resource simultaneously, there exists the possibility that resources may be used while invalid, in turn making the state of execution undefined.

### CWE-366 consequences
- **Integrity/Other:** Alter Execution Logic; Unexpected State. The main problem is that -- if a lock is overcome -- data could be altered in a bad state.

### CWE-366 example 1 (C, Java)
The following example demonstrates the weakness.

Vulnerable:
```c
int foo = 0;
int storenum(int num) {
    static int counter = 0;
    counter++;
    if (num > foo) foo = num;
    return foo;
}
```
Vulnerable:
```java
public classRace {
    static int foo = 0;
    public static void main() {
        new Threader().start();
        foo = 1;
}
    public static class Threader extends Thread {
        public void run() {
            System.out.println(foo);
}
}
}
```

### CWE-366 mitigations
- *Architecture and Design:* Use locking functionality. This is the recommended solution. Implement some form of locking mechanism around code which alters or reads persistent data in a multithreaded environment.
- *Architecture and Design:* Create resource-locking validation checks. If no inherent locking mechanisms exist, use flags and signals to enforce your own blocking scheme when resources are being used by other threads of execution.

### CWE-366 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-366 observed examples (real CVEs)
- CVE-2022-2621: Chain: two threads in a web browser use the same resource (CWE-366), but one of those threads can destroy the resource before the other has completed (CWE-416).

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition

- **ID:** CWE-367
- **Abstraction:** Base
- **Languages:** C, Python
- **Also known as:** TOCTTOU, TOCCTOU
- **Look for in code:** `access(`, `stat(`, `open( after check`, `lstat`, `os.path.exists( then open(`, `os.access(`, `TOCTOU`
- **Related:** ChildOf CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)

### CWE-367 description
The product checks the state of a resource before using that resource, but the resource's state can change between the check and the use in a way that invalidates the results of the check.

### CWE-367 consequences
- **Integrity/Other:** Alter Execution Logic; Unexpected State. The attacker can gain access to otherwise unauthorized resources.
- **Integrity/Other:** Modify Application Data; Modify Files or Directories; Modify Memory; Other. Race conditions such as this kind may be employed to gain read or write access to resources which are not normally readable or writable by the user in question.
- **Integrity/Other:** Other. The resource in question, or other resources (through the corrupted one), may be changed in undesirable ways by a malicious user.
- **Non-Repudiation:** Hide Activities. If a file or other resource is written in this method, as opposed to in a valid way, logging of the activity may not occur.

### CWE-367 example 1 (C)
The following code checks a file, then updates its contents.

Vulnerable:
```c
struct stat *sb;
...
lstat("...",sb); // it has not been updated since the last time it was read
printf("stated file\n");
if (sb->st_mtimespec==...){
    print("Now updating things\n");
    updateThings();
}
```

Potentially the file could have been updated between the time of the check and the lstat, especially since the printf has latency.

### CWE-367 example 2 (C)
The following code is from a program installed setuid root. The program performs certain file operations on behalf of non-privileged users, and uses access checks to ensure that it does not use its root privileges to perform operations that should otherwise be unavailable the current user. The program uses the access() system call to check if the person running the program has permission to …

Vulnerable:
```c
if(!access(file,W_OK)) {
    f = fopen(file,"w+");
    operate(f);
    ...
}
else {
    fprintf(stderr,"Unable to open file %s.\n",file);
}
```

The call to access() behaves as expected, and returns 0 if the user running the program has the necessary permissions to write to the file, and -1 otherwise. However, because both access() and fopen() operate on filenames rather than on file handles, there is no guarantee that the file variable still refers to the same file on disk when it is …

### CWE-367 mitigations
- *Implementation:* The most basic advice for TOCTOU vulnerabilities is to not perform a check before the use. This does not resolve the underlying issue of the execution of a function on a resource whose state and identity cannot be assured, but it does help to limit the false sense of security given by the check.
- *Implementation:* When the file being altered is owned by the current user and group, set the effective gid and uid to that of the current user and group when executing this statement.
- *Implementation/Architecture and Design:* If you cannot perform operations atomically and you must share access to the resource between multiple processes or threads, then try to limit the amount of time (CPU cycles) between the check and use of the resource. This will not fix the problem, but it could make it more difficult for an attack to succeed.
- *Implementation:* Recheck the resource after the use call to verify that the action was taken appropriately.

### CWE-367 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-367 observed examples (real CVEs)
- CVE-2015-1743: TOCTOU in sandbox process allows installation of untrusted browser add-ons by replacing a file after it has been verified, but before it is executed
- CVE-2003-0813: Chain: A multi-threaded race condition (CWE-367) allows attackers to cause two threads to process the same RPC request, which causes a use-after-free (CWE-416) in one thread
- CVE-2004-0594: PHP flaw allows remote attackers to execute arbitrary code by aborting execution before the initialization of key data structures is complete.
- CVE-2008-2958: Chain: time-of-check time-of-use (TOCTOU) race condition in program allows bypass of protection mechanism that was designed to prevent symlink attacks.
- CVE-2008-1570: Chain: time-of-check time-of-use (TOCTOU) race condition in program allows bypass of protection mechanism that was designed to prevent symlink attacks.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-379: Creation of Temporary File in Directory with Insecure Permissions

- **ID:** CWE-379
- **Abstraction:** Base
- **Look for in code:** `temp file in world-writable dir`
- **Related:** ChildOf CWE-377 (DEPRECATED: Insecure Temporary File)

### CWE-379 description
The product creates a temporary file in a directory whose permissions allow unintended actors to determine the file's existence or otherwise access that file.

### CWE-379 consequences
- **Confidentiality:** Read Application Data. On some operating systems, the fact that the temporary file exists may be apparent to any user with sufficient privileges to access that directory. Since the file is visible, the application that is …

### CWE-379 example 1 (C, Java)
In the following code examples a temporary file is created and written to. After using the temporary file, the file is closed and deleted from the file system.

Vulnerable:
```c
FILE *stream;
if( (stream = tmpfile()) == NULL ) {
    perror("Could not open new temporary file\n");
    return (-1);
}
// write data to tmp file
...
// remove tmp file
rmtmp();
```
Vulnerable:
```java
try {
    File temp = File.createTempFile("pattern", ".suffix");
    temp.deleteOnExit();
    BufferedWriter out = new BufferedWriter(new FileWriter(temp));
    out.write("aString");
    out.close();
}
catch (IOException e) {
}
```

However, within this C/C++ code the method tmpfile() is used to create and open the temp file. The tmpfile() method works the same way as the fopen() method would with read/write permission, allowing attackers to read potentially sensitive information contained in the temp file or modify the contents of the file. Similarly, the createTempFile() method used in the Java code creates a temp file that may be readable and writable to all users. Additionally both methods used above place the file into a default directory. On UNIX systems the default directory is usually "/tmp" or "/var/tmp" and on Windows systems the default directory is usually "C:\\Windows\\Temp", which may be easily accessible to attackers, possibly enabling them to read and modify the contents of the temp file.

### CWE-379 mitigations
- *Implementation:* Try to store sensitive tempfiles in a directory which is not world readable -- i.e., per-user directories.
- *Implementation:* Avoid using vulnerable temp file functions.

### CWE-379 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-379 observed examples (real CVEs)
- CVE-2022-27818: A hotkey daemon written in Rust creates a domain socket file underneath /tmp, which is accessible by any user.
- CVE-2021-41989: analytic platform's repair functionality uses the %TEMP% folder of a user while running with higher privileges
- CVE-2021-21290: A Java-based application for a rapid-development framework uses File.createTempFile() to create a random temporary file with insecure default permissions.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-384: Session Fixation

- **ID:** CWE-384
- **Abstraction:** Compound
- **Look for in code:** `session id not regenerated on login`, `session fixation`
- **Related:** ChildOf CWE-1462 (Improper Session Management); ChildOf CWE-610 (Externally Controlled Reference to a Resource in Another Sphere)

### CWE-384 description
Authenticating a user, or otherwise establishing a new user session, without invalidating any existing session identifier gives an attacker the opportunity to steal authenticated sessions.

Such a scenario is commonly observed when:
- A web application authenticates a user without first invalidating the existing session, thereby continuing to use the session already associated with the user.
- An attacker is able to force a known session identifier on a user so that, once the user authenticates, the attacker has access to the authenticated session.
- The application or container uses predictable session identifiers. In the generic exploit of session fixation vulnerabilities, an attacker creates a new session on a web application and records the associated session identifier. The attacker then causes the victim to associate, and possibly authenticate, against the server using …

### CWE-384 consequences
- **Access Control:** Gain Privileges or Assume Identity

### CWE-384 example 1 (Java)
The following example shows a snippet of code from a J2EE web application where the application authenticates users with LoginContext.login() without first calling HttpSession.invalidate().

Vulnerable:
```java
private void auth(LoginContext lc, HttpSession session) throws LoginException {
    ...
    lc.login();
    ...
}
```

In order to exploit the code above, an attacker could first create a session (perhaps by logging into the application) from a public terminal, record the session identifier assigned by the application, and reset the browser to the login page. Next, a victim sits down at the same public terminal, notices the browser open to the login page of the … In most circumstances, the first two challenges are surmountable given a sufficient investment of time. Finding a victim who is both using a public terminal and interested in logging into the vulnerable application is possible as well, so long as the site is reasonably popular. The less well known the site is, the lower the odds of an interested … In the example above, the attacker did this through a direct method that is not subtle and does not scale suitably for attacks involving less well-known web sites. However, do not be lulled into complacency; attackers have many tools in their belts that help bypass the limitations of this attack vector. The most common technique employed by …

### CWE-384 example 2 (HTML)
The following example shows a snippet of code from a J2EE web application where the application authenticates users with a direct post to the <code>j_security_check</code>, which typically does not invalidate the existing session before processing the login request.

Vulnerable:
```html
<form method="POST" action="j_security_check">
    <input type="text" name="j_username">
    <input type="text" name="j_password">
</form>
```

### CWE-384 mitigations
- *Architecture and Design:* Invalidate any existing session identifiers prior to authorizing a new user session.
- *Architecture and Design:* For platforms such as ASP that do not generate new values for sessionid cookies, utilize a secondary cookie. In this approach, set a secondary cookie on the user's browser to a random value and set a session variable to the same value. If the session variable and the cookie value ever don't match, invalidate the session, and force the user to log …

### CWE-384 observed examples (real CVEs)
- CVE-2022-2820: Website software for game servers does not properly terminate user sessions, allowing for possible session fixation

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-400: Uncontrolled Resource Consumption

- **ID:** CWE-400
- **Abstraction:** Class
- **CWE Top 25:** 2024
- **Languages:** Python
- **Also known as:** Resource Exhaustion
- **Look for in code:** `unbounded loop`, `no size limit`, `readAll`, `request body size`
- **Related:** ChildOf CWE-664 (Improper Control of a Resource Through its Lifetime)

### CWE-400 description
The product does not properly control the allocation and maintenance of a limited resource.

### CWE-400 consequences
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory); DoS: Resource Consumption (Other). If an attacker can trigger the allocation of the limited resources, but the number or size of the resources is not controlled, then the most common result is denial of service. This would prevent …
- **Access Control/Other:** Bypass Protection Mechanism; Other. In some cases it may be possible to force the product to "fail open" in the event of resource exhaustion. The state of the product -- and possibly the security functionality - may then be compromised.

### CWE-400 example 1 (Java)
The following example demonstrates the weakness.

Vulnerable:
```java
class Worker implements Executor {
    ...
    public void execute(Runnable r) {
        try {
            ...
}
        catch (InterruptedException ie) {
            // postpone response
            Thread.currentThread().interrupt();
}
}
    public Worker(Channel ch, int nworkers) {
        ...
}
    protected void activate() {
        Runnable loop = new Runnable() {
            public void run() {
                try {
                    for (;;) {
                        Runnable r = ...;
                        r.run();
}
... (truncated)
```

There are no limits to runnables. Potentially an attacker could cause resource problems very quickly.

### CWE-400 example 2 (C)
This code allocates a socket and forks each time it receives a new connection.

Vulnerable:
```c
sock=socket(AF_INET, SOCK_STREAM, 0);
while (1) {
    newsock=accept(sock, ...);
    printf("A connection has been accepted\n");
    pid = fork();
}
```

The program does not track how many connections have been made, and it does not limit the number of connections. Because forking is a relatively expensive operation, an attacker would be able to cause the system to run out of CPU, processes, or memory by making a large number of connections. Alternatively, an attacker could consume all available …

### CWE-400 mitigations
- *Implementation:* Ensure that all failures in resource allocation place the system into a safe posture.
- *Architecture and Design:* Design throttling mechanisms into the system architecture. The best protection is to limit the amount of resources that an unauthorized user can cause to be expended. A strong authentication and access control model will help prevent such attacks from occurring in the first place. The login application should be protected against DoS attacks as …
- *Architecture and Design:* Mitigation of resource exhaustion attacks requires that the target system either:
- recognizes the attack and denies that user further access for a given amount of time, or
- uniformly throttles all requests in order to make it more difficult to consume resources more quickly than they can again be freed. The first of these solutions is an issue …
- *Architecture and Design:* Ensure that protocols have specific limits of scale placed on them.

### CWE-400 detection
- *Automated Static Analysis:* Automated static analysis typically has limited utility in recognizing resource exhaustion problems, except for program-independent system resources such as files, sockets, and processes. For system resources, automated static analysis may be able …
- *Automated Dynamic Analysis:* Certain automated dynamic analysis techniques may be effective in spotting resource exhaustion problems, especially with resources such as processes, memory, and connections. The technique may involve generating a large number of requests to the …

### CWE-400 observed examples (real CVEs)
- CVE-2019-19911: Chain: Python library does not limit the resources used to process images that specify a very large number of bands (CWE-1284), leading to excessive memory consumption (CWE-789) or an integer …
- CVE-2020-7218: Go-based workload orchestrator does not limit resource usage with unauthenticated connections, allowing a DoS by flooding the service
- CVE-2020-3566: Resource exhaustion in distributed OS because of "insufficient" IGMP queue management, as exploited in the wild per CISA KEV.
- CVE-2009-2874: Product allows attackers to cause a crash via a large number of connections.
- CVE-2009-1928: Malformed request triggers uncontrolled recursion, leading to stack exhaustion.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-401: Missing Release of Memory after Effective Lifetime

- **ID:** CWE-401
- **Abstraction:** Variant
- **Languages:** C, C++
- **Also known as:** Memory Leak
- **Look for in code:** `malloc without free`, `early return leaks`
- **Related:** ChildOf CWE-772 (Missing Release of Resource after Effective Lifetime)

### CWE-401 description
The product does not sufficiently track and release allocated memory after it has been used, making the memory unavailable for reallocation and reuse.

### CWE-401 consequences
- **Availability:** DoS: Crash, Exit, or Restart; DoS: Instability; DoS: Resource Consumption (CPU); DoS: Resource Consumption (Memory). Most memory leaks result in general product reliability problems, but if an attacker can intentionally trigger a memory leak, the attacker might be able to launch a denial of service attack (by …
- **Other:** Reduce Performance

### CWE-401 example 1 (C)
The following C function leaks a block of allocated memory if the call to read() does not return the expected number of bytes:

Vulnerable:
```c
char* getBlock(int fd) {
    char* buf = (char*) malloc(BLOCK_SIZE);
    if (!buf) {
        return NULL;
}
    if (read(fd, buf, BLOCK_SIZE) != BLOCK_SIZE) {
        return NULL;
}
    return buf;
}
```

### CWE-401 mitigations
- *Implementation:* Choose a language or tool that provides automatic memory management, or makes manual memory management less error-prone. For example, glibc in Linux provides protection against free of invalid pointers. When using Xcode to target OS X or iOS, enable automatic reference counting (ARC) [REF-391]. To help correctly and consistently manage memory when …
- *Architecture and Design:* Use an abstraction library to abstract away risky APIs. Not a complete solution.
- *Architecture and Design/Build and Compilation:* Consider using the Boehm-Demers-Weiser garbage collector (bdwgc), which can help avoid leaks.

### CWE-401 detection
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518] or valgrind [REF-480].
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …

### CWE-401 observed examples (real CVEs)
- CVE-2005-3119: Memory leak because function does not free() an element of a data structure.
- CVE-2004-0427: Memory leak when counter variable is not decremented.
- CVE-2002-0574: Chain: reference count is not decremented, leading to memory leak in OS by sending ICMP packets.
- CVE-2005-3181: Kernel uses wrong function to release a data structure, preventing data from being properly tracked by other code.
- CVE-2004-0222: Memory leak via unknown manipulations as part of a protocol test suite.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-415: Double Free

- **ID:** CWE-415
- **Abstraction:** Variant
- **Languages:** C, C++, Memory-Unsafe
- **Also known as:** Double-free
- **Look for in code:** `free(`, `double free`, `free twice`, `error path free`
- **Related:** ChildOf CWE-825 (Expired Pointer Dereference); ChildOf CWE-1341 (Multiple Releases of Same Resource or Handle); ChildOf CWE-666 (Operation on Resource in Wrong Phase of Lifetime); PeerOf CWE-416 (Use After Free); PeerOf CWE-123 (Write-what-where Condition)

### CWE-415 description
The product calls free() twice on the same memory address.

### CWE-415 consequences
- **Integrity/Confidentiality/Availability:** Modify Memory; Execute Unauthorized Code or Commands. When a program calls free() twice with the same argument, the program's memory management data structures may become corrupted, potentially leading to the reading or modification of unexpected memory …

### CWE-415 example 1 (C)
The following code shows a simple example of a double free vulnerability.

Vulnerable:
```c
   char* ptr = (char*)malloc (SIZE);
   ...
   if (abrt) {
     free(ptr);
   }
   ...
   free(ptr);
```

- Error conditions and other exceptional circumstances - Confusion over which part of the program is responsible for freeing the memory Although some double free vulnerabilities are not much more complicated than this example, most are spread out across hundreds of lines of code or even different files. Programmers seem particularly susceptible to freeing global variables more than once.

### CWE-415 example 2 (C)
While contrived, this code should be exploitable on Linux distributions that do not ship with heap-chunk check summing turned on.

Vulnerable:
```c
#include <stdio.h>
#include <unistd.h>
#define BUFSIZE1 512
#define BUFSIZE2 ((BUFSIZE1/2) - 8)
int main(int argc, char **argv) {
    char *buf1R1;
    char *buf2R1;
    char *buf1R2;
    buf1R1 = (char *) malloc(BUFSIZE2);
    buf2R1 = (char *) malloc(BUFSIZE2);
    free(buf1R1);
    free(buf2R1);
    buf1R2 = (char *) malloc(BUFSIZE1);
    strncpy(buf1R2, argv[1], BUFSIZE1-1);
    free(buf2R1);
    free(buf1R2);
}
```

### CWE-415 mitigations
- *Implementation:* Ensure that each allocation is freed only once. After freeing a chunk, set the pointer to NULL to ensure the pointer cannot be freed again. In complicated error conditions, be sure that clean-up routines respect the state of allocation properly. If the language is object oriented, ensure that object destructors delete each chunk of memory only …
- *Implementation:* Use a static analysis tool to find double free instances.
- *Architecture and Design:* Choose a language that provides automatic memory management.

### CWE-415 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-415 observed examples (real CVEs)
- CVE-2006-5051: Chain: Signal handler contains too much functionality (CWE-828), introducing a race condition (CWE-362) that leads to a double free (CWE-415).
- CVE-2004-0642: Double free resultant from certain error conditions.
- CVE-2004-0772: Double free resultant from certain error conditions.
- CVE-2005-1689: Double free resultant from certain error conditions.
- CVE-2003-0545: Double free from invalid ASN.1 encoding.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._

## CWE-416: Use After Free

- **ID:** CWE-416
- **Abstraction:** Variant
- **CWE Top 25:** 2023, 2024, 2025
- **Languages:** C, C++, Memory-Unsafe
- **Also known as:** Dangling pointer, UAF, Use-After-Free
- **Look for in code:** `free(`, `delete`, `dangling pointer`, `use after free`, `callback after free`, `std::move`, `iterator invalidation`
- **Related:** ChildOf CWE-825 (Expired Pointer Dereference); CanPrecede CWE-120 (Buffer Copy without Checking Size of Input); CanPrecede CWE-123 (Write-what-where Condition)

### CWE-416 description
The product reuses or references memory after it has been freed. At some point afterward, the memory may be allocated again and saved in another pointer, while the original pointer references a location somewhere within the new allocation. Any operations using the original pointer are no longer valid because the memory "belongs" to the code that operates on the new pointer.

### CWE-416 consequences
- **Integrity:** Modify Memory. The use of previously freed memory may corrupt valid data, if the memory area in question has been allocated and used properly elsewhere.
- **Availability:** DoS: Crash, Exit, or Restart. If chunk consolidation occurs after the use of previously freed data, the process may crash when invalid data is used as chunk information.
- **Confidentiality:** Read Memory. Read operations on freed memory can sometimes leak sensitive information instead of causing a crash
- **Integrity/Confidentiality/Availability:** Execute Unauthorized Code or Commands. If malicious data is entered before chunk consolidation can take place, it may be possible to take advantage of a write-what-where primitive to execute arbitrary code. If the newly allocated data …

### CWE-416 example 1 (C)
The following example demonstrates the weakness.

Vulnerable:
```c
#include <stdio.h>
#include <unistd.h>
#define BUFSIZER1 512
#define BUFSIZER2 ((BUFSIZER1/2) - 8)
int main(int argc, char **argv) {
    char *buf1R1;
    char *buf2R1;
    char *buf2R2;
    char *buf3R2;
    buf1R1 = (char *) malloc(BUFSIZER1);
    buf2R1 = (char *) malloc(BUFSIZER1);
    free(buf2R1);
    buf2R2 = (char *) malloc(BUFSIZER2);
    buf3R2 = (char *) malloc(BUFSIZER2);
    strncpy(buf2R1, argv[1], BUFSIZER1-1);
    free(buf1R1);
    free(buf2R2);
    free(buf3R2);
}
```

### CWE-416 example 2 (C)
The following code illustrates a use after free error:

Vulnerable:
```c
char* ptr = (char*)malloc (SIZE);
if (err) {
    abrt = 1;
    free(ptr);
}
...
if (abrt) {
    logError("operation aborted before commit", ptr);
}
```

When an error occurs, the pointer is immediately freed. However, this pointer is later incorrectly used in the logError function.

### CWE-416 mitigations
- *Implementation:* When freeing pointers, be sure to set them to NULL once they are freed. However, the utilization of multiple or complex data structures may lower the usefulness of this strategy.
- *Architecture and Design:* Choose a language that provides automatic memory management.

### CWE-416 detection
- *Automated Static Analysis:* Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by …
- *Automated Dynamic Analysis:* Use tools that are integrated during compilation to insert runtime error-checking mechanisms related to memory safety errors, such as AddressSanitizer (ASan) for C/C++ [REF-1518].

### CWE-416 observed examples (real CVEs)
- CVE-2023-38160: TCP/IP code for an OS has a use-after-free that can leak heap memory contents
- CVE-2023-5447: Chain: missing lock check (CWE-414) leads to Use-After-Free (CWE-416)
- CVE-2022-20141: Chain: an operating system kernel has insufficient resource locking (CWE-413) leading to a use after free (CWE-416).
- CVE-2022-2621: Chain: two threads in a web browser use the same resource (CWE-366), but one of those threads can destroy the resource before the other has completed (CWE-416).
- CVE-2021-0920: Chain: mobile platform race condition (CWE-362) leading to use-after-free (CWE-416), as exploited in the wild per CISA KEV.

_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._
