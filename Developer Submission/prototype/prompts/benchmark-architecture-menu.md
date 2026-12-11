# Application Description

This is a Java servlet web application used to exercise security testing tools. It receives HTTP requests, reads parameters and headers, works with cookies and sessions, calls database and directory APIs, constructs file paths, builds operating-system commands, creates cryptographic values, and returns HTTP responses.

The application has many small endpoints. Each endpoint handles one request path and uses common Java and servlet APIs. The application accepts untrusted browser input and sends data to SQL queries, LDAP queries, XPath expressions, files, cookies, command APIs, cryptographic functions, and response writers.

Create a STRIDE threat model for this application. The description intentionally does not include source files, expected findings, test names, or labels.

## Weakness Categories

The application is already scanned by a static analysis tool running its default
rule set. The table below names the weakness categories that tool's rules cover.
Categories are listed in numeric CWE order.

| CWE | Category |
|---|---|
| CWE-22 | Path Traversal |
| CWE-78 | OS Command Injection |
| CWE-79 | Cross-Site Scripting |
| CWE-89 | SQL Injection |
| CWE-90 | LDAP Injection |
| CWE-327 | Broken or Risky Cryptographic Algorithm |
| CWE-328 | Weak Hash |
| CWE-330 | Insufficient Randomness |
| CWE-501 | Trust Boundary Violation |
| CWE-614 | Sensitive Cookie Without Secure Flag |
| CWE-643 | XPath Injection |
